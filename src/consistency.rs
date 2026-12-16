//! `mukoz consistency <suite.toml>` (ADR-35, docs/07 §7.2): at each case the suite plans, can any
//! values of `result.*` / `after.*` make every ensures and frame claim of the contract true?
//!
//! Each case is bit-blasted (`bitblast`) and solved by an external SAT solver (CaDiCaL, untrusted).
//! An UNSAT answer is shrunk to a minimal set of claims by re-solving, and the CNF of that set is
//! certified by an external proof checker (`xiryu-kernel`, RUP). Only a certified refutation is a
//! CONTRADICTION. A missing or failing program, a limit, a rejected proof or a solver model that the
//! evaluator contradicts is UNDECIDED; NO_CONTRADICTION_FOUND says nothing about other inputs.

use crate::bitblast::{self, Encoded, Lit};
use crate::expr::{self, BinOp, EvalCtx, Expr, Value};
use crate::plan::{self, Case};
use crate::spec::{Boundary, Contract, Suite, sha256_hex};
use crate::store::Store;
use anyhow::Result;
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Time limit of one solver or checker call, and of all of them together: no call runs past
/// `TOTAL_LIMIT` after the start, and no case starts after it. Encoding is bounded by steps instead
/// (`bitblast::MAX_EVAL_STEPS`), so the command ends at most one case's encoding after the limit.
const CALL_LIMIT: Duration = Duration::from_secs(10);
const TOTAL_LIMIT: Duration = Duration::from_secs(120);
const MAX_PROOF_BYTES: u64 = 64 << 20;
const CHECKER_PROTOCOL: &str = "xiryu-kernel protocol 2";
const VERIFIED: &str = "VERIFIED (UNSAT)";
/// Undecided cases listed in the output; the total is always given.
const MAX_LISTED: usize = 32;

/// Why a case, or the whole check, is undecided: a reason code and a message.
type Undecided = (&'static str, String);

struct Tools {
    solver: PathBuf,
    solver_version: String,
    checker: PathBuf,
    checker_sha256: String,
    /// Private directory (mode 0700) for proof files; removed on drop, else by `remover`.
    dir: PathBuf,
    /// The read end of a pipe whose write end (`_held`, close-on-exec) this process keeps open:
    /// every `guard` reads EOF when this process ends, however it ends (SIGKILL included). A copy
    /// of the write end in a process that does not exec (a fork of a host of `api`; on macOS also
    /// a program another thread spawns while the pipe is made) delays that until the copy is
    /// closed, so nothing on the normal path waits for EOF.
    alive: PipeReader,
    _held: PipeWriter,
    remover: Child,
}

impl Drop for Tools {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = self.remover.kill();
        let _ = self.remover.wait();
    }
}

/// `/bin/sh -c 'read x; <then>' <arg>` in a new process group (out of reach of a signal to the
/// group of mukoz, such as Ctrl-C or a caller's kill of that group): it runs `then` at EOF on
/// `alive`.
fn guard(alive: &PipeReader, then: &str, arg: &Path) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    Command::new("/bin/sh")
        .args(["-c", &format!("read x; {then}")])
        .arg(arg)
        .process_group(0)
        .stdin(alive.try_clone()?)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// The process group of one call, led by a guard that kills it when mukoz ends during the call.
/// The group is signalled only while its leader is unreaped, so its id cannot be reused; drop
/// kills it and then reaps the leader.
struct Group(Child);

impl Group {
    fn kill(&self) {
        unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
        let _ = self.0.wait();
    }
}

/// Run `prog args` in a new process group with `input` on stdin: exit code, stdout and stderr.
/// When the program exits, what is left of its group is killed; after `limit` the whole group is;
/// and if mukoz ends first, however it ends, the group's guard kills it.
fn run(alive: &PipeReader, prog: &Path, args: &[OsString], input: &[u8], limit: Duration) -> Result<(Option<i32>, String, String), (Failed, String)> {
    use std::os::unix::process::CommandExt;
    let cannot_start = |e| (Failed::Start, format!("cannot start `{}` ({e})", prog.display()));
    let group = Group(guard(alive, "kill -s KILL 0", prog).map_err(|e| (Failed::Guard, format!("cannot start `/bin/sh`, the guard of `{}` ({e})", prog.display())))?);
    // Joining the group happens before exec, while the child still holds the write end of
    // `alive`: if mukoz ends meanwhile, the guard's kill finds the program in the group.
    let mut child = Command::new(prog)
        .process_group(group.0.id() as i32)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(cannot_start)?;
    let (mut i, input) = (child.stdin.take().unwrap(), input.to_vec());
    std::thread::spawn(move || i.write_all(&input));
    let read = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = r.read_to_string(&mut s);
            s
        })
    };
    let (out, err) = (read(Box::new(child.stdout.take().unwrap())), read(Box::new(child.stderr.take().unwrap())));
    let pid = child.id() as libc::pid_t;
    // Whether the program has exited, without reaping it.
    let exited = || {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) == 0 && info.si_signo == libc::SIGCHLD }
    };
    let (start, mut done) = (Instant::now(), false);
    loop {
        if !done && exited() {
            done = true;
            group.kill();
        }
        if done && out.is_finished() && err.is_finished() {
            break;
        }
        if start.elapsed() > limit {
            group.kill();
            let _ = child.kill();
            let _ = child.wait();
            return Err((Failed::Late, format!("`{}` exceeded {} s", prog.display(), limit.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let status = child.wait().map_err(|e| (Failed::Start, format!("waiting for `{}`: {e}", prog.display())))?;
    Ok((status.code(), out.join().unwrap_or_default(), err.join().unwrap_or_default()))
}

/// Why `run` gave no answer.
#[derive(PartialEq)]
enum Failed {
    /// The limit passed (also when the output stays open, held by a process that left the group).
    Late,
    /// The program could not be started or waited for.
    Start,
    /// Its guard could not be started.
    Guard,
}

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

/// Locate and handshake both programs (`$MUKOZ_SAT_SOLVER` / `$MUKOZ_DRAT_CHECKER`, else next to
/// mukoz, else on PATH) and make the private proof directory.
fn tools() -> Result<Tools, Undecided> {
    let (alive, held) = std::io::pipe().map_err(|e| ("SOLVER_UNAVAILABLE", format!("creating the pipe that guards the solver and checker: {e}")))?;
    let solver = crate::emu::program_path("MUKOZ_SAT_SOLVER", "cadical");
    let solver_version = match run(&alive, &solver, &args(&["--version"]), b"", CALL_LIMIT) {
        Ok((Some(0), out, _)) => out.trim().to_string(),
        Ok((code, _, err)) => return Err(("SOLVER_UNAVAILABLE", format!("`{} --version` exited with {code:?}: {}", solver.display(), err.trim()))),
        Err((Failed::Guard, m)) => return Err(("SOLVER_UNAVAILABLE", m)),
        Err((_, m)) => return Err(("SOLVER_UNAVAILABLE", format!("{m}; install CaDiCaL or set MUKOZ_SAT_SOLVER"))),
    };
    let checker = crate::emu::program_path("MUKOZ_DRAT_CHECKER", "xiryu-kernel");
    match run(&alive, &checker, &args(&["--protocol"]), b"", CALL_LIMIT) {
        Ok((Some(0), out, _)) if out.trim() == CHECKER_PROTOCOL => {}
        Ok((code, out, _)) => return Err(("CHECKER_UNAVAILABLE", format!("`{} --protocol` exited with {code:?} and printed {:?}, not `{CHECKER_PROTOCOL}`", checker.display(), out.trim()))),
        Err((Failed::Guard, m)) => return Err(("CHECKER_UNAVAILABLE", m)),
        Err((_, m)) => return Err(("CHECKER_UNAVAILABLE", format!("{m}; install xiryu-kernel or set MUKOZ_DRAT_CHECKER"))),
    }
    let checker_sha256 = std::fs::read(&checker).map(|b| sha256_hex(&b)).map_err(|e| ("CHECKER_UNAVAILABLE", format!("reading `{}`: {e}", checker.display())))?;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!("mukoz-consistency-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&dir).map_err(|e| ("TEMP_DIR_UNAVAILABLE", format!("creating {}: {e}", dir.display())))?;
    // Removes the directory when mukoz ends, however it ends, before dropping `Tools` (which kills
    // it); PATH may lack `rm`. A second try covers a solver that creates its proof file there
    // while its own guard is killing it.
    let remover = guard(&alive, "PATH=$PATH:/bin:/usr/bin; rm -rf -- \"$0\" || { sleep 1; rm -rf -- \"$0\"; }", &dir).map_err(|e| {
        let _ = std::fs::remove_dir_all(&dir);
        ("TEMP_DIR_UNAVAILABLE", format!("starting the remover of {}: {e}", dir.display()))
    })?;
    Ok(Tools { solver, solver_version, checker, checker_sha256, dir, alive, _held: held, remover })
}

enum Answer {
    /// Values of variables 0..=n (index 0 unused).
    Sat(Vec<bool>),
    Unsat,
}

/// Time left for the next call, at most `CALL_LIMIT`.
fn limit(deadline: Instant) -> Result<Duration, Undecided> {
    match deadline.saturating_duration_since(Instant::now()) {
        Duration::ZERO => Err(("TIME_LIMIT", format!("the total time limit of {} s was reached", TOTAL_LIMIT.as_secs()))),
        d => Ok(d.min(CALL_LIMIT)),
    }
}

fn solve(t: &Tools, cnf: &str, proof: Option<&Path>, deadline: Instant) -> Result<Answer, Undecided> {
    let limit = limit(deadline)?;
    let mut a = args(&["-q", "--no-binary", "-t", &limit.as_secs().max(1).to_string(), "-"]);
    a.extend(proof.map(OsString::from));
    let (code, out, err) = run(&t.alive, &t.solver, &a, cnf.as_bytes(), limit).map_err(|(f, m)| (if f == Failed::Late { "SOLVER_LIMIT" } else { "SOLVER_UNAVAILABLE" }, m))?;
    match code {
        Some(20) => Ok(Answer::Unsat),
        Some(10) => {
            let mut model = Vec::new();
            for l in out.lines().filter_map(|l| l.strip_prefix("v ")).flat_map(str::split_whitespace).filter_map(|x| x.parse::<Lit>().ok()) {
                let v = l.unsigned_abs() as usize;
                if model.len() <= v {
                    model.resize(v + 1, false);
                }
                model[v] = l > 0;
            }
            Ok(Answer::Sat(model))
        }
        Some(0) => Err(("SOLVER_LIMIT", "the solver gave no answer within the time limit".into())),
        c => Err(("SOLVER_ERROR", format!("the solver exited with {c:?}: {}", err.trim()))),
    }
}

/// Re-solve `cnf` with a proof and have the checker verify it against the same bytes: the proof.
/// The checker reads a copy of exactly the bytes returned (stored and hashed), not the solver's file.
fn certify(t: &Tools, cnf: &str, deadline: Instant) -> Result<Vec<u8>, Undecided> {
    let proof = t.dir.join("proof.drat");
    let _ = std::fs::remove_file(&proof);
    if let Answer::Sat(_) = solve(t, cnf, Some(&proof), deadline)? {
        return Err(("SOLVER_ERROR", "the solver called the refuted claims satisfiable when asked for a proof".into()));
    }
    let size = std::fs::metadata(&proof).map_err(|e| ("SOLVER_ERROR", format!("reading the proof: {e}")))?.len();
    if size > MAX_PROOF_BYTES {
        return Err(("PROOF_LIMIT", format!("the proof has {size} bytes, more than {MAX_PROOF_BYTES}")));
    }
    // Read at most the limit + 1 bytes: a process that left the solver's group may still write.
    let mut bytes = Vec::new();
    std::fs::File::open(&proof).and_then(|f| f.take(MAX_PROOF_BYTES + 1).read_to_end(&mut bytes)).map_err(|e| ("SOLVER_ERROR", format!("reading the proof: {e}")))?;
    if bytes.len() as u64 > MAX_PROOF_BYTES {
        return Err(("PROOF_LIMIT", format!("the proof has more than {MAX_PROOF_BYTES} bytes")));
    }
    let checked = t.dir.join("checked.drat");
    let _ = std::fs::remove_file(&checked);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&checked)
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|e| ("TEMP_DIR_UNAVAILABLE", format!("writing the proof for the checker: {e}")))?;
    let a = vec![OsString::from("-"), checked.into_os_string()];
    match run(&t.alive, &t.checker, &a, cnf.as_bytes(), limit(deadline)?) {
        Ok((Some(0), out, _)) if out.trim() == VERIFIED => Ok(bytes),
        Ok((code, out, err)) => Err(("CERTIFICATE_REJECTED", format!("the checker exited with {code:?}: {}", format!("{} {}", out.trim(), err.trim()).trim()))),
        Err((f, m)) => Err((if f == Failed::Late { "CHECKER_LIMIT" } else { "CHECKER_UNAVAILABLE" }, m)),
    }
}

/// A SAT model must satisfy the CNF, and every claim encoded without fresh variables must evaluate
/// to `Ok(true)` under the unknowns' values in it; anything else is an internal inconsistency.
/// Such a claim was reduced without a fresh variable, so evaluating it takes no more steps than
/// its reduction did (`MAX_EVAL_STEPS` plus the reduced nodes).
fn check_model(ids: &[String], claims: &[&Expr], case: &Case, enc: &Encoded, cnf: &str, model: &[bool]) -> Result<(), Undecided> {
    let lit = |l: Lit| model.get(l.unsigned_abs() as usize).copied().unwrap_or(false) == (l > 0);
    let unsat = cnf.lines().skip(1).find(|c| !c.split_whitespace().filter_map(|x| x.parse::<Lit>().ok()).any(|l| l != 0 && lit(l)));
    if let Some(c) = unsat {
        return Err(("SOLVER_ERROR", format!("the solver's model falsifies the clause `{c}`")));
    }
    let mut env = case.values.clone();
    env.extend(enc.decode(lit));
    for (i, g) in enc.groups.iter().enumerate().filter(|(_, g)| !g.abstracted) {
        let r = expr::eval(claims[i], &EvalCtx { vars: &env, region_addrs: &BTreeMap::new() });
        if r != Ok(Value::Bool(true)) {
            let values: BTreeMap<&String, String> = env.iter().filter(|(k, _)| enc.unknowns.contains_key(*k)).map(|(k, v)| (k, v.to_string())).collect();
            return Err(("ENCODER_MISMATCH", format!("internal inconsistency: {} is {r:?} in the evaluator at {values:?}, a model of its exact encoding {}", ids[i], short(g.residual.to_string()))));
        }
    }
    Ok(())
}

fn short(s: String) -> String {
    const MAX: usize = 400;
    if s.chars().count() <= MAX { s } else { s.chars().take(MAX).collect::<String>() + "…" }
}

/// `mukoz consistency <suite.toml> [--gate] [--store <dir>]`: the `data` object (`--gate` only maps
/// the verdict to the exit code, in `cli`). Objects and the result record are written only when
/// `store` is given.
pub fn consistency(suite_path: &Path, store: Option<&Store>) -> Result<Json> {
    let deadline = Instant::now() + TOTAL_LIMIT;
    let suite = Suite::load(suite_path)?;
    let contract = Contract::load(&suite.contract_path)?;
    let ids = crate::judge::semantic_properties(&contract);
    let frames: Vec<Expr> = contract
        .state
        .keys()
        .filter(|s| !contract.modifies.contains(s))
        .map(|s| Expr::Binary(BinOp::Eq, Box::new(Expr::Path(vec!["after".into(), s.clone()])), Box::new(Expr::Path(vec!["before".into(), s.clone()]))))
        .collect();
    let claims: Vec<&Expr> = contract.ensures.iter().map(|c| &c.expr).chain(&frames).collect();
    let types = contract.post_env();
    let cases = match contract.boundary {
        Boundary::Routine => plan::generate(&contract, &suite, vec![], 0)?.cases,
        Boundary::Process => vec![],
    };

    let mut undecided: Vec<Json> = Vec::new();
    let mut conflict = Json::Null;
    let mut seen = HashSet::new();
    let (mut checked, mut with_abstraction) = (0, 0);
    let tools = match contract.boundary {
        Boundary::Process => Err(("UNSUPPORTED_FEATURE", "process-boundary contracts are not checked: their results come from the binding".into())),
        Boundary::Routine => tools(),
    };
    match tools {
        Err((reason, message)) => undecided.push(json!({ "reason": reason, "message": message })),
        Ok(t) => {
            for case in &cases {
                if limit(deadline).is_err() {
                    undecided.push(json!({ "reason": "TIME_LIMIT", "message": format!("{} of {} cases checked within {} s", checked, cases.len(), TOTAL_LIMIT.as_secs()) }));
                    break;
                }
                checked += 1;
                let undecided_case = |(reason, message): Undecided| json!({ "case_id": case.id, "reason": reason, "message": message });
                let enc = match bitblast::encode(&claims, &case.values, &types) {
                    Ok(e) => e,
                    Err(m) => {
                        undecided.push(undecided_case(("CNF_LIMIT", m)));
                        continue;
                    }
                };
                with_abstraction += enc.groups.iter().any(|g| g.abstracted) as usize;
                // Claims reduced to `true` cannot be part of a refutation.
                let all: Vec<usize> = (0..enc.groups.len()).filter(|&i| enc.groups[i].root != bitblast::TRUE).collect();
                let cnf = bitblast::dimacs(&enc, &all);
                if !seen.insert(sha256_hex(cnf.as_bytes())) {
                    continue;
                }
                match solve(&t, &cnf, None, deadline) {
                    Err(u) => undecided.push(undecided_case(u)),
                    Ok(Answer::Sat(model)) => {
                        if let Err(u) = check_model(&ids, &claims, case, &enc, &cnf, &model) {
                            undecided.push(undecided_case(u));
                            break;
                        }
                    }
                    Ok(Answer::Unsat) => {
                        // Deletion-based minimal core, earliest claims dropped first (untrusted: the
                        // certificate below is over exactly the claims that remain).
                        let mut core = all;
                        let mut i = 0;
                        while i < core.len() {
                            let mut trial = core.clone();
                            trial.remove(i);
                            match solve(&t, &bitblast::dimacs(&enc, &trial), None, deadline) {
                                Ok(Answer::Unsat) => core = trial,
                                _ => i += 1,
                            }
                        }
                        let cnf = bitblast::dimacs(&enc, &core);
                        match certify(&t, &cnf, deadline) {
                            Err(u) => undecided.push(undecided_case(u)),
                            Ok(proof) => {
                                let stored = match store {
                                    Some(st) => json!({ "cnf": st.put_object(cnf.as_bytes())?, "proof": st.put_object(&proof)? }),
                                    None => Json::Null,
                                };
                                conflict = json!({
                                    "case_id": case.id,
                                    "origin": case.origin,
                                    "values": case.values.iter().map(|(k, v)| (k.clone(), v.to_json())).collect::<serde_json::Map<_, _>>(),
                                    "core": core.iter().map(|&i| json!({
                                        "property": ids[i],
                                        "residual": short(enc.groups[i].residual.to_string()),
                                        "abstracted": enc.groups[i].abstracted,
                                    })).collect::<Vec<_>>(),
                                    "certificate": {
                                        "cnf_sha256": sha256_hex(cnf.as_bytes()),
                                        "cnf_vars": enc.vars,
                                        "cnf_clauses": cnf.lines().count() - 1,
                                        "proof_sha256": sha256_hex(&proof),
                                        "proof_bytes": proof.len(),
                                        "encoder": format!("{} (mukoz {})", bitblast::ENCODER, env!("CARGO_PKG_VERSION")),
                                        "solver": { "program": t.solver.display().to_string(), "version": t.solver_version },
                                        "checker": { "program": t.checker.display().to_string(), "protocol": CHECKER_PROTOCOL, "sha256": t.checker_sha256, "result": VERIFIED },
                                        "stored": stored,
                                    },
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let verdict = match (&conflict, undecided.is_empty()) {
        (Json::Null, true) => "NO_CONTRADICTION_FOUND",
        (Json::Null, false) => "UNDECIDED",
        _ => "CONTRADICTION",
    };
    let mut limitations = vec!["planned_cases_not_exhaustive", "regressions_not_included"];
    if with_abstraction > 0 {
        limitations.push("subterms_abstracted");
    }
    let total = undecided.len();
    undecided.truncate(MAX_LISTED);
    let mut data = json!({
        "schema": "mukoz.consistency/1",
        "verdict": verdict,
        "method": "solver_checked",
        "scope": {
            "contract": contract.id,
            "contract_digest": contract.digest,
            "suite": suite.id,
            "suite_digest": suite.digest,
            "quantification": "planned_cases_not_exhaustive",
            "cases_planned": cases.len(),
            "cases_checked": checked,
            "distinct_queries": seen.len(),
            "cases_with_abstraction": with_abstraction,
            "regressions_included": false,
        },
        "conflict": conflict,
        "undecided": undecided,
        "undecided_total": total,
        "limitations": limitations,
        "limits": { "call_seconds": CALL_LIMIT.as_secs(), "total_seconds": TOTAL_LIMIT.as_secs(), "max_clauses": bitblast::MAX_CLAUSES, "max_eval_steps": bitblast::MAX_EVAL_STEPS, "max_proof_bytes": MAX_PROOF_BYTES },
    });
    if let Some(st) = store {
        let id = format!("cons-{}", &sha256_hex(&serde_json::to_vec(&data)?)[..12]);
        data["id"] = json!(id);
        st.put_item(&id, &data)?;
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitblast::tests::{Gen, assign, claim, known, propagate, types};
    use crate::expr::{Ty, TypeEnv, ValEnv};
    use std::fmt::Write as _;

    /// The solver and checker, or None after a structured skip; with `MUKOZ_REQUIRE_SOLVER=1` a
    /// missing program fails the test instead.
    fn tools_or_skip() -> Option<Tools> {
        match tools() {
            Ok(t) => Some(t),
            Err((reason, message)) => {
                assert!(std::env::var_os("MUKOZ_REQUIRE_SOLVER").is_none_or(|v| v != "1"), "MUKOZ_REQUIRE_SOLVER=1: {reason}: {message}");
                eprintln!("{}", json!({ "skipped": reason, "message": message }));
                None
            }
        }
    }

    /// One claim's gate definitions with its unknowns' bits and its root's value given as units.
    struct Query {
        vars: i32,
        clauses: Vec<Vec<Lit>>,
        units: Vec<Lit>,
    }

    /// The queries that are UNSAT. All are solved at once (variables renamed apart); only when
    /// that is UNSAT is each solved alone.
    fn unsat(t: &Tools, queries: &[Query]) -> Vec<usize> {
        let sat = |qs: &[&Query]| {
            let (mut body, mut vars, mut n) = (String::new(), 0, 0);
            for q in qs {
                for c in q.clauses.iter().cloned().chain(q.units.iter().map(|u| vec![*u])) {
                    for l in c {
                        let _ = write!(body, "{} ", l.signum() * (l.abs() + vars));
                    }
                    body.push_str("0\n");
                    n += 1;
                }
                vars += q.vars;
            }
            match solve(t, &format!("p cnf {vars} {n}\n{body}"), None, Instant::now() + TOTAL_LIMIT) {
                Ok(Answer::Sat(_)) => true,
                Ok(Answer::Unsat) => false,
                Err(u) => panic!("{u:?}"),
            }
        };
        if sat(&queries.iter().collect::<Vec<_>>()) {
            return vec![];
        }
        (0..queries.len()).filter(|&i| !sat(&[&queries[i]])).collect()
    }

    /// The trusted direction of the encoder: for `samples` random values of the unknowns under
    /// which `e` evaluates to `Ok(v)`, its clauses with those values and the root equal to `v` are
    /// satisfiable (fresh variables can take the values of the subterms they replace).
    fn queries(g: &mut Gen, e: &Expr, known: &ValEnv, samples: usize) -> (bool, Vec<Query>) {
        let types = types();
        let enc = bitblast::encode(&[e], known, &types).unwrap();
        let grp = &enc.groups[0];
        let mut out = Vec::new();
        for _ in 0..samples {
            let (env, mut units) = assign(g, known, &types, &enc);
            if let Ok(Value::Bool(b)) = expr::eval(e, &EvalCtx { vars: &env, region_addrs: &BTreeMap::new() }) {
                units.push(if b { grp.root } else { -grp.root });
                out.push(Query { vars: enc.vars, clauses: grp.clauses.clone(), units });
            }
        }
        (grp.abstracted, out)
    }

    /// Over-approximation on random claims with `*`, division, shifts by unknown amounts and
    /// `forall` bounds that depend on unknowns (adapted from the review of ADR-35).
    #[test]
    fn encoding_never_loses_a_solution() {
        let Some(t) = tools_or_skip() else { return };
        let (mut g, types) = (Gen::new(99, true), types());
        let (mut all, mut srcs, mut abstracted) = (Vec::new(), Vec::new(), 0);
        for _ in 0..2400 {
            let e = claim(&mut g, &types);
            let known = known(&mut g);
            let (a, qs) = queries(&mut g, &e, &known, 4);
            abstracted += a as usize;
            srcs.extend(qs.iter().map(|_| e.to_string()));
            all.extend(qs);
        }
        assert!(abstracted > 600 && all.len() > 6000, "{abstracted} abstracted claims, {} queries", all.len());
        let bad: Vec<&String> = unsat(&t, &all).into_iter().map(|i| &srcs[i]).collect();
        assert!(bad.is_empty(), "solutions lost: {bad:#?}");
    }

    #[test]
    fn unsupported_subterms_and_errors_become_fresh_variables() {
        let t = tools_or_skip();
        let mut g = Gen::new(7, false);
        let known: ValEnv = [("input.k64".to_string(), Value::Bv(64, 0))].into();
        let mut all = Vec::new();
        for (src, abstracted) in [
            ("(result.a64 * bv64(2)) == bv64(4)", true),
            ("(result.a8 * result.b8) == bv8(6)", true),
            ("udiv(bv64(1), input.k64) == result.a64", true),
            ("shl(result.a64, result.b64) == bv64(0)", true),
            ("lshr(result.a8, result.b8) == result.a8", true),
            ("ite(input.k64 == bv64(0), result.a64 == bv64(1), udiv(bv64(1), input.k64) == result.a64)", false),
        ] {
            let e = expr::parse(src).unwrap();
            let (a, qs) = queries(&mut g, &e, &known, 64);
            assert_eq!(a, abstracted, "{src}");
            all.extend(qs);
        }
        if let Some(t) = t {
            assert_eq!(unsat(&t, &all), Vec::<usize>::new());
        }
    }

    /// The model of `(result.a8 + 1) == 0` that the encoding admits, found by trying every `a8`.
    fn model(broken: bool) -> (Encoded, String, Vec<bool>) {
        let e = expr::parse("(result.a8 + bv8(1)) == bv8(0)").unwrap();
        let types: TypeEnv = [("result.a8".to_string(), Ty::Bv(8))].into();
        bitblast::BREAK_CARRY.with(|m| m.set(broken));
        let enc = bitblast::encode(&[&e], &ValEnv::new(), &types).unwrap();
        bitblast::BREAK_CARRY.with(|m| m.set(false));
        let cnf = bitblast::dimacs(&enc, &[0]);
        let bits = &enc.unknowns["result.a8"];
        for x in 0..256u32 {
            let given: Vec<Lit> = std::iter::once(bitblast::TRUE).chain(bits.iter().enumerate().map(|(i, l)| if x >> i & 1 == 1 { *l } else { -*l })).collect();
            let val = propagate(enc.vars, &enc.groups[0].clauses, &given).unwrap();
            let root = enc.groups[0].root;
            if val[root.unsigned_abs() as usize] * root.signum() as i8 == 1 {
                let model = val.iter().map(|v| *v == 1).collect();
                return (enc, cnf, model);
            }
        }
        panic!("no model");
    }

    #[test]
    fn a_model_the_evaluator_rejects_is_an_encoder_mismatch() {
        let e = expr::parse("(result.a8 + bv8(1)) == bv8(0)").unwrap();
        let case = Case { paired_values: None, id: "bnd-00000".into(), origin: plan::Origin::Boundary, values: ValEnv::new(), filler_seed: 0 };
        let ids = ["c/sum".to_string()];
        let (enc, cnf, m) = model(false);
        assert_eq!(check_model(&ids, &[&e], &case, &enc, &cnf, &m), Ok(()));
        let (enc, cnf, m) = model(true);
        assert_eq!(check_model(&ids, &[&e], &case, &enc, &cnf, &m).map_err(|u| u.0), Err("ENCODER_MISMATCH"));
    }
}
