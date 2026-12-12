//! `mukoz consistency` (ADR-35) on contracts and suites copied from kervex `slots/`
//! (`fixtures/consistency/`). Tests that need CaDiCaL and xiryu-kernel find them as mukoz does
//! (`$MUKOZ_SAT_SOLVER` / `$MUKOZ_DRAT_CHECKER`, else on PATH); when one is missing they print a
//! structured skip and check nothing (with `MUKOZ_REQUIRE_SOLVER=1` they fail instead). The tests of
//! missing or lying programs always run what they can.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const CHAR_WIDTH: &str = "fixtures/consistency/char_width/suite.toml";
const WIDE: &str = "fixtures/consistency/char_width/wide/suite.toml";
const CURSOR: &str = "fixtures/consistency/line_editor_cursor/suite.toml";
const FRAME: &str = "fixtures/consistency/frame/suite.toml";

fn tempdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mukoz-consistency-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// `mukoz consistency <args>` with extra environment: exit code and envelope.
fn consistency(args: &[&str], env: &[(&str, &Path)]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).arg("consistency").args(args).envs(env.iter().copied()).current_dir(env!("CARGO_MANIFEST_DIR")).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(v["ok"], true, "{v:#}");
    (out.status.code().unwrap(), v)
}

/// The program mukoz would use, if it exists.
fn program(env: &str, name: &str) -> Option<PathBuf> {
    std::env::var_os(env).map(PathBuf::from).or_else(|| on_path(name))
}

fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(name)).find(|p| p.is_file())
}

/// The program, or None after a structured skip (a failure with `MUKOZ_REQUIRE_SOLVER=1`).
fn required(env: &str, name: &str, reason: &str) -> Option<PathBuf> {
    let p = program(env, name);
    if p.is_none() {
        let skip = serde_json::json!({ "skipped": reason, "need": format!("{name} on PATH or {env}") });
        assert!(std::env::var_os("MUKOZ_REQUIRE_SOLVER").is_none_or(|v| v != "1"), "MUKOZ_REQUIRE_SOLVER=1: {skip}");
        eprintln!("{skip}");
    }
    p
}

fn checker() -> Option<PathBuf> {
    required("MUKOZ_DRAT_CHECKER", "xiryu-kernel", "CHECKER_UNAVAILABLE")
}

fn tools() -> Option<PathBuf> {
    required("MUKOZ_SAT_SOLVER", "cadical", "SOLVER_UNAVAILABLE")?;
    checker()
}

/// A solver that answers UNSAT to everything and writes a proof that proves nothing.
fn lying_solver(dir: &Path) -> PathBuf {
    script(&dir.join("lying-solver"), "[ \"$1\" = --version ] && { echo lying-solver 0; exit 0; }\ncat >/dev/null\nfor a; do p=$a; done\n[ \"$p\" != - ] && echo 0 > \"$p\"\necho 's UNSATISFIABLE'\nexit 20\n")
}

/// An executable `/bin/sh` script with this body.
fn script(p: &Path, body: &str) -> PathBuf {
    std::fs::write(p, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    p.to_path_buf()
}

/// Whether `cond` holds within 5 s.
fn eventually(cond: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !cond() {
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    true
}

fn alive(pid: &str) -> bool {
    Command::new("kill").args(["-0", pid]).stderr(std::process::Stdio::null()).status().unwrap().success()
}

/// A certified contradiction between the named claims; the stored CNF and proof objects are
/// accepted by a separate run of the checker. The conflict, or None after a skip.
fn assert_certified(suite: &str, tag: &str, core: &[&str]) -> Option<Value> {
    let checker = tools()?;
    let store = tempdir(tag);
    let (code, v) = consistency(&[suite, "--gate", "--store", store.to_str().unwrap()], &[]);
    let d = &v["data"];
    assert_eq!((code, d["verdict"].as_str()), (11, Some("CONTRADICTION")), "{d:#}");
    let c = &d["conflict"];
    let got: Vec<&str> = c["core"].as_array().unwrap().iter().map(|x| x["property"].as_str().unwrap()).collect();
    assert_eq!(got, core, "{c:#}");
    assert!(c["core"].as_array().unwrap().iter().all(|x| x["abstracted"] == false && ["result.", "after."].iter().any(|u| x["residual"].as_str().unwrap().contains(u))), "{c:#}");
    let cert = &c["certificate"];
    assert_eq!(cert["checker"]["result"], "VERIFIED (UNSAT)");
    let objects = store.join("objects");
    assert_eq!(cert["stored"]["cnf"], cert["cnf_sha256"]);
    let out = Command::new(&checker).arg(objects.join(cert["stored"]["cnf"].as_str().unwrap())).arg(objects.join(cert["stored"]["proof"].as_str().unwrap())).output().unwrap();
    assert_eq!((out.status.code(), String::from_utf8_lossy(&out.stdout).trim()), (Some(0), "VERIFIED (UNSAT)"));
    let shown = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(["show", d["id"].as_str().unwrap(), "--store", store.to_str().unwrap()]).output().unwrap();
    let shown: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["data"]["verdict"], "CONTRADICTION", "{shown:#}");
    Some(c.clone())
}

/// The case of a char_width conflict is one of the appended regional-indicator code points.
fn assert_regional_indicator(c: Option<Value>) {
    let Some(c) = c else { return };
    let cp = u64::from_str_radix(c["values"]["input.cp"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert!((0x1f1e6..=0x1f1ff).contains(&cp), "{c:#}");
}

#[test]
fn char_width_with_wide_regional_indicators_contradicts_the_classification() {
    assert_regional_indicator(assert_certified(CHAR_WIDTH, "root", &["tty.char_width/display_width_classification", "tty.char_width/regional_indicator_wide"]));
}

#[test]
fn wide_module_with_wide_regional_indicators_contradicts_its_classification() {
    assert_regional_indicator(assert_certified(WIDE, "wide", &["tty.char_width.wide/is_wide_classification", "tty.char_width.wide/regional_indicator_wide"]));
}

/// Frame claims are checked: state outside `modifies` cannot change; once it is modifiable the
/// same ensures is satisfiable.
#[test]
fn an_ensures_that_changes_unmodified_state_contradicts_its_frame_claim() {
    let Some(c) = assert_certified(FRAME, "frame", &["counter.bump/changes_count", "counter.bump/frame.count"]) else { return };
    assert_eq!(c["case_id"], "bnd-00000", "{c:#}");
    let dir = tempdir("frame-modifies");
    let contract = std::fs::read_to_string("fixtures/consistency/frame/contract.toml").unwrap().replace("boundary = \"routine\"\n", "boundary = \"routine\"\nmodifies = [\"count\"]\n");
    std::fs::write(dir.join("contract.toml"), contract).unwrap();
    std::fs::copy(FRAME, dir.join("suite.toml")).unwrap();
    let (code, v) = consistency(&[dir.join("suite.toml").to_str().unwrap(), "--gate"], &[]);
    assert_eq!((code, v["data"]["verdict"].as_str()), (0, Some("NO_CONTRADICTION_FOUND")), "{v:#}");
}

#[test]
fn kill_to_end_is_not_a_contradiction() {
    if tools().is_none() {
        return;
    }
    let (code, v) = consistency(&[CURSOR, "--gate"], &[]);
    let d = &v["data"];
    assert_eq!((code, d["verdict"].as_str()), (0, Some("NO_CONTRADICTION_FOUND")), "{d:#}");
    assert_eq!(d["scope"]["cases_checked"], d["scope"]["cases_planned"]);
    assert_eq!(d["scope"]["cases_with_abstraction"], 0);
    assert!(d["conflict"].is_null() && d["undecided_total"] == 0, "{d:#}");
}

#[test]
fn api_data_equals_the_cli_data() {
    if tools().is_none() {
        return;
    }
    let (_, v) = consistency(&[CHAR_WIDTH], &[]);
    assert_eq!(mukoz::api::consistency(Path::new(CHAR_WIDTH), None).unwrap(), v["data"]);
}

#[test]
fn a_missing_solver_or_checker_is_undecided() {
    let dir = tempdir("missing");
    let (code, v) = consistency(&[CHAR_WIDTH, "--gate"], &[("MUKOZ_SAT_SOLVER", &dir.join("no-such-solver"))]);
    assert_eq!((code, v["data"]["verdict"].as_str(), v["data"]["undecided"][0]["reason"].as_str()), (10, Some("UNDECIDED"), Some("SOLVER_UNAVAILABLE")), "{v:#}");
    let solver = lying_solver(&dir);
    let (code, v) = consistency(&[CHAR_WIDTH, "--gate"], &[("MUKOZ_SAT_SOLVER", &solver), ("MUKOZ_DRAT_CHECKER", Path::new("/usr/bin/false"))]);
    assert_eq!((code, v["data"]["verdict"].as_str(), v["data"]["undecided"][0]["reason"].as_str()), (10, Some("UNDECIDED"), Some("CHECKER_UNAVAILABLE")), "{v:#}");
}

/// An UNSAT answer is never believed: the checker rejects the lying solver's proof of a satisfiable suite.
#[test]
fn a_rejected_proof_is_undecided() {
    if checker().is_none() {
        return;
    }
    let solver = lying_solver(&tempdir("lying"));
    let (code, v) = consistency(&[CURSOR, "--gate"], &[("MUKOZ_SAT_SOLVER", &solver)]);
    let d = &v["data"];
    assert_eq!((code, d["verdict"].as_str(), d["undecided"][0]["reason"].as_str()), (10, Some("UNDECIDED"), Some("CERTIFICATE_REJECTED")), "{d:#}");
}

/// A file on PATH that is not executable is not the program: the next one is used.
#[test]
fn a_non_executable_program_on_path_is_skipped() {
    let Some(checker) = tools() else { return };
    let solver = program("MUKOZ_SAT_SOLVER", "cadical").unwrap();
    let (stale, real) = (tempdir("path-stale"), tempdir("path-real"));
    std::fs::write(stale.join("cadical"), "#!/bin/sh\necho stale\n").unwrap();
    std::fs::set_permissions(stale.join("cadical"), std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&solver, real.join("cadical")).unwrap();
    let path = std::env::join_paths([&stale, &real]).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(["consistency", CHAR_WIDTH])
        .env_remove("MUKOZ_SAT_SOLVER")
        .env("MUKOZ_DRAT_CHECKER", checker)
        .env("PATH", path)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["data"]["verdict"], "CONTRADICTION", "{v:#}");
}

/// Processes a solver leaves behind, holding its output open or not, are killed with it and do not
/// hold up the call: its own answer is used (here an UNSAT without a proof file).
#[test]
fn a_solver_leaves_no_processes_behind() {
    if checker().is_none() {
        return;
    }
    let dir = tempdir("leftovers");
    let (solver, pids) = (dir.join("solver"), dir.join("pids"));
    script(&solver, &format!("[ \"$1\" = --version ] && {{ echo leftovers 0; exit 0; }}\ncat >/dev/null\nsleep 30 &\necho $! >> {0}\nsleep 30 >/dev/null 2>&1 &\necho $! >> {0}\nexit 20\n", pids.display()));
    let (_, v) = consistency(&[FRAME], &[("MUKOZ_SAT_SOLVER", &solver)]);
    assert_eq!(v["data"]["undecided"][0]["reason"], "SOLVER_ERROR", "{v:#}");
    let pids: Vec<String> = std::fs::read_to_string(&pids).unwrap().lines().map(str::to_string).collect();
    assert!(pids.len() >= 2);
    assert!(eventually(|| !pids.iter().any(|p| alive(p))), "still running: {pids:?}");
}

/// However mukoz ends, SIGKILL included, the checker it runs (which has no time limit of its own)
/// and the private directory holding the proof do not outlive it: a checker that would sleep for
/// 30 s is gone within 5 s. The signal goes to mukoz's process group, as Ctrl-C and Kervex's
/// timeout send it. A catchable signal still ends mukoz with that signal. A run that ends normally
/// has removed the directory when it exits. PATH holds only what the fake programs use, not `rm`.
#[test]
fn a_killed_run_leaves_no_processes_or_files_behind() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let dir = tempdir("killed");
    let (solver, pid) = (lying_solver(&dir), dir.join("pid"));
    let checker = script(&dir.join("checker"), &format!("[ \"$1\" = --protocol ] && {{ echo 'xiryu-kernel protocol 2'; exit 0; }}\n[ -n \"$REJECT\" ] && exit 1\necho $$ > {}\nexec sleep 30\n", pid.display()));
    let (tmp, bin) = (tempdir("killed-tmp"), tempdir("killed-bin"));
    for name in ["cat", "sleep"] {
        std::os::unix::fs::symlink(on_path(name).unwrap(), bin.join(name)).unwrap();
    }
    let left = || std::fs::read_dir(&tmp).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>();
    let mukoz = |reject: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mukoz"));
        c.args(["consistency", FRAME]).process_group(0).env("PATH", &bin).env("TMPDIR", &tmp).env("MUKOZ_SAT_SOLVER", &solver).env("MUKOZ_DRAT_CHECKER", &checker).env("REJECT", reject).current_dir(env!("CARGO_MANIFEST_DIR"));
        // Whatever the environment ignores, mukoz starts with the default actions.
        unsafe { c.pre_exec(|| { for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] { libc::signal(s, libc::SIG_DFL); } Ok(()) }) };
        c
    };
    let out = mukoz("1").output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["data"]["undecided"][0]["reason"], "CERTIFICATE_REJECTED", "{v:#}");
    assert_eq!(left(), Vec::<std::ffi::OsString>::new());
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGKILL] {
        let _ = std::fs::remove_file(&pid);
        let mut run = mukoz("").stdout(std::process::Stdio::null()).spawn().unwrap();
        assert!(eventually(|| std::fs::read_to_string(&pid).is_ok_and(|p| p.ends_with('\n'))), "signal {sig}: the checker did not start");
        let p = std::fs::read_to_string(&pid).unwrap().trim().to_string();
        let private = tmp.join(&left()[0]);
        assert_eq!(std::fs::read_dir(&private).unwrap().count(), 2, "signal {sig}: the proof and its copy are in {}", private.display());
        unsafe { libc::kill(-(run.id() as libc::pid_t), sig) };
        assert_eq!(run.wait().unwrap().signal(), Some(sig));
        assert!(eventually(|| !alive(&p) && left().is_empty()), "signal {sig}: checker {p} alive: {}, left in TMPDIR: {:?}", alive(&p), left());
    }
}

/// A process-boundary contract is UNSUPPORTED_FEATURE before any program is started.
#[test]
fn a_process_contract_starts_no_program() {
    let dir = tempdir("process");
    let ran = dir.join("ran");
    let solver = script(&dir.join("solver"), &format!("touch {}\nexit 1\n", ran.display()));
    let (code, v) = consistency(&["examples/hello/suite.x86_64.elf.toml", "--gate"], &[("MUKOZ_SAT_SOLVER", &solver)]);
    assert_eq!((code, v["data"]["undecided"][0]["reason"].as_str()), (10, Some("UNSUPPORTED_FEATURE")), "{v:#}");
    assert!(!ran.exists(), "the solver was started");
}
