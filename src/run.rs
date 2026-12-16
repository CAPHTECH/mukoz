//! `check` and `replay`: plan → execute → judge → assess (docs/07).

use crate::emu::{self, Executor, Observation};
use crate::image::{self, Image, LinkOptions};
use crate::expr::{self, Value};
use crate::judge::{self, Admission, CaseClaim, Eval};
use crate::plan::{self, Case};
use crate::spec::{Binding, Contract, Entry, Format, Suite, sha256_hex};
use crate::store::Store;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use std::path::{Path, PathBuf};

pub const EVALUATOR_VERSION: &str = concat!("mukoz ", env!("CARGO_PKG_VERSION"));
const MAX_ARTIFACT: u64 = 64 << 20;
pub(crate) const CX_PER_PROPERTY: usize = 3;
pub(crate) const NATIVE_TIMEOUT_LIMIT: usize = 3;

pub(crate) struct InsnStats {
    pub cases: usize,
    pub min: u64,
    pub median: u64,
    pub max: u64,
    pub total: u64,
}

pub(crate) fn insn_stats(counts: &[u64]) -> Option<InsnStats> {
    if counts.is_empty() {
        return None;
    }
    let mut sorted = counts.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let lo = sorted[(n - 1) / 2];
    let hi = sorted[n / 2];
    let median = lo + (hi - lo) / 2;
    let total = sorted.iter().fold(0u64, |acc, &x| acc.saturating_add(x));
    Some(InsnStats { cases: n, min: sorted[0], median, max: sorted[n - 1], total })
}

pub struct Loaded {
    pub suite: Suite,
    pub contract: Contract,
    pub binding: Binding,
    /// The file under test: the artifact, or the entry module's file when a link file is used.
    pub artifact_path: PathBuf,
    pub artifact: Vec<u8>,
    /// Digest of everything executed (all modules when linked).
    pub artifact_digest: String,
    pub image: Image,
    pub modules: Vec<(String, PathBuf)>,
}

fn read_artifact(p: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(p).with_context(|| format!("artifact {}", p.display()))?;
    if meta.len() > MAX_ARTIFACT {
        bail!("artifact is {} bytes; limit is {MAX_ARTIFACT}", meta.len());
    }
    Ok(std::fs::read(p)?)
}

/// The suite's `[artifact]` checks of the file under test (②, ⑦; docs/13-design-review.md §3.4). They are
/// load-time errors like the other artifact checks of docs/06 6.1, not claims.
fn check_artifact(suite: &Suite, binding: &Binding, bytes: &[u8]) -> Result<()> {
    if (suite.max_bytes.is_some() || suite.sfi_profile.is_some() || suite.base_slot.is_some()) && binding.link.is_some() {
        bail!("UNSUPPORTED_FEATURE: [artifact] max_bytes, sfi_profile, base and slot check one artifact file, not the modules of a link file");
    }
    if let Some(max) = suite.max_bytes.filter(|m| bytes.len() as u64 > *m) {
        bail!("ARTIFACT_TOO_LARGE: the artifact is {} bytes; [artifact] max_bytes is {max}", bytes.len());
    }
    if let Some((base_path, slot)) = &suite.base_slot {
        let base = read_artifact(base_path)?;
        let end = slot.offset.checked_add(slot.len).filter(|e| *e <= base.len() as u64).ok_or_else(|| {
            anyhow!("USAGE: [artifact] slot {{ offset = {}, len = {} }} exceeds the base {} ({} bytes)", slot.offset, slot.len, base_path.display(), base.len())
        })?;
        if bytes.len() != base.len() {
            bail!("SLOT_MISMATCH: the artifact is {} bytes but the base {} is {}", bytes.len(), base_path.display(), base.len());
        }
        if let Some(i) = (0..bytes.len()).find(|&i| ((i as u64) < slot.offset || i as u64 >= end) && bytes[i] != base[i]) {
            bail!("SLOT_MISMATCH: byte 0x{i:x} lies outside the slot [0x{:x}, 0x{end:x}) and differs from the base (0x{:02x}, base 0x{:02x})", slot.offset, bytes[i], base[i]);
        }
    }
    if let Some(profile) = &suite.sfi_profile {
        if binding.target.isa != crate::spec::Isa::Aarch64 || binding.target.format != Format::Raw {
            bail!("UNSUPPORTED_FEATURE: [artifact] sfi_profile checks aarch64 raw targets only, not `{}`", binding.target.text);
        }
        if !binding.patches.is_empty() {
            bail!("UNSUPPORTED_FEATURE: [artifact] sfi_profile with [[patch]]: the profile would check the template, not the bytes each case runs");
        }
        crate::sfi::check_bytes(bytes, profile)?;
    }
    Ok(())
}

pub fn load(suite_path: &Path, artifact: Option<&Path>, module_overrides: &[(String, PathBuf)]) -> Result<Loaded> {
    let suite = Suite::load(suite_path)?;
    let contract = Contract::load(&suite.contract_path)?;
    let binding = Binding::load(&suite.binding_path, &contract, &emu::is_arg_or_result_reg)?;
    let given = || -> Result<PathBuf> {
        match artifact {
            Some(p) => Ok(p.to_path_buf()),
            None => suite.artifact_path.clone().ok_or_else(|| anyhow!("USAGE: no artifact: set [artifact] path in the suite or pass --artifact")),
        }
    };
    if !module_overrides.is_empty() && binding.link.is_none() {
        bail!("USAGE: --module needs a binding with a link file");
    }
    let stack_lo = image::layout(binding.target.isa).stack(binding.stack_bytes).0;
    let (image, artifact_path, bytes, digest, modules) = match (&binding.entry, &binding.link) {
        (Entry::Symbol(sym), Some(link)) => {
            let opts = LinkOptions { entry_override: artifact, module_overrides };
            let (img, used) = image::link(link, sym, binding.target.isa, &opts, &emu::is_arg_or_result_reg)?;
            let entry_mod = sym.split_once('.').map(|(m, _)| m).unwrap_or_default();
            let path = used.iter().find(|(n, _)| n == entry_mod).map(|(_, p)| p.clone()).unwrap_or_default();
            let bytes = std::fs::read(&path).unwrap_or_default();
            let mut digest_in: String = img.parts.iter().map(|(n, d)| format!("{n}={d}\n")).collect();
            if let Some(addr) = img.import_table_override {
                digest_in.push_str(&format!("import_table=0x{addr:x}\n"));
            }
            let digest = sha256_hex(digest_in.as_bytes());
            (img, path, bytes, digest, used)
        }
        (Entry::ElfEntry, None) if binding.target.format == Format::Elf => {
            let p = given()?;
            let b = read_artifact(&p)?;
            let native_only = suite.executors == ["native-process"];
            let img = if native_only { Image::elf_for_native(&b, binding.target.isa)? } else { Image::elf(&b, binding.target.isa, stack_lo)? };
            let d = sha256_hex(&b);
            (img, p, b, d, Vec::new())
        }
        (Entry::MachoEntry, None) if binding.target.format == Format::MachO => {
            let p = given()?;
            let b = read_artifact(&p)?;
            let img = Image::macho(&b, binding.target.isa)?;
            let d = sha256_hex(&b);
            (img, p, b, d, Vec::new())
        }
        (Entry::ObjectSymbol(sym), None) => {
            let p = given()?;
            let b = read_artifact(&p)?;
            let img = Image::elf_object(&b, binding.target.isa, sym)?;
            let d = sha256_hex(&b);
            (img, p, b, d, Vec::new())
        }
        (Entry::Offset(o), None) => {
            let p = given()?;
            let b = read_artifact(&p)?;
            let regions: Vec<(u64, u64)> = binding.code_regions.iter().map(|r| (r.offset, r.size)).collect();
            let img = Image::raw(&b, *o, &regions, binding.target.isa)?;
            let d = sha256_hex(&b);
            (img, p, b, d, Vec::new())
        }
        _ => bail!("BINDING_MISMATCH: entry and link do not fit together"),
    };
    check_artifact(&suite, &binding, &bytes)?;
    crate::patch::check(&binding, &suite.executors, &bytes)?;
    Ok(Loaded { suite, contract, binding, artifact_path, artifact: bytes, artifact_digest: digest, image, modules })
}

fn subject_context(l: &Loaded) -> String {
    let s = format!(
        "artifact={}\ncontract={}\nbinding={}\nsuite={}\ngenerator={}\nengine={}\nevaluator={}\n",
        l.artifact_digest,
        l.contract.digest,
        l.binding.digest,
        l.suite.digest,
        plan::GENERATOR_VERSION,
        emu::engine_id(),
        EVALUATOR_VERSION
    );
    sha256_hex(s.as_bytes())
}

pub(crate) fn values_json(case: &Case) -> serde_json::Value {
    serde_json::Value::Object(case.values.iter().map(|(k, v)| (k.clone(), v.to_json())).collect())
}

pub(crate) fn observed_json(l: &Loaded, case: &Case, obs: &Observation) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    if let Some(p) = &obs.process {
        let show = |b: &[u8]| json!({ "text": String::from_utf8_lossy(b), "hex": expr::hex(b), "len": b.len() });
        m.insert("exit_status".into(), json!(p.exit_status));
        m.insert("stdout".into(), show(&p.stdout));
        m.insert("stderr".into(), show(&p.stderr));
        for (name, (exists, data)) in &p.files {
            m.insert(format!("file.{name}"), json!({ "exists": exists, "text": String::from_utf8_lossy(data), "hex": expr::hex(data), "len": data.len() }));
        }
        m.insert("syscalls_executed".into(), json!(p.syscall_count));
        m.insert("last_syscalls".into(), json!(p.syscalls));
        let _ = case;
        return serde_json::Value::Object(m);
    }
    for (name, reg) in &l.binding.results {
        if let Some(raw) = obs.regs_out.get(reg) {
            let w = match l.contract.results.get(name).map(|v| v.ty) {
                Some(expr::Ty::Bv(w)) => w,
                _ => 64,
            };
            m.insert(format!("result.{name}"), Value::bv(w, *raw).to_json());
            m.insert(format!("register.{reg}"), json!(format!("0x{raw:016x}")));
        }
    }
    for r in &l.binding.regions {
        if let (Some(st), Some(bytes)) = (&r.observe_state, obs.regions_out.get(&r.name)) {
            m.insert(format!("after.{st}"), json!({ "hex": expr::hex(bytes), "len": bytes.len() }));
        }
    }
    let _ = case;
    serde_json::Value::Object(m)
}

/// How the executors of one run were set up (docs/03 3.5, docs/08 8.4 rule 3-4).
pub struct Platform {
    pub executors: Vec<String>,
    pub native: Option<String>,
    /// Ok(permit) or Err(reason code and detail) for the native executor.
    pub native_state: Option<Result<crate::policy::Permit, String>>,
    pub applied_isolation: Vec<&'static str>,
    pub probe_host: Option<String>,
    pub policy: Option<(String, String)>,
}

impl Platform {
    pub(crate) fn native_ok(&self) -> bool {
        matches!(self.native_state, Some(Ok(_)))
    }
    pub(crate) fn json(&self) -> serde_json::Value {
        let mut v = json!({
            "executors": self.executors,
            "host": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        });
        if self.executors.iter().any(|e| e == "emulated") {
            v["emulated"] = json!({ "engine": emu::engine_id(), "process_isolation": "separate process (protocol mukoz-emu/1)" });
        }
        if let Some(n) = &self.native {
            v[n.as_str()] = match &self.native_state {
                Some(Ok(p)) => json!({
                    "permitted_by": p.basis,
                    "isolation_required_by_policy": p.isolation_required,
                    "isolation_applied": self.applied_isolation,
                    "probe_host_id": self.probe_host,
                }),
                Some(Err(e)) => json!({ "not_run": e }),
                None => json!(null),
            };
        }
        if let Some((path, digest)) = &self.policy {
            v["policy"] = json!({ "path": path, "digest": digest });
        }
        v
    }
}

fn executed_files(l: &Loaded) -> Vec<PathBuf> {
    if l.modules.is_empty() { vec![l.artifact_path.clone()] } else { l.modules.iter().map(|(_, p)| p.clone()).collect() }
}

pub(crate) fn platform_for(l: &Loaded, store: &Store, policy_path: Option<&Path>) -> Result<Platform> {
    let executors = l.suite.executors.clone();
    let native = executors.iter().find(|e| e.starts_with("native-")).cloned();
    let mut p = Platform { executors, native: native.clone(), native_state: None, applied_isolation: Vec::new(), probe_host: None, policy: None };
    let Some(n) = native else { return Ok(p) };
    let policy = crate::policy::Policy::find(policy_path, &store.root)?;
    p.policy = policy.as_ref().map(|x| (x.path.display().to_string(), x.digest.clone()));
    let capable = match n.as_str() {
        "native-routine" => crate::native::host_can_execute(&l.binding),
        _ => crate::nproc::host_can_execute(&l.binding),
    };
    p.native_state = Some(match capable {
        Err(e) => Err(e),
        Ok(()) => {
            let probe = crate::host::current_probe(store);
            p.probe_host = probe["host_id"].as_str().map(str::to_string);
            let r = crate::policy::permit(policy.as_ref(), &n, &l.binding.target.text, &executed_files(l), &l.artifact_digest, &probe);
            if n == "native-routine" { r.and_then(|p| crate::native::gate(&probe).map(|_| p)) } else { r }
        }
    });
    Ok(p)
}

/// `independent` unless the suite says the subject is Mukoz itself; then `previous_version` when
/// the running executable is listed as the previous version in the checkers file, else `self`.
pub(crate) fn independence_of(suite: &Suite) -> Result<serde_json::Value> {
    let Some(path) = &suite.checkers_path else {
        return Ok(json!({ "value": "independent", "basis": "the subject is not Mukoz (no [selfcheck] in the suite)" }));
    };
    let text = std::fs::read_to_string(path).with_context(|| format!("checkers file {}", path.display()))?;
    let v: toml::Value = toml::from_str(&text).map_err(|e| anyhow!("CHECKERS_ERROR: {}: {e}", path.display()))?;
    if v.get("schema").and_then(|s| s.as_str()) != Some("mukoz.checkers/1") {
        bail!("CHECKERS_ERROR: {} must have schema = \"mukoz.checkers/1\"", path.display());
    }
    let exe = std::env::current_exe()?;
    let me = sha256_hex(&std::fs::read(&exe)?);
    let previous: Vec<(String, String)> = v
        .get("previous")
        .and_then(|p| p.as_array())
        .map(|a| a.iter().filter_map(|e| Some((e.get("version")?.as_str()?.to_string(), e.get("sha256")?.as_str()?.to_string()))).collect())
        .unwrap_or_default();
    Ok(match previous.iter().find(|(_, d)| *d == me) {
        Some((ver, _)) => json!({ "value": "previous_version", "checker_sha256": me, "checker_version": ver, "basis": format!("the running mukoz is listed as the previous version in {}", path.display()) }),
        None => json!({ "value": "self", "checker_sha256": me, "checker_version": EVALUATOR_VERSION, "previous_versions_listed": previous.len(), "basis": format!("the running mukoz is not listed in {}", path.display()) }),
    })
}

pub(crate) fn reason_code(e: &str) -> String {
    e.split(':').next().unwrap_or(e).to_string()
}

/// Claims from a native-routine observation: page-granular memory protection cannot establish
/// the byte-granular memory claim (docs/02 2.3), so a completed run leaves it NOT_EVALUATED; nor
/// can it see x18 (macOS does not preserve it), so the reserved-register claim stays NOT_EVALUATED.
pub(crate) fn native_routine_claims(l: &Loaded, case: &Case, obs: &Observation) -> Vec<CaseClaim> {
    let mut v = judge::judge_case(&l.contract, &l.binding, case, obs);
    for c in v.iter_mut() {
        let why = match c.property.as_str() {
            "machine.memory.access" => "native-routine detects out-of-bounds accesses only at page granularity",
            "machine.abi.reserved" => "native-routine does not observe x18",
            _ => continue,
        };
        if c.eval == Eval::SatisfiedInScope {
            c.eval = Eval::NotEvaluated;
            c.reason = Some("REQUIRED_CAPABILITY_UNAVAILABLE".into());
            c.detail = Some(json!({ "why": why }));
        }
    }
    v
}

/// Claims from a native-process observation: registers, memory accesses and system calls are
/// not observed, so the memory and effect claims stay NOT_EVALUATED unless the process crashed
/// (a crash is a violation; a clean exit is no guarantee). docs/09 9.8 item 6.
pub(crate) fn native_process_claims(l: &Loaded, case: &Case, obs: &Observation) -> Vec<CaseClaim> {
    let mut v = judge::judge_case(&l.contract, &l.binding, case, obs);
    for c in v.iter_mut() {
        if (c.property == "machine.memory.access" || c.property == "effects.no_forbidden") && c.eval == Eval::SatisfiedInScope {
            c.eval = Eval::NotEvaluated;
            c.reason = Some("REQUIRED_CAPABILITY_UNAVAILABLE".into());
            c.detail = Some(json!({ "why": "native-process observes only stdout/stderr, the exit status and the declared files" }));
        }
    }
    v
}

pub(crate) fn stop_class(s: &emu::Stop) -> &'static str {
    use emu::Stop::*;
    match s {
        Returned => "returned",
        BadReturn { .. } => "bad_return",
        Exited { .. } => "exited",
        MemoryViolation { .. } | LeftCode { .. } => "fault",
        InvalidInstruction { .. } => "invalid_instruction",
        ForbiddenEffect { .. } => "forbidden_effect",
        UnsupportedSyscall { .. } => "unsupported",
        OutputLimit { .. } => "output_limit",
        ReservedRegisterUsed { .. } => "reserved_register",
        BudgetExhausted { .. } | Timeout { .. } => "nonterminating",
        EngineError { .. } => "engine_error",
        SetupError { .. } => "setup_error",
    }
}

pub fn differential_property(native: &str) -> String {
    format!("differential.emulated_vs_{native}")
}

/// Compare one case across executors (docs/06 6.8). A difference whose cause is unknown is
/// INCONCLUSIVE with BACKEND_DIVERGENCE (it is not blamed on the subject); a difference that only
/// reflects what the native executor cannot observe is NOT_EVALUATED for that case.
pub(crate) fn compare(l: &Loaded, native: &str, e: &Observation, n: &Observation) -> CaseClaim {
    let prop = differential_property(native);
    let mk = |eval: Eval, reason: Option<&str>, detail: Option<serde_json::Value>| CaseClaim { property: prop.clone(), eval, reason: reason.map(str::to_string), detail };
    let (ce, cn) = (stop_class(&e.stop), stop_class(&n.stop));
    let both = || json!({ "emulated": { "stop": e.stop }, native: { "stop": n.stop } });
    if matches!(cn, "setup_error" | "engine_error") {
        return mk(Eval::Inconclusive, Some("NATIVE_EXECUTION_ERROR"), Some(both()));
    }
    if matches!(ce, "setup_error" | "engine_error") {
        return mk(Eval::Inconclusive, Some("EMULATED_EXECUTION_ERROR"), Some(both()));
    }
    if ce != cn && (ce == "nonterminating" || cn == "nonterminating") {
        return mk(Eval::NotEvaluated, Some("BUDGETS_DIFFER"), Some(both()));
    }
    if ce == "fault" && cn == "returned" {
        return mk(Eval::NotEvaluated, Some("BELOW_NATIVE_PAGE_GRANULARITY"), Some(both()));
    }
    if ce == "unsupported" {
        return mk(Eval::NotEvaluated, Some("EMULATED_UNSUPPORTED"), Some(both()));
    }
    if native == "native-routine" && cn == "returned" && (ce == "reserved_register" || (ce == "forbidden_effect" && !crate::native::OBSERVES_SYSCALLS)) {
        // x18 is not observed natively, and where Seatbelt refuses a system call with EPERM the
        // routine continues: outside what native-routine observes on this host.
        return mk(Eval::NotEvaluated, Some("OUTSIDE_NATIVE_ROUTINE_OBSERVATION"), Some(both()));
    }
    if native == "native-process" && matches!(ce, "forbidden_effect" | "fault") && cn == "exited" {
        // The effect model stopped a call the real kernel performs, or the byte-granular monitor
        // stopped an access the real process survives: outside what native-process observes.
        return mk(Eval::NotEvaluated, Some("OUTSIDE_NATIVE_PROCESS_OBSERVATION"), Some(both()));
    }
    if ce != cn {
        return mk(Eval::Inconclusive, Some("BACKEND_DIVERGENCE"), Some(both()));
    }
    if ce == "exited" || ce == "output_limit" {
        let mut diffs = Vec::new();
        if let (Some(a), Some(b)) = (&e.process, &n.process) {
            let show = |x: &[u8]| json!({ "text": String::from_utf8_lossy(x), "hex": expr::hex(x) });
            if a.exit_status != b.exit_status {
                diffs.push(json!({ "exit_status": { "emulated": a.exit_status, native: b.exit_status } }));
            }
            if ce == "exited" {
                for (k, x, y) in [("stdout", &a.stdout, &b.stdout), ("stderr", &a.stderr, &b.stderr)] {
                    if x != y {
                        diffs.push(json!({ k: { "emulated": show(x), native: show(y) } }));
                    }
                }
                for (name, fa) in &a.files {
                    let fb = b.files.get(name);
                    if Some(fa) != fb {
                        diffs.push(json!({ "file": name, "emulated": { "exists": fa.0, "data": show(&fa.1) }, native: fb.map(|f| json!({ "exists": f.0, "data": show(&f.1) })) }));
                    }
                }
            }
        }
        return if diffs.is_empty() { mk(Eval::SatisfiedInScope, None, None) } else { mk(Eval::Inconclusive, Some("BACKEND_DIVERGENCE"), Some(json!({ "differences": diffs }))) };
    }
    if ce != "returned" {
        return mk(Eval::SatisfiedInScope, None, None);
    }
    let info = emu::isa_info(l.binding.target.isa);
    let mut diffs = Vec::new();
    let mut regs: Vec<String> = l.binding.results.iter().map(|(_, r)| r.clone()).collect();
    regs.extend(info.callee_saved.iter().map(|r| r.to_string()));
    regs.sort();
    regs.dedup();
    for r in &regs {
        let (a, b) = (e.regs_out.get(r), n.regs_out.get(r));
        if a != b {
            diffs.push(json!({ "register": r, "emulated": a.map(|x| format!("0x{x:016x}")), native: b.map(|x| format!("0x{x:016x}")) }));
        }
    }
    if l.binding.target.isa == crate::spec::Isa::X86_64 && (e.flags_out ^ n.flags_out) & (1 << 10) != 0 {
        diffs.push(json!({ "flag": "DF", "emulated": e.flags_out >> 10 & 1, native: n.flags_out >> 10 & 1 }));
    }
    for (name, a) in &e.regions_out {
        let b = n.regions_out.get(name);
        if Some(a) != b {
            diffs.push(json!({ "region": name, "emulated": expr::hex(a), native: b.map(|x| expr::hex(x)) }));
        }
    }
    if diffs.is_empty() { mk(Eval::SatisfiedInScope, None, None) } else { mk(Eval::Inconclusive, Some("BACKEND_DIVERGENCE"), Some(json!({ "differences": diffs }))) }
}

pub struct CheckOpts<'a> {
    pub policy: Option<&'a Path>,
    pub suite: &'a Path,
    pub artifact: Option<&'a Path>,
    pub modules: &'a [(String, PathBuf)],
    pub fail_fast: bool,
    pub store: &'a Store,
}

pub fn check(o: &CheckOpts) -> Result<(serde_json::Value, Admission)> {
    let l = load(o.suite, o.artifact, o.modules)?;
    let target = l.binding.target.text.clone();
    let (regs, reg_na) = if l.suite.include_regressions { o.store.load_regressions(&l.contract, &target)? } else { (Vec::new(), 0) };
    if regs.len() > crate::store::REGRESSION_LIMIT {
        bail!(
            "REGRESSION_LIMIT_EXCEEDED: {} regression cases for {} / {target} (limit {}); prune explicitly with `mukoz regressions prune`, they are never thinned silently",
            regs.len(),
            l.contract.id,
            crate::store::REGRESSION_LIMIT
        );
    }
    let reg_ids: Vec<String> = regs.iter().map(|(id, _)| id.clone()).collect();
    let generated = plan::generate(&l.contract, &l.suite, regs.into_iter().map(|(id, c)| Case { id, ..c }).collect(), reg_na)?;
    o.store.put_object(&l.artifact)?;
    let context = subject_context(&l);
    let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    let run_id = format!("run-{}", &sha256_hex(format!("{context}{started}").as_bytes())[..12]);

    let exec = Executor {
        image: &l.image,
        contract: &l.contract,
        binding: &l.binding,
        insn_limit: l.suite.limits.instructions_per_case,
        timeout_ms: l.suite.limits.wall_ms_per_case,
        vary_placement: l.suite.vary_placement,
    };
    let need_stack = l.contract.security.stack_zeroed || l.contract.security.stack_secret_free;
    let need_pair = l.contract.security.paired();
    let mut properties = judge::machine_properties(&l.binding, &l.image.monitors);
    properties.extend(judge::semantic_properties(&l.contract));
    properties.extend(crate::security::properties(&l.contract));
    let mut platform = platform_for(&l, o.store, o.policy)?;
    let emulated = platform.executors.iter().any(|e| e == "emulated");
    let differential = emulated && platform.native.is_some();
    if differential {
        properties.push(differential_property(platform.native.as_deref().unwrap_or_default()));
    }
    let native_wall = match &platform.native_state {
        Some(Ok(p)) => p.max_wall_ms_per_case.map_or(l.suite.limits.wall_ms_per_case, |z| z.min(l.suite.limits.wall_ms_per_case)),
        _ => l.suite.limits.wall_ms_per_case,
    };

    let mut per_case: Vec<(String, Vec<CaseClaim>)> = Vec::new();
    let mut observations: Vec<Observation> = Vec::new();
    let mut security = crate::security::Checks::default();
    let mut divergent: Vec<(usize, Observation)> = Vec::new();
    let mut native_timeouts = 0usize;
    let native_process = platform.native.as_deref() == Some("native-process");
    let exe = if native_process { crate::nproc::executable(&l.binding, &l.image, &l.artifact) } else { Vec::new() };
    let mut skipped = 0;
    let total = generated.cases.len();
    for (i, case) in generated.cases.iter().enumerate() {
        let obs_e = emulated.then(|| crate::security::observe(&exec, case, l.contract.security));
        // A native case that does not finish costs the whole wall limit; after a few, the rest are
        // not run (NOT_EVALUATED, recorded) instead of stalling the check.
        let emulated_nonterminating = obs_e.as_ref().is_some_and(|e| stop_class(&e.stop) == "nonterminating");
        let native_skip: Option<&str> = if !platform.native_ok() {
            None
        } else if native_timeouts >= NATIVE_TIMEOUT_LIMIT {
            Some("NATIVE_TIMEOUT_LIMIT")
        } else if emulated_nonterminating {
            Some("EMULATED_NONTERMINATING")
        } else {
            None
        };
        let obs_n = if platform.native_ok() && native_skip.is_none() {
            let (obs, applied) = if native_process {
                let r = crate::nproc::run(&exe, &l.contract, &l.binding, case, native_wall);
                (r.obs, r.applied_isolation)
            } else {
                let r = crate::native::run(&l.image, &l.binding, case, l.suite.vary_placement, native_wall);
                (r.obs, r.applied_isolation)
            };
            platform.applied_isolation = applied;
            if matches!(obs.stop, emu::Stop::Timeout { .. }) {
                native_timeouts += 1;
            }
            Some(obs)
        } else {
            None
        };
        let mut claims = match (&obs_e, &obs_n) {
            (Some(e), _) => judge::judge_case(&l.contract, &l.binding, case, e),
            (None, Some(n)) if native_process => native_process_claims(&l, case, n),
            (None, Some(n)) => native_routine_claims(&l, case, n),
            (None, None) => {
                let why = native_skip.map(str::to_string).or_else(|| platform.native_state.as_ref().and_then(|r| r.as_ref().err()).cloned()).unwrap_or_default();
                properties
                    .iter()
                    .filter(|p| !judge::is_conditional(p) && p.as_str() != crate::security::PROP_STACK_ZEROED)
                    .map(|p| CaseClaim { property: p.clone(), eval: Eval::NotEvaluated, reason: Some(reason_code(&why)), detail: Some(json!({ "why": why })) })
                    .collect()
            }
        };
        if differential {
            let native = platform.native.clone().unwrap_or_default();
            claims.push(match (&obs_e, &obs_n) {
                (Some(e), Some(n)) => {
                    let c = compare(&l, &native, e, n);
                    if c.eval == Eval::Inconclusive && divergent.len() < CX_PER_PROPERTY {
                        divergent.push((i, n.clone()));
                    }
                    c
                }
                _ => {
                    let why = native_skip.map(str::to_string).or_else(|| platform.native_state.as_ref().and_then(|r| r.as_ref().err()).cloned()).unwrap_or_default();
                    CaseClaim { property: differential_property(&native), eval: Eval::NotEvaluated, reason: Some(reason_code(&why)), detail: Some(json!({ "why": why })) }
                }
            });
        }
        let pairs = if emulated {
            crate::security::pairs(&l.contract, &l.suite, case, i.saturating_sub(generated.stats.regression_cases))
        } else {
            Vec::new()
        };
        security.evaluate(&l, &exec, case, obs_e.as_ref(), &pairs, &mut claims);
        let failed = claims.iter().any(|c| c.eval == Eval::Violated);
        per_case.push((case.id.clone(), claims));
        let obs = match (obs_e, obs_n) {
            (Some(e), _) => e,
            (None, Some(n)) => n,
            (None, None) => emu::Observation::empty(emu::Stop::SetupError { error: "not executed".into() }),
        };
        observations.push(obs);
        if failed && o.fail_fast {
            skipped = total - i - 1;
            break;
        }
    }
    let mut summaries = judge::aggregate(&properties, &per_case, skipped);
    let generated_total = total + generated.stats.excluded_by_requires;
    let (mut admission, mut reasons) = judge::admit(&summaries, total, generated_total, l.suite.limits.min_admitted_cases);
    reasons.extend(unsupported_sites(&generated.cases, &observations));
    // docs/03 3.6 rule 4: emulated results count only with a valid EngineQualification.
    let qualification = if emulated {
        let (q, ran_now, ok) = crate::qualify::ensure(o.store, l.binding.target.isa);
        if let Err(e) = &ok {
            admission = Admission::Hold;
            reasons.insert(0, e.clone());
        }
        json!({
            "qualified": ok.is_ok(),
            "run_during_this_check": ran_now,
            "test_set": q["test_set"],
            "vectors": q["vectors"],
            "native_cross_check_passed": q["native_cross_check"]["passed"],
            "unsupported_by_engine": q["unsupported_by_engine"],
            "record": format!("host/{}.json", crate::qualify::record_name(l.binding.target.isa)),
        })
    } else {
        json!(null)
    };

    // Counterexamples: up to CX_PER_PROPERTY per violated property.
    let mut findings = Vec::new();
    let mut new_regressions = 0;
    let mut regressions_not_stored = 0;
    for s in summaries.iter_mut().filter(|s| s.evaluation == Eval::Violated) {
        for (idx, (case_id, claims)) in per_case.iter().enumerate() {
            if s.counterexamples.len() >= CX_PER_PROPERTY {
                break;
            }
            let Some(c) = claims.iter().find(|c| c.property == s.property && c.eval == Eval::Violated) else { continue };
            let case = &generated.cases[idx];
            let obs = &observations[idx];
            let cx_id = format!("cx-{}", &sha256_hex(format!("{run_id}{case_id}{}", s.property).as_bytes())[..12]);
            let mut finding = json!({
                "counterexample_id": cx_id,
                "property": s.property,
                "case_id": case_id,
                "case_origin": case.origin,
                "inputs": values_json(case),
                "stop": obs.stop,
                "reason": c.reason,
                "detail": c.detail,
                "observed": if matches!(obs.stop, emu::Stop::Returned | emu::Stop::Exited { .. }) || obs.process.is_some() { observed_json(&l, case, obs) } else { json!(null) },
                "monitors": obs.monitors,
                "instructions_executed": obs.instructions,
                "recent_instructions": obs.recent.iter().rev().take(16).rev().collect::<Vec<_>>(),
            });
            let mut item = json!({
                "kind": "counterexample",
                "id": cx_id,
                "run_id": run_id,
                "subject_context": context,
                "suite": std::fs::canonicalize(o.suite)?.display().to_string(),
                "artifact": { "path": std::fs::canonicalize(&l.artifact_path)?.display().to_string(), "digest": l.artifact_digest },
                "modules": l.modules.iter().map(|(n, p)| json!({ "name": n, "path": std::fs::canonicalize(p).map(|p| p.display().to_string()).unwrap_or_default() })).collect::<Vec<_>>(),
                "contract": { "id": l.contract.id, "digest": l.contract.digest },
                "binding": { "id": l.binding.id, "digest": l.binding.digest },
                "target": l.binding.target.text,
                "property": s.property,
                "failure_predicate": c.reason,
                "case": { "id": case_id, "origin": case.origin, "values": values_json(case), "filler_seed": format!("0x{:016x}", case.filler_seed) },
                "registers_in": obs.regs_in.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                "registers_out": obs.regs_out.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
                "stop": obs.stop,
                "detail": c.detail,
                "recent_instructions": obs.recent,
                "execution_platform": platform.json(),
                "executor": if emulated { "emulated" } else { platform.native.as_deref().unwrap_or_default() },
            });
            crate::security::attach_pair(case, c, &mut finding, &mut item);
            o.store.put_item(&cx_id, &item)?;
            match o.store.add_regression(&l.contract, &target, case, &cx_id, item.get("paired_case")) {
                Ok(true) => new_regressions += 1,
                Ok(false) => {}
                // The verdict stands; the case that could not be kept is counted, not dropped silently.
                Err(e) if e.to_string().starts_with("REGRESSION_LIMIT_EXCEEDED") => regressions_not_stored += 1,
                Err(e) => return Err(e),
            }
            s.counterexamples.push(cx_id);
            // One inline finding per violated property (each property's first counterexample);
            // the rest are reached through the claim's counterexample ids.
            if !findings.iter().any(|f: &serde_json::Value| f["property"] == json!(s.property)) {
                findings.push(finding);
            }
        }
    }

    // Divergences: evidence for the differential claim (inspect with `show`).
    let mut divergences = Vec::new();
    for (idx, n) in &divergent {
        let case = &generated.cases[*idx];
        let e = &observations[*idx];
        let native = platform.native.clone().unwrap_or_default();
        let c = per_case[*idx].1.iter().find(|c| c.property == differential_property(&native)).cloned();
        let dv_id = format!("dv-{}", &sha256_hex(format!("{run_id}{}", case.id).as_bytes())[..12]);
        let side = |o: &Observation| json!({
            "stop": o.stop,
            "registers_out": o.regs_out.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
            "flags_out": format!("0x{:x}", o.flags_out),
            "regions_out": o.regions_out.iter().map(|(k, v)| (k.clone(), json!(expr::hex(v)))).collect::<serde_json::Map<_, _>>(),
        });
        let item = json!({
            "kind": "divergence",
            "id": dv_id,
            "run_id": run_id,
            "subject_context": context,
            "property": differential_property(&native),
            "reason": c.as_ref().and_then(|c| c.reason.clone()),
            "detail": c.as_ref().and_then(|c| c.detail.clone()),
            "case": { "id": case.id, "origin": case.origin, "values": values_json(case), "filler_seed": format!("0x{:016x}", case.filler_seed) },
            "registers_in": e.regs_in.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>(),
            "emulated": side(e),
            native.as_str(): side(n),
            "recent_instructions_emulated": e.recent,
            "note": "the cause (subject, binding, ABI, engine or CPU) is not determined; this is not a counterexample against the contract",
        });
        o.store.put_item(&dv_id, &item)?;
        divergences.push(dv_id);
    }
    if let Some(s) = summaries.iter_mut().find(|s| s.property.starts_with("differential.")) {
        s.counterexamples = divergences.clone();
    }

    let completed = per_case.len();
    let failed_cases = per_case.iter().filter(|(_, c)| c.iter().any(|x| x.eval == Eval::Violated)).count();
    let mut limitations = vec!["enumerated_cases_not_exhaustive".to_string()];
    match (&platform.native, platform.native_ok()) {
        (None, _) => limitations.push("emulated_only_not_native_execution".into()),
        (Some(n), false) => limitations.push(format!("{n}_not_run")),
        (Some(n), true) if n == "native-routine" => limitations.push("native_routine_memory_checks_page_granular_only".into()),
        (Some(_), true) => limitations.push("native_process_observes_only_streams_exit_status_and_declared_files".into()),
    }
    if native_timeouts >= NATIVE_TIMEOUT_LIMIT {
        limitations.push(format!("native_cases_stopped_after_{NATIVE_TIMEOUT_LIMIT}_timeouts"));
    }
    if regressions_not_stored > 0 {
        limitations.push(format!(
            "regression_limit_reached_{regressions_not_stored}_new_cases_not_stored (limit {}; prune with `mukoz regressions prune`)",
            crate::store::REGRESSION_LIMIT
        ));
    }
    if !l.suite.include_regressions {
        limitations.push("regression_cases_excluded".into());
    }
    if skipped > 0 {
        limitations.push(format!("fail_fast_skipped_{skipped}_cases"));
    }
    if let Some(n) = generated.stats.boundary_product_exceeded_at {
        limitations.push(format!(
            "boundary_product_reduced_to_one_variable_at_a_time: product reached {n} cases, over max_cases/2 = {}",
            (l.suite.limits.max_cases / 2).max(1)
        ));
    }
    if generated.stats.excluded_by_requires > 0 {
        limitations.push(format!("requires_excluded_{}_of_{generated_total}_generated_cases", generated.stats.excluded_by_requires));
    }
    if l.contract.security.trace_oblivious {
        limitations.push("trace_oblivious_isa_level_only".into());
    }
    if need_stack {
        limitations.push("stack_check_emulated_only".into());
    }
    // docs/06 6.9: who checked whom.
    let independence = independence_of(&l.suite)?;
    if independence["value"] == "self" && admission == Admission::AcceptWithinScope {
        let allowed = crate::policy::Policy::find(o.policy, &o.store.root)?.is_some_and(|p| p.allow_self_accept);
        if !allowed {
            admission = Admission::Hold;
            reasons.push(
                "SELF_CHECK_ONLY: the checker is the same Mukoz version as the subject (docs/06 6.9); \
                 rerun with a previous version listed in the suite's checkers file, or set allow_self_accept in policy.toml"
                    .into(),
            );
        }
    }
    // Code coverage & unexercised-path security audit (Mukoz Enterprise; observed by the emulator's instruction hook).
    #[cfg(feature = "enterprise")]
    let (coverage, warnings) = if emulated {
        crate::enterprise::coverage::compute_coverage(&l, &observations)
    } else {
        (json!(null), Vec::new())
    };
    #[cfg(not(feature = "enterprise"))]
    let (coverage, warnings) = (json!(null), Vec::<String>::new());
    let emu_insns: Vec<u64> = if emulated {
        observations
            .iter()
            .filter(|o| !matches!(o.stop, emu::Stop::SetupError { .. } | emu::Stop::EngineError { .. }))
            .map(|o| o.instructions)
            .collect()
    } else {
        Vec::new()
    };
    let mut data = json!({
        "run_id": run_id,
        "execution": "completed",
        "assessment": {
            "edition": crate::EDITION,
            "admission": admission,
            "reasons": reasons,
            "context_match": true,
            "release_authorized": false,
            "independence": independence,
            "subject_context": context,
            "scope": {
                "contract": l.contract.id,
                "binding": l.binding.id,
                // The inputs of `subject_context`, so a signed check output names them (docs/08 8.8).
                "contract_digest": l.contract.digest,
                "binding_digest": l.binding.digest,
                "suite_digest": l.suite.digest,
                "evaluator": EVALUATOR_VERSION,
                "target": target,
                "artifact": { "path": l.artifact_path.display().to_string(), "digest": l.artifact_digest, "bytes": l.artifact.len() },
                "modules": l.image.parts.iter().map(|(n, d)| {
                    let m = l.image.modules.iter().find(|m| &m.name == n);
                    json!({ "name": n, "digest": d, "base": m.map(|m| format!("0x{:x}", m.base)), "bytes": m.map(|m| m.size) })
                }).collect::<Vec<_>>(),
                "monitors": l.image.monitors.iter().map(|m| json!({ "symbol": m.symbol, "contract": m.contract.id })).collect::<Vec<_>>(),
                "platform": platform.json(),
                "engine_qualification": qualification,
                "quantification": "enumerated_cases_not_exhaustive",
                "generator": plan::GENERATOR_VERSION,
                "cases_planned": total,
                "cases_completed": completed,
                "cases_failed": failed_cases,
                "cases_skipped": skipped,
                "plan_stats": generated.stats,
                "input_summary": plan::input_summary(&generated.cases),
                "regression_cases_run": reg_ids.len().min(completed),
                "new_regression_cases": new_regressions,
            },
            "limitations": limitations,
        },
        "coverage": coverage,
        "warnings": warnings,
        "claims": summaries,
        "findings": findings,
    });
    if need_pair {
        data["assessment"]["scope"]["security_pairs_evaluated"] = json!(security.evaluated);
        data["assessment"]["scope"]["security_pairs_skipped_no_distinct_secret"] = json!(security.skipped);
    }
    if let Some(st) = insn_stats(&emu_insns) {
        data["instruction_stats"] = json!({
            "cases": st.cases,
            "min": st.min,
            "median": st.median,
            "max": st.max,
            "total": st.total,
        });
    }
    o.store.put_item(&run_id, &json!({ "kind": "run", "data": data }))?;
    Ok((data, admission))
}

/// One line per instruction the executor could not run (docs/11): where, its word, how many cases
/// stopped there, the first of them and the input ranges of those cases, so the cause is named
/// without bisecting the artifact with further checks. Most cases first.
pub(crate) fn unsupported_sites(cases: &[Case], observations: &[Observation]) -> Vec<String> {
    let mut sites: Vec<((&str, Option<&str>), Vec<usize>)> = Vec::new();
    for (i, o) in observations.iter().enumerate() {
        if let emu::Stop::InvalidInstruction { pc_offset, word } = &o.stop {
            let key = (pc_offset.as_str(), word.as_deref());
            match sites.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => v.push(i),
                None => sites.push((key, vec![i])),
            }
        }
    }
    sites.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    sites
        .into_iter()
        .map(|((at, word), idx)| {
            let subset: Vec<Case> = idx.iter().map(|&i| cases[i].clone()).collect();
            let ranges: Vec<String> = plan::input_summary(&subset)
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| match v["type"].as_str() {
                            Some("bytes") => format!("{k} len {}..{}", v["len_min"], v["len_max"]),
                            Some("bool") => format!("{k} true {} / false {}", v["true"], v["false"]),
                            _ => format!("{k} {}..{}", v["min"].as_str().unwrap_or("?"), v["max"].as_str().unwrap_or("?")),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let word = word.map(|w| format!(", word {w}")).unwrap_or_default();
            format!("UNSUPPORTED_INSTRUCTION at {at}{word}: stopped {} cases (first {}; {})", idx.len(), cases[idx[0]].id, ranges.join(", "))
        })
        .collect()
}

fn case_from_obj(l: &Loaded, obj: &serde_json::Value) -> Result<Case> {
    let mut values = expr::ValEnv::new();
    let vals = obj["values"].as_object().ok_or_else(|| anyhow!("counterexample has no values"))?;
    for (prefix, m) in [("input", &l.contract.inputs), ("before", &l.contract.state)] {
        for (name, vt) in m {
            let key = format!("{prefix}.{name}");
            let v = vals.get(&key).and_then(|j| Value::from_json(vt.ty, j)).ok_or_else(|| anyhow!("counterexample value `{key}` does not fit the current contract"))?;
            values.insert(key, v);
        }
    }
    let seed = obj["filler_seed"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
    Ok(Case { paired_values: None, id: obj["id"].as_str().unwrap_or("replay").to_string(), origin: plan::Origin::Regression, values, filler_seed: seed })
}

fn case_from_item(l: &Loaded, item: &serde_json::Value) -> Result<Case> {
    case_from_obj(l, &item["case"])
}

fn load_for_item(item: &serde_json::Value) -> Result<Loaded> {
    let suite_path = PathBuf::from(item["suite"].as_str().unwrap_or_default());
    let art = PathBuf::from(item["artifact"]["path"].as_str().unwrap_or_default());
    let modules: Vec<(String, PathBuf)> = item["modules"]
        .as_array()
        .map(|a| a.iter().filter_map(|m| Some((m["name"].as_str()?.to_string(), PathBuf::from(m["path"].as_str()?)))).collect())
        .unwrap_or_default();
    load(&suite_path, Some(&art), &modules)
}

pub(crate) fn requires_hold(contract: &Contract, values: &expr::ValEnv) -> bool {
    let empty = std::collections::BTreeMap::new();
    contract.requires.iter().all(|r| matches!(expr::eval(&r.expr, &expr::EvalCtx { vars: values, region_addrs: &empty }), Ok(Value::Bool(true))))
}

fn size_of(v: &Value) -> u128 {
    match v {
        Value::Bv(_, x) => *x as u128,
        Value::Bool(b) => *b as u128,
        Value::Bytes(b) => (b.len() as u128) << 64 | b.iter().map(|x| *x as u128).sum::<u128>(),
    }
}

/// Smaller candidates for one value, smallest first (docs/06 6.10: toward 0, boundary values,
/// short byte strings).
fn candidates(v: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    match v {
        Value::Bv(w, x) => {
            for c in [0, 1, 2, x >> 32, x >> 16, x >> 8, x >> 1, x.saturating_sub(1), x & 0xff, x & 0xffff, x & 0xffff_ffff] {
                if c < *x {
                    out.push(Value::bv(*w, c));
                }
            }
        }
        Value::Bool(true) => out.push(Value::Bool(false)),
        Value::Bool(false) => {}
        Value::Bytes(b) => {
            let n = b.len();
            let mut add = |x: Vec<u8>| out.push(Value::Bytes(x));
            if n > 0 {
                add(Vec::new());
                add(b[..n / 2].to_vec());
                add(b[n / 2..].to_vec());
                add(b[..n - 1].to_vec());
                add(b[1..].to_vec());
                // Same length, simpler bytes: each byte toward the smallest byte already present.
                let lo = *b.iter().min().unwrap();
                if b.iter().any(|x| *x != lo) {
                    add(vec![lo; n]);
                }
            }
        }
    }
    let cur = size_of(v);
    out.retain(|c| size_of(c) < cur);
    out.sort_by_key(size_of);
    out.dedup_by(|a, b| a == b);
    out
}

/// Greedy shrinking of a counterexample (docs/06 6.10). A candidate is kept only if `requires`
/// still holds and the same property is violated for the same reason; contract, binding and
/// expected values are never changed.
pub fn shrink(store: &Store, cx_id: &str, budget: usize) -> Result<serde_json::Value> {
    let item = store.get_item(cx_id)?;
    if item["kind"] != "counterexample" {
        bail!("`{cx_id}` is not a counterexample");
    }
    let l = load_for_item(&item)?;
    let ref_l = if item["property"] == "equivalence.outputs" && item.get("reference").is_some() {
        Some(crate::compare::load_reference_from_item(&item["reference"])?)
    } else {
        None
    };
    let property = item["property"].as_str().unwrap_or_default().to_string();
    let lookup_prop = property
        .strip_prefix("candidate/")
        .or_else(|| property.strip_prefix("reference/"))
        .unwrap_or(&property)
        .to_string();
    let reason = item["failure_predicate"].clone();
    let exec = Executor { image: &l.image, contract: &l.contract, binding: &l.binding, insn_limit: l.suite.limits.instructions_per_case, timeout_ms: l.suite.limits.wall_ms_per_case, vary_placement: l.suite.vary_placement };
    let mut case = case_from_item(&l, &item)?;
    let mut alt = if crate::security::is_paired_property(&lookup_prop) {
        let other = case_from_obj(&l, &item["paired_case"])?;
        if !crate::security::valid_pair(&l.contract, &case, &other) {
            bail!("REPLAY_MISMATCH: invalid recorded security pair");
        }
        Some(other)
    } else { None };
    let cost = if alt.is_some() { 2 } else { 1 };
    if alt.is_some() && budget < cost {
        bail!("USAGE: shrinking a security pair needs a budget of at least two executions");
    }
    let mut executions = cost;
    let evaluate = |c: &Case, other: Option<&Case>| {
        let spec = crate::spec::SecuritySpec {
            trace_oblivious: lookup_prop == crate::security::PROP_TRACE_OBLIVIOUS,
            stack_secret_free: lookup_prop == crate::security::PROP_STACK_SECRET_FREE,
            stack_zeroed: lookup_prop == crate::security::PROP_STACK_ZEROED,
        };
        let obs = crate::security::observe(&exec, c, spec);
        let mut claims = judge::judge_case(&l.contract, &l.binding, c, &obs);
        if spec.stack_zeroed {
            claims.push(crate::security::judge_stack_zeroed(&obs, &l.contract, c));
        }
        if let Some(alt) = other {
            let obs_b = crate::security::observe(&exec, alt, spec);
            claims.push(if spec.trace_oblivious {
                crate::security::judge_trace_oblivious(&l, &exec, c, alt, &obs, &obs_b, false)
            } else {
                crate::security::judge_stack_secret_free(c, alt, &obs, &obs_b)
            });
        }
        if let Some(rl) = &ref_l {
            let ref_exec = Executor {
                image: &rl.image,
                contract: &rl.contract,
                binding: &rl.binding,
                insn_limit: rl.suite.limits.instructions_per_case,
                timeout_ms: rl.suite.limits.wall_ms_per_case,
                vary_placement: rl.suite.vary_placement,
            };
            let ref_obs = ref_exec.run(c);
            claims.push(crate::compare::eval_equivalence(rl, &l, c, &ref_obs, &obs));
        }
        claims.into_iter()
            .find(|x| (x.property == property || x.property == lookup_prop) && x.eval == Eval::Violated && json!(x.reason) == reason)
            .map(|claim| (obs, claim))
    };
    let Some(mut witness) = evaluate(&case, alt.as_ref()) else {
        bail!("REPLAY_MISMATCH: `{cx_id}` does not reproduce on the recorded subject; nothing to shrink");
    };
    let mut steps = Vec::new();
    let mut exhausted = false;
    'outer: loop {
        let mut changed = false;
        let keys: Vec<String> = case.values.keys().cloned().collect();
        for k in keys {
            for second in [false, true] {
                let current = if second {
                    let Some(other) = &alt else { continue };
                    if other.values[&k] == case.values[&k] { continue; }
                    &other.values[&k]
                } else {
                    &case.values[&k]
                };
                let mut smaller = candidates(current);
                if alt.is_some() && let Value::Bytes(bytes) = current && bytes.iter().any(|&b| b != 0) {
                    smaller.push(Value::Bytes(vec![0; bytes.len()]));
                }
                for cand in smaller {
                    if executions + cost > budget {
                        exhausted = true;
                        break 'outer;
                    }
                    let mut trial = case.clone();
                    let mut trial_alt = alt.clone();
                    if let Some(other) = &mut trial_alt {
                        if other.values[&k] == trial.values[&k] {
                            // Public inputs (and unchanged secrets) move together.
                            other.values.insert(k.clone(), cand.clone());
                            trial.values.insert(k.clone(), cand.clone());
                        } else {
                            let (target, peer) = if second { (&mut *other, &mut trial) } else { (&mut trial, &mut *other) };
                            target.values.insert(k.clone(), cand.clone());
                            if let (Value::Bytes(b), Some(Value::Bytes(p))) = (&cand, peer.values.get_mut(&k)) {
                                p.truncate(b.len());
                            }
                        }
                        if !crate::security::valid_pair(&l.contract, &trial, other) { continue; }
                    } else {
                        trial.values.insert(k.clone(), cand.clone());
                    }
                    if !requires_hold(&l.contract, &trial.values) { continue; }
                    executions += cost;
                    if let Some(result) = evaluate(&trial, trial_alt.as_ref()) {
                        witness = result;
                        let mut step = json!({ "variable": k, "from": case.values[&k].to_json(), "to": trial.values[&k].to_json() });
                        if let (Some(old), Some(new)) = (&alt, &trial_alt) {
                            step["paired_from"] = old.values[&k].to_json();
                            step["paired_to"] = new.values[&k].to_json();
                        }
                        steps.push(step);
                        case = trial;
                        alt = trial_alt;
                        changed = true;
                        break;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    // Store the shrunk case as a counterexample of its own (and as a regression case).
    let (obs, c) = witness;
    let mut key = format!("{cx_id}shrunk{}", values_json(&case));
    if let Some(other) = &alt {
        key.push_str(&values_json(other).to_string());
    }
    let new_id = format!("cx-{}", &sha256_hex(key.as_bytes())[..12]);
    let mut new_item = item.clone();
    new_item["id"] = json!(new_id);
    new_item["shrunk_from"] = json!(cx_id);
    new_item["case"] = json!({ "id": format!("{}-shrunk", case.id), "origin": "shrink", "values": values_json(&case), "filler_seed": format!("0x{:016x}", case.filler_seed) });
    new_item["stop"] = json!(obs.stop);
    new_item["detail"] = json!(c.detail);
    if let Some(other) = &alt {
        new_item["paired_case"]["values"] = values_json(other);
    }
    new_item["registers_in"] = json!(obs.regs_in.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>());
    new_item["registers_out"] = json!(obs.regs_out.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:016x}")))).collect::<serde_json::Map<_, _>>());
    new_item["recent_instructions"] = json!(obs.recent);
    new_item["observed"] = if matches!(obs.stop, emu::Stop::Returned | emu::Stop::Exited { .. }) || obs.process.is_some() { observed_json(&l, &case, &obs) } else { json!(null) };
    store.put_item(&new_id, &new_item)?;
    let added = store.add_regression(&l.contract, &l.binding.target.text, &case, &new_id, new_item.get("paired_case"))?;
    let mut result = json!({
        "counterexample_id": new_id,
        "shrunk_from": cx_id,
        "property": property,
        "failure_predicate": reason,
        "inputs": values_json(&case),
        "steps": steps,
        "executions": executions,
        "budget": budget,
        "completed": !exhausted,
        "search": "greedy per variable: toward 0 / small values for bit-vectors, false for booleans, shorter or uniform byte strings; a step is kept only when requires holds and the same property fails for the same reason",
        "regression_case_added": added,
    });
    if let Some(other) = &alt {
        result["paired_inputs"] = values_json(other);
    }
    Ok(result)
}

pub fn replay(store: &Store, cx_id: &str, artifact: Option<&Path>) -> Result<serde_json::Value> {
    let item = store.get_item(cx_id)?;
    if item["kind"] != "counterexample" {
        bail!("`{cx_id}` is not a counterexample");
    }
    let suite_path = PathBuf::from(item["suite"].as_str().unwrap_or_default());
    let art = match artifact {
        Some(a) => a.to_path_buf(),
        None => PathBuf::from(item["artifact"]["path"].as_str().unwrap_or_default()),
    };
    let modules: Vec<(String, PathBuf)> = item["modules"]
        .as_array()
        .map(|a| a.iter().filter_map(|m| Some((m["name"].as_str()?.to_string(), PathBuf::from(m["path"].as_str()?)))).collect())
        .unwrap_or_default();
    // With a link file, keep the recorded modules except the one --artifact replaces.
    let l = load(&suite_path, Some(&art), &modules.iter().filter(|_| artifact.is_none()).cloned().collect::<Vec<_>>())?;
    let case = case_from_item(&l, &item)?;
    let property = item["property"].as_str().unwrap_or_default();
    let lookup_prop = property
        .strip_prefix("candidate/")
        .or_else(|| property.strip_prefix("reference/"))
        .unwrap_or(property);
    let need_trace = l.contract.security.trace_oblivious || lookup_prop == crate::security::PROP_TRACE_OBLIVIOUS;
    let need_stack = l.contract.security.stack_zeroed
        || l.contract.security.stack_secret_free
        || lookup_prop == crate::security::PROP_STACK_ZEROED
        || lookup_prop == crate::security::PROP_STACK_SECRET_FREE;
    let exec = Executor { image: &l.image, contract: &l.contract, binding: &l.binding, insn_limit: l.suite.limits.instructions_per_case, timeout_ms: l.suite.limits.wall_ms_per_case, vary_placement: l.suite.vary_placement };
    let obs = exec.run_with_trace(&case, if need_trace { emu::TraceMode::Full } else { emu::TraceMode::Off }, need_stack);
    let mut claims = judge::judge_case(&l.contract, &l.binding, &case, &obs);
    if l.contract.security.stack_zeroed || lookup_prop == crate::security::PROP_STACK_ZEROED {
        claims.push(crate::security::judge_stack_zeroed(&obs, &l.contract, &case));
    }
    if crate::security::is_paired_property(lookup_prop) && item.get("paired_case").is_some() {
        let alt = case_from_obj(&l, &item["paired_case"])?;
        let alt_obs = exec.run_with_trace(&alt, if need_trace { emu::TraceMode::Full } else { emu::TraceMode::Off }, need_stack);
        if l.contract.security.trace_oblivious || lookup_prop == crate::security::PROP_TRACE_OBLIVIOUS {
            claims.push(crate::security::judge_trace_oblivious(&l, &exec, &case, &alt, &obs, &alt_obs, true));
        }
        if l.contract.security.stack_secret_free || lookup_prop == crate::security::PROP_STACK_SECRET_FREE {
            claims.push(crate::security::judge_stack_secret_free(&case, &alt, &obs, &alt_obs));
        }
    }
    if property == "equivalence.outputs" && item.get("reference").is_some() {
        let rl = crate::compare::load_reference_from_item(&item["reference"])?;
        let ref_exec = Executor {
            image: &rl.image,
            contract: &rl.contract,
            binding: &rl.binding,
            insn_limit: rl.suite.limits.instructions_per_case,
            timeout_ms: rl.suite.limits.wall_ms_per_case,
            vary_placement: rl.suite.vary_placement,
        };
        let ref_obs = ref_exec.run(&case);
        claims.push(crate::compare::eval_equivalence(&rl, &l, &case, &ref_obs, &obs));
    }
    let target_claim = claims.iter().find(|c| c.property == property || c.property == lookup_prop);
    let same_subject = item["artifact"]["digest"] == json!(l.artifact_digest) && item["contract"]["digest"] == json!(l.contract.digest) && item["binding"]["digest"] == json!(l.binding.digest);
    Ok(json!({
        "counterexample_id": cx_id,
        "property": property,
        "same_artifact_contract_binding": same_subject,
        "artifact": { "path": l.artifact_path.display().to_string(), "digest": l.artifact_digest },
        "property_now": target_claim.map(|c| c.eval),
        "meaning": if same_subject { "replay on the original subject" } else { "regression check on a changed subject; passing means only that this counterexample no longer reproduces" },
        "stop": obs.stop,
        "observed": if matches!(obs.stop, emu::Stop::Returned | emu::Stop::Exited { .. }) || obs.process.is_some() { observed_json(&l, &case, &obs) } else { json!(null) },
        "monitors": obs.monitors,
        "claims": claims.iter().map(|c| json!({ "property": c.property, "evaluation": c.eval, "reason": c.reason, "detail": c.detail })).collect::<Vec<_>>(),
        "recent_instructions": obs.recent,
    }))
}

pub(crate) fn platform_show(store: &Store) -> serde_json::Value {
    let quals: serde_json::Map<String, serde_json::Value> =
        ["x86_64", "aarch64"].iter().filter_map(|i| store.get_host(&format!("qualification-{i}")).map(|q| (i.to_string(), q))).collect();
    json!({
        "host": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "mukoz": EVALUATOR_VERSION,
        "edition": crate::EDITION,
        "probe": store.get_host("probe").unwrap_or(json!(null)),
        "engine_qualification": quals,
        "targets": {
            "routine": ["x86_64/raw/sysv-x86_64/none", "aarch64/raw/aapcs64/none", "aarch64/raw/apple-arm64/none"],
            "process": ["x86_64/raw/sysv-x86_64/linux", "x86_64/elf/sysv-x86_64/linux", "aarch64/raw/aapcs64/linux", "aarch64/elf/aapcs64/linux"],
        },
        "note": "`probe` is null until `mukoz platform probe` (or a check that needs it) ran with this store",
    })
}

pub(crate) fn regressions_list(store: &Store, suite_path: &Path) -> Result<serde_json::Value> {
    let suite = Suite::load(suite_path)?;
    let c = Contract::load(&suite.contract_path)?;
    let b = Binding::load(&suite.binding_path, &c, &emu::is_arg_or_result_reg)?;
    let items = store.list_regressions(&c, &b.target.text)?;
    Ok(json!({ "contract": c.id, "target": b.target.text, "total": items.len(), "items": items }))
}

pub(crate) fn regressions_prune(store: &Store, suite_path: &Path, id: &str) -> Result<serde_json::Value> {
    let suite = Suite::load(suite_path)?;
    let c = Contract::load(&suite.contract_path)?;
    let b = Binding::load(&suite.binding_path, &c, &emu::is_arg_or_result_reg)?;
    store.prune_regression(&c, &b.target.text, id)?;
    Ok(json!({ "pruned": id, "logged_to": "regressions/prune-log.jsonl" }))
}
