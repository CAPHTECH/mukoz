//! Contract / Binding / Suite files (docs/04).

use crate::expr::{self, CheckCtx, Expr, Ty, TypeEnv};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn sha256_hex(b: &[u8]) -> String {
    expr::hex(&Sha256::digest(b))
}

/// Read a TOML file, reject unknown fields via serde, and compute a digest of
/// its canonical JSON form (sorted keys).
fn load<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<(T, String)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let raw: toml::Value = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let canon = serde_json::to_vec(&serde_json::to_value(&raw)?)?;
    let parsed: T = toml::from_str(&text).with_context(|| format!("validating {}", path.display()))?;
    Ok((parsed, sha256_hex(&canon)))
}

// ---------------------------------------------------------------- contract

#[derive(Deserialize, Debug, Clone)]
#[serde(untagged)]
pub enum VarDecl {
    Simple(String),
    Table(VarTable),
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct VarTable {
    #[serde(rename = "type")]
    pub ty: String,
    pub max_len: Option<u64>,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VarType {
    pub ty: Ty,
    pub max_len: u64,
    pub secret: bool,
}

impl VarDecl {
    fn resolve(&self, name: &str) -> Result<VarType> {
        let (t, max_len, secret) = match self {
            VarDecl::Simple(s) => (s.as_str(), None, false),
            VarDecl::Table(t) => (t.ty.as_str(), t.max_len, t.secret),
        };
        let ty = Ty::parse(t).ok_or_else(|| anyhow!("CONTRACT_TYPE_ERROR: `{name}` has unknown type `{t}`"))?;
        if ty == Ty::Bytes && max_len.is_none() {
            bail!("CONTRACT_GAP: bytes variable `{name}` needs max_len");
        }
        Ok(VarType { ty, max_len: max_len.unwrap_or(0), secret })
    }
}

#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecuritySpec {
    #[serde(default)]
    pub trace_oblivious: bool,
    #[serde(default)]
    pub stack_secret_free: bool,
    #[serde(default)]
    pub stack_zeroed: bool,
}

impl SecuritySpec {
    pub fn paired(self) -> bool {
        self.trace_oblivious || self.stack_secret_free
    }

    pub fn any(self) -> bool {
        self.paired() || self.stack_zeroed
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ContractFile {
    schema: String,
    id: String,
    boundary: String,
    #[serde(default)]
    modifies: Vec<String>,
    #[serde(default)]
    inputs: BTreeMap<String, VarDecl>,
    #[serde(default)]
    state: BTreeMap<String, VarDecl>,
    #[serde(default)]
    results: BTreeMap<String, VarDecl>,
    #[serde(default)]
    requires: Vec<CondFile>,
    #[serde(default)]
    ensures: Vec<CondFile>,
    effects: EffectsFile,
    termination: TerminationFile,
    #[serde(default)]
    security: Option<SecuritySpec>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct CondFile {
    id: Option<String>,
    expr: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct EffectsFile {
    allow: Vec<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct TerminationFile {
    kind: String,
}

#[derive(Debug, Clone)]
pub struct Cond {
    pub id: String,
    pub src: String,
    pub expr: Expr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    Routine,
    Process,
}

/// Effects a process contract may allow (docs/12). `exit` is always allowed.
pub const PROCESS_EFFECTS: &[&str] = &["read", "write", "open", "close", "lseek"];

#[derive(Debug, Clone)]
pub struct Contract {
    pub id: String,
    pub digest: String,
    pub boundary: Boundary,
    pub effects: Vec<String>,
    pub inputs: BTreeMap<String, VarType>,
    pub state: BTreeMap<String, VarType>,
    pub results: BTreeMap<String, VarType>,
    pub modifies: Vec<String>,
    pub requires: Vec<Cond>,
    pub ensures: Vec<Cond>,
    pub security: SecuritySpec,
}

impl Contract {
    pub fn load(path: &Path) -> Result<Contract> {
        let (f, digest): (ContractFile, _) = load(path)?;
        if f.schema != "mukoz.contract/1" {
            bail!("unsupported contract schema `{}`", f.schema);
        }
        let boundary = match f.boundary.as_str() {
            "routine" => Boundary::Routine,
            "process" => Boundary::Process,
            b => bail!("UNSUPPORTED_FEATURE: boundary `{b}` (use `routine` or `process`)"),
        };
        match (boundary, f.termination.kind.as_str()) {
            (Boundary::Routine, "must_return") | (Boundary::Process, "must_exit") => {}
            (_, k) => bail!("UNSUPPORTED_FEATURE: termination `{k}` for a {} contract (routine: must_return, process: must_exit)", f.boundary),
        }
        match boundary {
            Boundary::Routine if !f.effects.allow.is_empty() => {
                bail!("UNSUPPORTED_FEATURE: routine effects other than none: {:?}", f.effects.allow)
            }
            Boundary::Process => {
                for e in &f.effects.allow {
                    if !PROCESS_EFFECTS.contains(&e.as_str()) {
                        bail!("UNSUPPORTED_FEATURE: effect `{e}` (process effects: {PROCESS_EFFECTS:?}; exit is always allowed)");
                    }
                }
            }
            _ => {}
        }
        let res = |m: &BTreeMap<String, VarDecl>| -> Result<BTreeMap<String, VarType>> {
            m.iter().map(|(k, v)| Ok((k.clone(), v.resolve(k)?))).collect()
        };
        let inputs = res(&f.inputs)?;
        let state = res(&f.state)?;
        let results = res(&f.results)?;
        for (k, v) in &results {
            if v.ty == Ty::Bytes && boundary == Boundary::Routine {
                bail!("UNSUPPORTED_FEATURE: result `{k}` of type bytes (only process contracts have bytes results: stdout, stderr)");
            }
        }
        for m in &f.modifies {
            if !state.contains_key(m) {
                bail!("CONTRACT_GAP: modifies `{m}` is not a state variable");
            }
        }
        let (pre_env, post_env) = type_envs(&inputs, &state, &results);
        let conds = |list: Vec<CondFile>, env: &TypeEnv, kind: &str| -> Result<Vec<Cond>> {
            let mut out: Vec<Cond> = Vec::new();
            for (i, c) in list.into_iter().enumerate() {
                let id = c.id.unwrap_or_else(|| format!("{kind}{i}"));
                let e = expr::parse(&c.expr).map_err(|m| anyhow!("CONTRACT_TYPE_ERROR: {kind} `{id}`: {m}"))?;
                let t = expr::typecheck(&e, &CheckCtx { vars: env, allow_addr: false, regions: &[] })
                    .map_err(|m| anyhow!("CONTRACT_TYPE_ERROR: {kind} `{id}`: {m}"))?;
                if t != Ty::Bool {
                    bail!("CONTRACT_TYPE_ERROR: {kind} `{id}` must be bool, got {t}");
                }
                if out.iter().any(|o| o.id == id) {
                    bail!("CONTRACT_GAP: duplicate {kind} id `{id}`");
                }
                // `<contract>/frame.<state>` names the frame claims (judge::semantic_properties); an
                // ensures with that name would hide one. Other generated properties have no `/`.
                if kind == "ensures" && id.starts_with("frame.") {
                    bail!("CONTRACT_GAP: ensures id `{id}` is reserved: `frame.<state>` names the frame claims");
                }
                out.push(Cond { id, src: c.expr, expr: e });
            }
            Ok(out)
        };
        let requires = conds(f.requires, &pre_env, "requires")?;
        let ensures = conds(f.ensures, &post_env, "ensures")?;
        if f.security.is_some() && boundary != Boundary::Routine {
            bail!("UNSUPPORTED_FEATURE: [security] checks are supported for routine contracts only");
        }
        let security = f.security.unwrap_or_default();
        if ensures.is_empty() && results.is_empty() && f.modifies.is_empty() && !security.any() {
            bail!("CONTRACT_GAP: contract has no ensures, results or modified state");
        }
        let has_secret = inputs.values().chain(state.values()).any(|v| v.secret);
        if security.paired() && !has_secret {
            bail!("CONTRACT_GAP: security.trace_oblivious and security.stack_secret_free require at least one input or state variable with secret = true");
        }
        Ok(Contract { id: f.id, digest, boundary, effects: f.effects.allow, inputs, state, results, modifies: f.modifies, requires, ensures, security })
    }

    /// Types visible before execution (inputs and before-state).
    pub fn pre_env(&self) -> TypeEnv {
        type_envs(&self.inputs, &self.state, &self.results).0
    }

    /// Types visible to ensures: the pre-execution types plus after-state and results.
    pub fn post_env(&self) -> TypeEnv {
        type_envs(&self.inputs, &self.state, &self.results).1
    }
}

type Vars = BTreeMap<String, VarType>;

/// The pre- and post-execution type environments (`input.*`, `before.*`; then `after.*`, `result.*`).
fn type_envs(inputs: &Vars, state: &Vars, results: &Vars) -> (TypeEnv, TypeEnv) {
    let mut pre = TypeEnv::new();
    for (k, v) in inputs {
        pre.insert(format!("input.{k}"), v.ty);
    }
    for (k, v) in state {
        pre.insert(format!("before.{k}"), v.ty);
    }
    let mut post = pre.clone();
    for (k, v) in state {
        post.insert(format!("after.{k}"), v.ty);
    }
    for (k, v) in results {
        post.insert(format!("result.{k}"), v.ty);
    }
    (pre, post)
}

// ---------------------------------------------------------------- binding

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct BindingFile {
    schema: String,
    id: String,
    contract: String,
    target: String,
    entry: EntryFile,
    #[serde(default)]
    code_regions: Vec<CodeRegionFile>,
    #[serde(default)]
    arguments: BTreeMap<String, String>,
    #[serde(default)]
    results: BTreeMap<String, String>,
    #[serde(default)]
    stack: Option<StackFile>,
    #[serde(default)]
    regions: BTreeMap<String, RegionFile>,
    process: Option<ProcessFile>,
    #[serde(default)]
    files: BTreeMap<String, FileFile>,
    /// Module layout (docs/12 §12.3); relative to the binding file.
    link: Option<String>,
    completion: CompletionFile,
    /// ⑥ Contract values bound to instruction fields of a raw template (crate::patch).
    #[serde(default)]
    patch: Vec<PatchFile>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct PatchFile {
    offset: u64,
    encoding: String,
    value: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    kind: String,
    offset: Option<u64>,
    symbol: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ProcessFile {
    argv0: Option<String>,
    #[serde(default)]
    argv: Vec<String>,
    argc: Option<String>,
    stdin: Option<String>,
    data_bytes: Option<u64>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct FileFile {
    path: String,
    init: Option<String>,
    exists: Option<String>,
    observe_as: Option<String>,
    exists_as: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct CodeRegionFile {
    pub offset: u64,
    pub size: u64,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct StackFile {
    bytes: u64,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RegionFile {
    size: String,
    init: Option<String>,
    access: String,
    observe_as: Option<String>,
    /// Size when the routine is called by another module and `size` cannot be recovered
    /// from the argument registers (boundary monitors, docs/12 §12.4).
    monitor_size: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct CompletionFile {
    kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Isa {
    X86_64,
    Aarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Raw,
    Elf,
    MachO,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub isa: Isa,
    pub format: Format,
    pub abi: String,
    /// `none` (routine) or `linux` (process).
    pub os: String,
    pub text: String,
}

impl Target {
    pub fn is_process(&self) -> bool {
        self.os == "linux" || self.os == "darwin"
    }
}

impl Target {
    pub fn parse(s: &str) -> Result<Target> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() != 4 {
            bail!("target must be isa/format/abi/os, got `{s}`");
        }
        let isa = match parts[0] {
            "x86_64" => Isa::X86_64,
            "aarch64" => Isa::Aarch64,
            other => bail!("UNSUPPORTED_FEATURE: isa `{other}`"),
        };
        let format = match parts[1] {
            "raw" => Format::Raw,
            "elf" => Format::Elf,
            "macho" => Format::MachO,
            f => bail!("UNSUPPORTED_FEATURE: format `{f}` (raw, elf or macho)"),
        };
        let os = parts[3];
        match (format, os) {
            (Format::Raw, "none") | (Format::Elf, "none") | (Format::Raw, "linux") | (Format::Elf, "linux") | (Format::MachO, "darwin") => {}
            _ => bail!("UNSUPPORTED_FEATURE: `{s}` (implemented: <isa>/raw/<abi>/none routines, <isa>/raw|elf/<abi>/linux and <isa>/macho/<abi>/darwin processes)"),
        }
        let ok = match os {
            "none" => matches!((isa, parts[2]), (Isa::X86_64, "sysv-x86_64") | (Isa::Aarch64, "aapcs64") | (Isa::Aarch64, "apple-arm64")),
            "darwin" => matches!((isa, parts[2]), (Isa::X86_64, "sysv-x86_64") | (Isa::Aarch64, "apple-arm64")),
            _ => matches!((isa, parts[2]), (Isa::X86_64, "sysv-x86_64") | (Isa::Aarch64, "aapcs64")),
        };
        if !ok {
            bail!("PLATFORM_COMBINATION_INVALID or unsupported ABI: `{s}`");
        }
        Ok(Target { isa, format, abi: parts[2].to_string(), os: os.to_string(), text: s.to_string() })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    R,
    W,
    Rw,
}

#[derive(Debug, Clone)]
pub struct Region {
    pub name: String,
    pub size: Expr,
    pub init: Option<Expr>,
    pub access: Access,
    /// `after.<state>` observed from this region at exit.
    pub observe_state: Option<String>,
    pub monitor_size: Option<Expr>,
}

#[derive(Debug, Clone)]
pub enum Entry {
    Offset(u64),
    ElfEntry,
    /// LC_MAIN or LC_UNIXTHREAD of a Mach-O executable.
    MachoEntry,
    /// A function symbol of an ELF relocatable object (routines only).
    ObjectSymbol(String),
    /// `module.symbol` from the link file.
    Symbol(String),
}

#[derive(Debug, Clone)]
pub struct ProcessSpec {
    pub argv0: String,
    pub argv: Vec<Expr>,
    pub argc: Option<Expr>,
    pub stdin: Option<Expr>,
    pub data_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct FileSpec {
    pub name: String,
    pub path: String,
    pub init: Option<Expr>,
    pub exists: Option<Expr>,
    pub observe_state: Option<String>,
    pub exists_state: Option<String>,
}

/// Where a process result comes from.
pub const PROCESS_RESULTS: &[&str] = &["exit_status", "stdout", "stderr"];

#[derive(Debug, Clone)]
pub struct Binding {
    pub id: String,
    pub digest: String,
    pub target: Target,
    pub entry: Entry,
    pub code_regions: Vec<CodeRegionFile>,
    pub arguments: Vec<(String, Expr)>,
    /// Routine: result → register. Process: result → exit_status | stdout | stderr.
    pub results: Vec<(String, String)>,
    pub stack_bytes: u64,
    pub regions: Vec<Region>,
    pub process: Option<ProcessSpec>,
    pub files: Vec<FileSpec>,
    pub link: Option<PathBuf>,
    pub patches: Vec<crate::patch::Patch>,
}

impl Binding {
    pub fn load(path: &Path, contract: &Contract, isa_regs: &dyn Fn(Isa, &str) -> bool) -> Result<Binding> {
        let (f, digest): (BindingFile, _) = load(path)?;
        if f.schema != "mukoz.binding/1" {
            bail!("unsupported binding schema `{}`", f.schema);
        }
        if f.contract != contract.id {
            bail!("BINDING_MISMATCH: binding is for contract `{}`, suite uses `{}`", f.contract, contract.id);
        }
        let target = Target::parse(&f.target)?;
        let process = target.is_process();
        if (process && contract.boundary != Boundary::Process) || (!process && contract.boundary != Boundary::Routine) {
            bail!("BINDING_MISMATCH: target `{}` needs a {} contract", target.text, if process { "process" } else { "routine" });
        }
        let entry = match (f.entry.kind.as_str(), f.entry.offset, &f.entry.symbol) {
            ("raw_offset", Some(o), None) if target.format == Format::Raw && f.link.is_none() => Entry::Offset(o),
            ("elf_entry", None, None) if target.format == Format::Elf => Entry::ElfEntry,
            ("macho_entry", None, None) if target.format == Format::MachO => Entry::MachoEntry,
            ("object_symbol", None, Some(sym)) if target.format == Format::Elf && !target.is_process() => Entry::ObjectSymbol(sym.clone()),
            ("symbol", None, Some(sym)) if target.format == Format::Raw && f.link.is_some() => Entry::Symbol(sym.clone()),
            (k, ..) => bail!(
                "BINDING_MISMATCH: entry kind `{k}` with these fields does not fit `{}` (raw: kind = \"raw_offset\", offset = N; \
                 elf: kind = \"elf_entry\"; with link: kind = \"symbol\", symbol = \"module.name\")",
                target.text
            ),
        };
        let want_completion = if process { "exit" } else { "return_to_sentinel" };
        if f.completion.kind != want_completion {
            bail!("BINDING_MISMATCH: completion `{}` (this target needs `{want_completion}`)", f.completion.kind);
        }
        if process && (!f.arguments.is_empty() || !f.regions.is_empty()) {
            bail!("BINDING_MISMATCH: a process binding has no argument registers or regions; use [process] and [files]");
        }
        if !process && (f.process.is_some() || !f.files.is_empty()) {
            bail!("BINDING_MISMATCH: [process] and [files] need a process target (`<isa>/<format>/<abi>/linux`)");
        }
        let region_names: Vec<String> = f.regions.keys().cloned().collect();
        let pre = contract.pre_env();
        let cx = CheckCtx { vars: &pre, allow_addr: true, regions: &region_names };
        let mut arguments = Vec::new();
        for (reg, src) in &f.arguments {
            if !isa_regs(target.isa, reg) {
                bail!("BINDING_MISMATCH: `{reg}` is not an argument register of {}", target.text);
            }
            let e = expr::parse(src).map_err(|m| anyhow!("BINDING_MISMATCH: argument {reg}: {m}"))?;
            match expr::typecheck(&e, &cx).map_err(|m| anyhow!("BINDING_MISMATCH: argument {reg}: {m}"))? {
                Ty::Bv(_) | Ty::Bool => {}
                t => bail!("BINDING_MISMATCH: argument {reg} must be a bitvector, got {t}"),
            }
            arguments.push((reg.clone(), e));
        }
        // Bound like an argument (an expression over the pre-state). The template is checked at load
        // (crate::patch::check), each value's range per case.
        let mut patches = Vec::new();
        for p in &f.patch {
            let what = format!("patch at offset {}", p.offset);
            let encoding = crate::patch::Encoding::parse(&p.encoding).ok_or_else(|| {
                anyhow!("BINDING_MISMATCH: {what}: encoding `{}` (use one of {:?})", p.encoding, crate::patch::ENCODINGS.iter().map(|(n, _)| *n).collect::<Vec<_>>())
            })?;
            let value = expr::parse(&p.value).map_err(|m| anyhow!("BINDING_MISMATCH: {what}: {m}"))?;
            match expr::typecheck(&value, &CheckCtx { vars: &pre, allow_addr: false, regions: &[] }).map_err(|m| anyhow!("BINDING_MISMATCH: {what}: {m}"))? {
                Ty::Bv(_) => {}
                t => bail!("BINDING_MISMATCH: {what} value must be a bitvector, got {t}"),
            }
            patches.push(crate::patch::Patch { offset: p.offset, encoding, value });
        }
        if !patches.is_empty() && !matches!(entry, Entry::Offset(_)) {
            bail!("BINDING_MISMATCH: [[patch]] needs a raw artifact without a link file (entry kind \"raw_offset\")");
        }
        let mut results = Vec::new();
        for (name, reg) in &f.results {
            let Some(vt) = contract.results.get(name) else {
                bail!("BINDING_MISMATCH: result `{name}` is not declared in the contract");
            };
            if process {
                let want_bytes = reg != "exit_status";
                if !PROCESS_RESULTS.contains(&reg.as_str()) {
                    bail!("BINDING_MISMATCH: process result `{name}` = `{reg}` (use one of {PROCESS_RESULTS:?})");
                }
                if want_bytes != (vt.ty == Ty::Bytes) {
                    bail!("BINDING_MISMATCH: result `{name}` = `{reg}` needs a {} contract type", if want_bytes { "bytes" } else { "bitvector" });
                }
            } else if !isa_regs(target.isa, reg) {
                bail!("BINDING_MISMATCH: `{reg}` is not a result register of {}", target.text);
            }
            results.push((name.clone(), reg.clone()));
        }
        for name in contract.results.keys() {
            if !f.results.contains_key(name) {
                bail!("BINDING_MISMATCH: contract result `{name}` has no binding");
            }
        }
        let mut regions = Vec::new();
        let mut observed = Vec::new();
        for (name, r) in &f.regions {
            let size = expr::parse(&r.size).map_err(|m| anyhow!("BINDING_MISMATCH: region {name} size: {m}"))?;
            let t = expr::typecheck(&size, &cx).map_err(|m| anyhow!("BINDING_MISMATCH: region {name} size: {m}"))?;
            if t != Ty::Bv(64) {
                bail!("BINDING_MISMATCH: region {name} size must be bv64, got {t}");
            }
            let init = match &r.init {
                Some(s) => {
                    let e = expr::parse(s).map_err(|m| anyhow!("BINDING_MISMATCH: region {name} init: {m}"))?;
                    expr::typecheck(&e, &cx).map_err(|m| anyhow!("BINDING_MISMATCH: region {name} init: {m}"))?;
                    Some(e)
                }
                None => None,
            };
            let access = match r.access.as_str() {
                "r" => Access::R,
                "w" => Access::W,
                "rw" => Access::Rw,
                a => bail!("BINDING_MISMATCH: region {name} access `{a}` (use r, w or rw)"),
            };
            let observe_state = match &r.observe_as {
                Some(p) => {
                    let st = p.strip_prefix("after.").ok_or_else(|| anyhow!("BINDING_MISMATCH: observe_as must be `after.<state>`"))?;
                    if !contract.state.contains_key(st) {
                        bail!("BINDING_MISMATCH: observe_as `{p}` is not a contract state variable");
                    }
                    observed.push(st.to_string());
                    Some(st.to_string())
                }
                None => None,
            };
            let monitor_size = match &r.monitor_size {
                Some(src) => {
                    let e = expr::parse(src).map_err(|m| anyhow!("BINDING_MISMATCH: region {name} monitor_size: {m}"))?;
                    if expr::typecheck(&e, &cx).map_err(|m| anyhow!("BINDING_MISMATCH: region {name} monitor_size: {m}"))? != Ty::Bv(64) {
                        bail!("BINDING_MISMATCH: region {name} monitor_size must be bv64");
                    }
                    Some(e)
                }
                None => None,
            };
            regions.push(Region { name: name.clone(), size, init, access, observe_state, monitor_size });
        }
        let typed = |what: &str, src: &str, want: Option<Ty>| -> Result<Expr> {
            let e = expr::parse(src).map_err(|m| anyhow!("BINDING_MISMATCH: {what}: {m}"))?;
            let t = expr::typecheck(&e, &CheckCtx { vars: &pre, allow_addr: false, regions: &[] }).map_err(|m| anyhow!("BINDING_MISMATCH: {what}: {m}"))?;
            if let Some(w) = want {
                if t != w {
                    bail!("BINDING_MISMATCH: {what} must be {w}, got {t}");
                }
            }
            Ok(e)
        };
        let process_spec = match (&f.process, process) {
            (Some(p), _) => Some(ProcessSpec {
                argv0: p.argv0.clone().unwrap_or_else(|| "prog".into()),
                argv: p.argv.iter().enumerate().map(|(i, a)| typed(&format!("process.argv[{i}]"), a, Some(Ty::Bytes))).collect::<Result<_>>()?,
                argc: p.argc.as_deref().map(|a| typed("process.argc", a, Some(Ty::Bv(64)))).transpose()?,
                stdin: p.stdin.as_deref().map(|a| typed("process.stdin", a, Some(Ty::Bytes))).transpose()?,
                data_bytes: p.data_bytes.unwrap_or(65536),
            }),
            (None, true) => Some(ProcessSpec { argv0: "prog".into(), argv: Vec::new(), argc: None, stdin: None, data_bytes: 65536 }),
            (None, false) => None,
        };
        if let Some(p) = &process_spec {
            if p.data_bytes > 16 << 20 {
                bail!("BINDING_MISMATCH: process.data_bytes is limited to 16 MiB");
            }
        }
        let mut files = Vec::new();
        for (name, ff) in &f.files {
            let mut st = |v: &Option<String>, what: &str, want: Ty| -> Result<Option<String>> {
                let Some(p) = v else { return Ok(None) };
                let st = p.strip_prefix("after.").ok_or_else(|| anyhow!("BINDING_MISMATCH: file {name} {what} must be `after.<state>`"))?;
                match contract.state.get(st) {
                    Some(vt) if vt.ty == want => {}
                    Some(vt) => bail!("BINDING_MISMATCH: file {name} {what} `{p}` is {} but must be {want}", vt.ty),
                    None => bail!("BINDING_MISMATCH: file {name} {what} `{p}` is not a contract state variable"),
                }
                observed.push(st.to_string());
                Ok(Some(st.to_string()))
            };
            files.push(FileSpec {
                name: name.clone(),
                path: ff.path.clone(),
                init: ff.init.as_deref().map(|a| typed(&format!("file {name} init"), a, Some(Ty::Bytes))).transpose()?,
                exists: ff.exists.as_deref().map(|a| typed(&format!("file {name} exists"), a, Some(Ty::Bool))).transpose()?,
                observe_state: st(&ff.observe_as, "observe_as", Ty::Bytes)?,
                exists_state: st(&ff.exists_as, "exists_as", Ty::Bool)?,
            });
        }
        for f in &files {
            // A path names a file inside the subject's (virtual or sandbox) file system only.
            let rel = f.path.trim_start_matches('/');
            if rel.is_empty() || rel.contains('\0') || rel.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
                bail!("BINDING_MISMATCH: file {} path `{}` must be a plain path without `.`, `..` or empty components", f.name, f.path);
            }
        }
        if files.iter().map(|f| &f.path).collect::<std::collections::BTreeSet<_>>().len() != files.len() {
            bail!("BINDING_MISMATCH: two [files] entries have the same path");
        }
        for st in contract.state.keys() {
            if !observed.contains(st) {
                bail!("BINDING_MISMATCH: contract state `{st}` is not observed by any region or file (observe_as / exists_as)");
            }
        }
        let dir = path.parent().unwrap_or(Path::new("."));
        Ok(Binding {
            id: f.id,
            digest,
            target,
            entry,
            code_regions: f.code_regions,
            arguments,
            results,
            stack_bytes: f.stack.map(|s| s.bytes).unwrap_or(if process { 65536 } else { 16384 }),
            regions,
            process: process_spec,
            files,
            link: f.link.map(|l| dir.join(l)),
            patches,
        })
    }
}

// ---------------------------------------------------------------- suite

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct SuiteFile {
    schema: String,
    id: String,
    contract: String,
    binding: String,
    #[serde(default = "default_executors")]
    executors: Vec<String>,
    artifact: Option<ArtifactFile>,
    #[serde(default)]
    generate: GenerateFile,
    #[serde(default)]
    limits: LimitsFile,
    #[serde(default)]
    regressions: RegressionsFile,
    /// The subject is (part of) Mukoz itself: record the checker's independence (docs/06 6.9).
    selfcheck: Option<SelfcheckFile>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct SelfcheckFile {
    /// `checkers.toml` listing the previous version's mukoz executables (N-1).
    checkers: String,
}

fn default_executors() -> Vec<String> {
    vec!["emulated".into()]
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ArtifactFile {
    path: String,
    /// ② Load-time limit on the artifact file's size.
    max_bytes: Option<u64>,
    /// ② Instruction-subset profile every word of the file must satisfy (crate::sfi).
    sfi_profile: Option<String>,
    /// ⑦ Prebuilt file that the artifact must equal outside `slot`.
    base: Option<String>,
    slot: Option<SlotFile>,
}

/// File offsets (raw, ELF and Mach-O alike).
#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct SlotFile {
    pub offset: u64,
    pub len: u64,
}

#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
struct GenerateFile {
    seed: Option<String>,
    boundary: Option<String>,
    random_cases: Option<u64>,
    placement: Option<String>,
    #[serde(default)]
    vars: BTreeMap<String, VarGenFile>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct VarGenFile {
    /// Length expression for bytes variables (may refer to earlier variables).
    pub len: Option<String>,
    /// Explicit extra values (bv: hex/decimal strings; bytes: hex strings).
    #[serde(default)]
    pub values: Vec<String>,
    /// Byte alphabet for bytes variables, e.g. "nonzero".
    pub bytes: Option<String>,
    /// Upper bound (inclusive) for bitvector variables; may refer to earlier variables.
    pub max: Option<String>,
    /// Bytes variables: build values by concatenating randomly chosen hex fragments
    /// (then cutting to the chosen length), e.g. valid and invalid UTF-8 sequences.
    #[serde(default)]
    pub pieces: Vec<String>,
    /// The value is this expression over earlier variables (a derived input, e.g. a
    /// well-formed file built from simpler generated parts). Excludes every other field.
    pub expr: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    instructions_per_case: Option<u64>,
    wall_ms_per_case: Option<u64>,
    max_cases: Option<u64>,
    min_admitted_cases: Option<u64>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RegressionsFile {
    include: bool,
}

impl Default for RegressionsFile {
    fn default() -> Self {
        RegressionsFile { include: true }
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub instructions_per_case: u64,
    pub wall_ms_per_case: u64,
    pub max_cases: u64,
    /// HOLD when fewer cases than this satisfy `requires`. Default: min(100, generated/4).
    pub min_admitted_cases: Option<u64>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Suite {
    pub id: String,
    pub digest: String,
    pub dir: PathBuf,
    pub contract_path: PathBuf,
    pub binding_path: PathBuf,
    pub artifact_path: Option<PathBuf>,
    /// Load-time artifact checks of `[artifact]` (docs/13-design-review.md §3.4): errors, not claims.
    pub max_bytes: Option<u64>,
    pub sfi_profile: Option<String>,
    pub base_slot: Option<(PathBuf, SlotFile)>,
    pub seed: u64,
    pub boundary_product: bool,
    pub random_cases: u64,
    pub vars: BTreeMap<String, VarGenFile>,
    pub limits: Limits,
    pub include_regressions: bool,
    pub vary_placement: bool,
    pub executors: Vec<String>,
    pub checkers_path: Option<PathBuf>,
}

pub const MAX_CASES_HARD: u64 = 8192;

impl Suite {
    pub fn load(path: &Path) -> Result<Suite> {
        let (f, digest): (SuiteFile, _) = load(path)?;
        if f.schema != "mukoz.suite/1" {
            bail!("unsupported suite schema `{}`", f.schema);
        }
        // Accepted combinations (docs/06 6.8): one executor, or `emulated` plus one native executor
        // (a differential test). Executors never stand in for each other.
        let known = ["emulated", "native-routine", "native-process"];
        if let Some(x) = f.executors.iter().find(|x| !known.contains(&x.as_str())) {
            bail!("REQUIRED_CAPABILITY_UNAVAILABLE: executor `{x}` (known: {})", known.join(", "));
        }
        let ok_shape = match f.executors.len() {
            1 => true,
            2 => f.executors[0] == "emulated" && f.executors[1] != "emulated",
            _ => false,
        };
        if !ok_shape {
            bail!("USAGE: executors must be one executor or [\"emulated\", <native executor>] for a differential test, got {:?}", f.executors);
        }
        let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let seed_text = f.generate.seed.unwrap_or_else(|| "0".into());
        let seed = seed_text.parse::<u64>().unwrap_or_else(|_| {
            let h = Sha256::digest(seed_text.as_bytes());
            u64::from_le_bytes(h[..8].try_into().unwrap())
        });
        let boundary_product = match f.generate.boundary.as_deref() {
            None | Some("product") => true,
            Some("none") => false,
            Some(o) => bail!("generate.boundary must be `product` or `none`, got `{o}`"),
        };
        let vary_placement = match f.generate.placement.as_deref() {
            None | Some("varied") => true,
            Some("aligned") => false,
            Some(o) => bail!("generate.placement must be `varied` or `aligned`, got `{o}`"),
        };
        let max_cases = f.limits.max_cases.unwrap_or(MAX_CASES_HARD);
        if max_cases > MAX_CASES_HARD {
            bail!("limits.max_cases {max_cases} exceeds the hard limit {MAX_CASES_HARD}");
        }
        let checkers_path = f.selfcheck.map(|c| dir.join(c.checkers));
        let (artifact_path, max_bytes, sfi_profile, base_slot) = match f.artifact {
            None => (None, None, None, None),
            Some(a) => {
                let base_slot = match (a.base, a.slot) {
                    (Some(b), Some(s)) => Some((dir.join(b), s)),
                    (None, None) => None,
                    _ => bail!("USAGE: [artifact] base and slot must be given together"),
                };
                (Some(dir.join(a.path)), a.max_bytes, a.sfi_profile, base_slot)
            }
        };
        Ok(Suite {
            id: f.id,
            digest,
            contract_path: dir.join(&f.contract),
            binding_path: dir.join(&f.binding),
            artifact_path,
            max_bytes,
            sfi_profile,
            base_slot,
            dir,
            seed,
            boundary_product,
            random_cases: f.generate.random_cases.unwrap_or(1024),
            vars: f.generate.vars,
            limits: Limits {
                instructions_per_case: f.limits.instructions_per_case.unwrap_or(100_000),
                wall_ms_per_case: f.limits.wall_ms_per_case.unwrap_or(1000),
                max_cases,
                min_admitted_cases: f.limits.min_admitted_cases,
            },
            include_regressions: f.regressions.include,
            vary_placement,
            executors: f.executors,
            checkers_path,
        })
    }
}
