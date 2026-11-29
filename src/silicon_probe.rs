//! ④ `mukoz probe-silicon` (docs/13-design-review.md §3.2): black-box probing of instruction
//! words on the host CPU. Each probe (its preamble, its words, then `ret` to the sentinel) runs in
//! the native-routine child: fork, Seatbelt deny-default, rlimits and a fault handler. Containment
//! is that sandbox, not a static filter (branches and `mrs tpidrro_el0` can lead into libc).
//! Every general register holds a fixed value below 4 GiB, which macOS never maps (__PAGEZERO),
//! so a probed load or store through it faults instead of touching host memory.
//!
//! Gate (fail-closed): the owner policy must permit `native-routine` for `aarch64/raw/apple-arm64/none`,
//! by a trial zone holding the `--spec` file (the built-in set has no file) or by a `[[native_allow]]`
//! entry naming the probe set's sha256; and `seatbelt_deny_default` must be confirmed by this host's
//! probe. Per-word timing is not recorded: the 24 MHz system counter cannot resolve one instruction.

use crate::emu::{RoutineSetup, Stop};
use crate::image::{Image, layout};
use crate::spec::{Isa, sha256_hex};
use crate::store::Store;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "mukoz.silicon-probe/1";
const TARGET: &str = "aarch64/raw/apple-arm64/none";
const RET: u32 = 0xd65f_03c0;
const WALL_MS: u64 = 1000;
const STACK_BYTES: u64 = 16384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecFile {
    schema: String,
    probe: Vec<Probe>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    name: String,
    /// Words run first, to put the CPU in the state the probe needs (e.g. AMX enabled).
    #[serde(default)]
    preamble: Vec<u32>,
    words: Vec<u32>,
}

fn builtin() -> Vec<Probe> {
    let p = |name: &str, preamble: &[u32], words: &[u32]| Probe { name: name.into(), preamble: preamble.to_vec(), words: words.to_vec() };
    vec![
        p("nop", &[], &[0xd503_201f]),
        p("add x0, x0, x1", &[], &[0x8b01_0000]),
        p("udf #0", &[], &[0x0000_0000]),
        // AMX op 17: operand 0 = set, 1 = clr; clr traps unless set ran first.
        p("amx clr after amx set", &[0x0020_1220], &[0x0020_1221]),
        p("svc #0x80 (x16 is not a system call number)", &[], &[0xd400_1001]),
        p("mrs x0, midr_el1", &[], &[0xd538_0000]),
    ]
}

/// x0..x29 = i * 0x01010101 and d8..d15 likewise: all below 4 GiB, none a pointer.
fn fixed_registers() -> BTreeMap<String, u64> {
    let mut r: BTreeMap<String, u64> = (0..30u64).map(|i| (format!("x{i}"), i * 0x0101_0101)).collect();
    r.extend((8..16u64).map(|i| (format!("d{i}"), i * 0x0101_0101)));
    r
}

fn hex(words: &[u32]) -> Vec<String> {
    words.iter().map(|w| format!("0x{w:08x}")).collect()
}

/// `mukoz probe-silicon`: classifies each probe and stores the table as `host/silicon-probe.json`.
pub fn probe(spec: Option<&Path>, policy: Option<&Path>, store: &Store) -> Result<serde_json::Value> {
    if crate::native::HOST_ISA != Some("aarch64") {
        bail!("UNSUPPORTED_FEATURE: probe-silicon runs on macOS aarch64 hosts only (host {}-{})", std::env::consts::OS, std::env::consts::ARCH);
    }
    let (probes, source, text) = match spec {
        Some(p) => {
            let text = std::fs::read_to_string(p).with_context(|| format!("probe spec {}", p.display()))?;
            let f: SpecFile = toml::from_str(&text).map_err(|e| anyhow!("SPEC_ERROR: {}: {e}", p.display()))?;
            if f.schema != SCHEMA {
                bail!("SPEC_ERROR: {} must have schema = \"{SCHEMA}\"", p.display());
            }
            if let Some(b) = f.probe.iter().find(|b| b.words.is_empty()) {
                bail!("SPEC_ERROR: probe `{}` has no words", b.name);
            }
            (f.probe, p.display().to_string(), text)
        }
        None => {
            let b = builtin();
            let text = serde_json::to_string(&b)?;
            (b, "builtin".to_string(), text)
        }
    };
    let digest = sha256_hex(text.as_bytes());
    let pol = crate::policy::Policy::find(policy, &store.root)?;
    let host = crate::host::current_probe(store);
    let files: Vec<PathBuf> = spec.map(Path::to_path_buf).into_iter().collect();
    let permit = crate::policy::permit(pol.as_ref(), "native-routine", TARGET, &files, &digest, &host).and_then(|p| crate::native::gate(&host).map(|_| p)).map_err(|e| anyhow!(e))?;
    let wall = permit.max_wall_ms_per_case.map_or(WALL_MS, |w| w.min(WALL_MS));
    let regs = fixed_registers();
    let mut before = regs.clone();
    before.insert("x30".into(), layout(Isa::Aarch64).sentinel);
    let mut applied = Vec::new();
    let mut results = Vec::new();
    for p in &probes {
        let code: Vec<u8> = p.preamble.iter().chain(&p.words).chain([RET].iter()).flat_map(|w| w.to_le_bytes()).collect();
        let image = Image::raw(&code, 0, &[], Isa::Aarch64)?;
        let rs = RoutineSetup { regions: Vec::new(), regs_in: regs.clone(), entry_sp: crate::emu::entry_sp(Isa::Aarch64) };
        let r = crate::native::exec(&image, STACK_BYTES, rs, wall);
        applied = r.applied_isolation;
        let class = match (&r.obs.stop, r.signal) {
            (Stop::Returned | Stop::BadReturn { .. }, _) => "accepted",
            (Stop::Timeout { .. }, _) => "timeout",
            (_, Some(s)) if s == libc::SIGILL => "sigill",
            (_, Some(s)) if s == libc::SIGSEGV => "sigsegv",
            (_, Some(s)) if s == libc::SIGBUS => "sigbus",
            (_, Some(s)) if s == libc::SIGSYS => "sigsys",
            (Stop::SetupError { error } | Stop::EngineError { error }, None) => bail!("NATIVE_EXECUTION_ERROR: probe `{}`: {error}", p.name),
            _ => "other",
        };
        let mut v = json!({ "name": p.name, "preamble": hex(&p.preamble), "words": hex(&p.words), "class": class, "signal": r.signal, "stop": r.obs.stop });
        if class == "accepted" {
            let diff: serde_json::Map<String, serde_json::Value> =
                r.obs.regs_out.iter().filter(|(k, o)| before.get(*k) != Some(*o)).map(|(k, o)| (k.clone(), json!([format!("0x{:x}", before.get(k).copied().unwrap_or(0)), format!("0x{o:x}")]))).collect();
            v["reg_diff"] = json!(diff);
        }
        results.push(v);
    }
    let out = json!({
        "schema": SCHEMA,
        "host_id": host["host_id"],
        "cpu": host["cpu"],
        "target": TARGET,
        "probe_set": { "source": source, "sha256": digest, "probes": probes.len() },
        "permitted_by": permit.basis,
        "isolation_applied": applied,
        "registers_in": regs.iter().map(|(k, v)| (k.clone(), json!(format!("0x{v:x}")))).collect::<serde_json::Map<_, _>>(),
        "timing": "not recorded: the 24 MHz system counter cannot resolve one instruction",
        "results": results,
    });
    store.put_host("silicon-probe", &out)?;
    Ok(out)
}
