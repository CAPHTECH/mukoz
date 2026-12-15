//! `mukoz` CLI (docs/07). Every command prints one JSON envelope.

use crate::{compare, consistency, expr, host, image, optimize, qualify, run, sfi, show, silicon_probe, spec, store};
use crate::judge::Admission;
use serde_json::json;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage:
  mukoz check <suite.toml> [--artifact <file>] [--module <name>=<file>]... [--fail-fast] [--gate] [--store <dir>] [--policy <policy.toml>]
  mukoz compare <ref_suite.toml> <cand_suite.toml> [--ref-artifact <file>] [--artifact <file>] [--max-insn-ratio <f64>] [--min-cand-coverage <pct>] [--fail-fast] [--gate] [--store <dir>] [--policy <policy.toml>]
  mukoz consistency <suite.toml> [--gate] [--store <dir>]   (certified contradictions between contract claims)
  mukoz show <id> [--page <n>] [--disasm] [--store <dir>]
  mukoz shrink <counterexample-id> [--budget <executions>] [--store <dir>]
  mukoz replay <counterexample-id> [--artifact <file>] [--store <dir>]
  mukoz inspect <file> [--symbol <fn>] [--isa <x86_64|aarch64>] [--disasm]
  mukoz regressions list <suite.toml> [--store <dir>]
  mukoz regressions prune <suite.toml> --case <id> [--store <dir>]
  mukoz platform probe | show [--store <dir>]
  mukoz platform qualify --isa <x86_64|aarch64> [--store <dir>]
  mukoz expr check <expression>          (parse and print the normalized form)
  mukoz sfi check <file> [--profile <name>]
  mukoz sfi export [--profile <name>]
  mukoz optimize <suite.toml> --artifact <seed> [--budget <checks>] [--out <file>] [--store <dir>]
  mukoz probe-silicon [--spec <probe.toml>] [--policy <policy.toml>] [--store <dir>]";

struct Args {
    pos: Vec<String>,
    flags: Vec<String>,
    opts: Vec<(String, String)>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args { pos: Vec::new(), flags: Vec::new(), opts: Vec::new() };
    let mut it = std::env::args().skip(1);
    while let Some(x) = it.next() {
        match x.as_str() {
            "--fail-fast" | "--gate" | "--help" | "-h" | "--disasm" => a.flags.push(x),
            "--artifact" | "--ref-artifact" | "--store" | "--case" | "--module" | "--policy" | "--isa" | "--symbol" | "--max-insn-ratio" | "--min-cand-coverage" | "--page" | "--budget" | "--profile" | "--out" | "--spec" => {
                let v = it.next().ok_or(format!("{x} needs a value"))?;
                a.opts.push((x, v));
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => a.pos.push(x),
        }
    }
    Ok(a)
}

impl Args {
    fn opt(&self, k: &str) -> Option<&str> {
        self.opts.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
    /// Every `--module name=path`.
    fn modules(&self) -> Result<Vec<(String, PathBuf)>, String> {
        self.opts
            .iter()
            .filter(|(n, _)| n == "--module")
            .map(|(_, v)| v.split_once('=').map(|(n, p)| (n.to_string(), PathBuf::from(p))).ok_or(format!("--module needs name=path, got `{v}`")))
            .collect()
    }
    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

fn error_code(msg: &str) -> String {
    let head = msg.split(':').next().unwrap_or("");
    if !head.is_empty() && head.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
        head.to_string()
    } else {
        "INPUT_ERROR".to_string()
    }
}

fn emit(command: &str, ok: bool, data: serde_json::Value, errors: Vec<serde_json::Value>) {
    let env = json!({ "api_version": "mukoz/1", "command": command, "ok": ok, "data": data, "errors": errors });
    println!("{}", serde_json::to_string_pretty(&env).unwrap());
}

fn fail(command: &str, e: anyhow::Error, code: i32) -> i32 {
    let msg = format!("{e:#}");
    emit(command, false, json!(null), vec![json!({ "code": error_code(&msg), "message": msg })]);
    code
}

fn open_store(a: &Args) -> anyhow::Result<store::Store> {
    let root = a.opt("--store").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".mukoz"));
    store::Store::open(&root)
}

/// Runs the CLI and returns the process exit status.
pub fn main() -> i32 {
    let a = match parse_args() {
        Ok(a) => a,
        Err(m) => {
            eprintln!("{m}\n{USAGE}");
            return 2;
        }
    };
    if a.flag("--help") || a.flag("-h") || a.pos.is_empty() {
        eprintln!("{USAGE}");
        return if a.pos.is_empty() && !a.flag("--help") && !a.flag("-h") { 2 } else { 0 };
    }
    let cmd = a.pos[0].as_str();
    match (cmd, a.pos.len()) {
        ("check", 2) => {
            let st = match open_store(&a) {
                Ok(s) => s,
                Err(e) => return fail("check", e, 4),
            };
            let modules = match a.modules() {
                Ok(m) => m,
                Err(e) => return fail("check", anyhow::anyhow!("USAGE: {e}"), 2),
            };
            let o = run::CheckOpts {
                policy: a.opt("--policy").map(Path::new),
                suite: Path::new(&a.pos[1]),
                artifact: a.opt("--artifact").map(Path::new),
                modules: &modules,
                fail_fast: a.flag("--fail-fast"),
                store: &st,
            };
            match run::check(&o) {
                Ok((data, adm)) => {
                    emit("check", true, data, vec![]);
                    if a.flag("--gate") {
                        match adm {
                            Admission::AcceptWithinScope => 0,
                            Admission::Hold => 10,
                            Admission::Reject => 11,
                        }
                    } else {
                        0
                    }
                }
                Err(e) => fail("check", e, 2),
            }
        }
        ("compare", 3) => {
            let st = match open_store(&a) {
                Ok(s) => s,
                Err(e) => return fail("compare", e, 4),
            };
            let max_insn_ratio = match a.opt("--max-insn-ratio") {
                None => None,
                Some(s) => match s.parse::<f64>() {
                    Ok(v) if v.is_finite() && v > 0.0 => Some(v),
                    _ => return fail("compare", anyhow::anyhow!("USAGE: --max-insn-ratio needs a finite number > 0.0, got `{s}`"), 2),
                },
            };
            let min_cand_coverage = match a.opt("--min-cand-coverage") {
                None => None,
                Some(s) => match s.parse::<f64>() {
                    Ok(v) if v.is_finite() && v > 0.0 && v <= 100.0 => Some(v),
                    _ => return fail("compare", anyhow::anyhow!("USAGE: --min-cand-coverage needs a finite percentage in (0.0, 100.0], got `{s}`"), 2),
                },
            };
            let o = compare::CompareOpts {
                policy: a.opt("--policy").map(Path::new),
                ref_suite: Path::new(&a.pos[1]),
                cand_suite: Path::new(&a.pos[2]),
                ref_artifact: a.opt("--ref-artifact").map(Path::new),
                cand_artifact: a.opt("--artifact").map(Path::new),
                max_insn_ratio,
                min_cand_coverage,
                fail_fast: a.flag("--fail-fast"),
                store: &st,
            };
            match compare::compare(&o) {
                Ok((data, adm)) => {
                    emit("compare", true, data, vec![]);
                    if a.flag("--gate") {
                        match adm {
                            Admission::AcceptWithinScope => 0,
                            Admission::Hold => 10,
                            Admission::Reject => 11,
                        }
                    } else {
                        0
                    }
                }
                Err(e) => fail("compare", e, 2),
            }
        }
        ("consistency", 2) => {
            // Read-only unless --store is given: then the result and its certificate are stored.
            let st = match a.opt("--store").map(|p| store::Store::open(Path::new(p))).transpose() {
                Ok(s) => s,
                Err(e) => return fail("consistency", e, 4),
            };
            match consistency::consistency(Path::new(&a.pos[1]), st.as_ref()) {
                Ok(data) => {
                    let code = match (a.flag("--gate"), data["verdict"].as_str()) {
                        (false, _) | (true, Some("NO_CONTRADICTION_FOUND")) => 0,
                        (true, Some("CONTRADICTION")) => 11,
                        _ => 10,
                    };
                    emit("consistency", true, data, vec![]);
                    code
                }
                Err(e) => fail("consistency", e, 2),
            }
        }
        ("show", 2) => match open_store(&a).and_then(|s| {
            let page = a.opt("--page").map(|p| p.parse::<usize>().map_err(|_| anyhow::anyhow!("USAGE: --page needs a positive number"))).transpose()?;
            show::show(&s, &a.pos[1], page, a.flag("--disasm"))
        }) {
            Ok(v) => {
                emit("show", true, v, vec![]);
                0
            }
            Err(e) => fail("show", e, 2),
        },
        ("shrink", 2) => {
            let budget = match a.opt("--budget").map(str::parse::<usize>) {
                None => 400,
                Some(Ok(n)) => n,
                Some(Err(_)) => return fail("shrink", anyhow::anyhow!("USAGE: --budget needs a number"), 2),
            };
            match open_store(&a).and_then(|s| run::shrink(&s, &a.pos[1], budget)) {
                Ok(v) => {
                    emit("shrink", true, v, vec![]);
                    0
                }
                Err(e) => fail("shrink", e, 2),
            }
        }
        ("replay", 2) => match open_store(&a).and_then(|s| run::replay(&s, &a.pos[1], a.opt("--artifact").map(Path::new))) {
            Ok(v) => {
                emit("replay", true, v, vec![]);
                0
            }
            Err(e) => fail("replay", e, 2),
        },
        ("inspect", 2) => {
            let p = Path::new(&a.pos[1]);
            let r = std::fs::read(p)
                .map_err(anyhow::Error::from)
                .and_then(|b| inspect_with(p, &b, a.opt("--symbol"), a.opt("--isa"), a.flag("--disasm")));
            match r {
                Ok(v) => {
                    emit("inspect", true, v, vec![]);
                    0
                }
                Err(e) => fail("inspect", e, 2),
            }
        }
        ("regressions", 3) if a.pos[1] == "list" => {
            let r = open_store(&a).and_then(|st| run::regressions_list(&st, Path::new(&a.pos[2])));
            match r {
                Ok(v) => {
                    emit("regressions list", true, v, vec![]);
                    0
                }
                Err(e) => fail("regressions list", e, 2),
            }
        }
        ("regressions", 3) if a.pos[1] == "prune" => {
            let r = (|| -> anyhow::Result<serde_json::Value> {
                let id = a.opt("--case").ok_or_else(|| anyhow::anyhow!("USAGE: --case <id> is required"))?;
                let st = open_store(&a)?;
                run::regressions_prune(&st, Path::new(&a.pos[2]), id)
            })();
            match r {
                Ok(v) => {
                    emit("regressions prune", true, v, vec![]);
                    0
                }
                Err(e) => fail("regressions prune", e, 2),
            }
        }
        ("platform", 2) if a.pos[1] == "probe" => match open_store(&a) {
            Ok(st) => {
                let p = host::probe();
                if let Err(e) = st.put_host("probe", &p) {
                    return fail("platform probe", e, 4);
                }
                emit("platform probe", true, p, vec![]);
                0
            }
            Err(e) => fail("platform probe", e, 4),
        },
        ("platform", 2) if a.pos[1] == "qualify" => {
            let isa = match a.opt("--isa").map(qualify::parse_isa) {
                Some(Ok(isa)) => isa,
                _ => return fail("platform qualify", anyhow::anyhow!("USAGE: --isa x86_64 | aarch64"), 2),
            };
            match open_store(&a).and_then(|st| qualify::qualify_and_store(isa, &st)) {
                Ok(q) => {
                    let ok = q["passed"] == json!(true);
                    emit("platform qualify", true, q, vec![]);
                    if ok { 0 } else { 1 }
                }
                Err(e) => fail("platform qualify", e, 4),
            }
        }
        ("platform", 2) if a.pos[1] == "show" => match open_store(&a) {
            Ok(st) => {
                emit("platform show", true, run::platform_show(&st), vec![]);
                0
            }
            Err(e) => fail("platform show", e, 4),
        },
        ("expr", 3) if a.pos[1] == "check" => match expr::parse(&a.pos[2]) {
            Ok(e) => {
                emit("expr check", true, json!({ "normalized": e.to_string() }), vec![]);
                0
            }
            Err(m) => fail("expr check", anyhow::anyhow!("CONTRACT_TYPE_ERROR: {m}"), 2),
        },
        ("sfi", 3) if a.pos[1] == "check" => match sfi::check_file(Path::new(&a.pos[2]), a.opt("--profile").unwrap_or(sfi::DEFAULT_PROFILE)) {
            Ok(v) => {
                let allowed = v["allowed"] == json!(true);
                emit("sfi check", true, v, vec![]);
                if allowed { 0 } else { 1 }
            }
            Err(e) => fail("sfi check", e, 2),
        },
        ("sfi", 2) if a.pos[1] == "export" => match sfi::export(a.opt("--profile").unwrap_or(sfi::DEFAULT_PROFILE)) {
            Ok(v) => {
                emit("sfi export", true, v, vec![]);
                0
            }
            Err(e) => fail("sfi export", e, 2),
        },
        ("optimize", 2) => {
            let r = (|| -> anyhow::Result<serde_json::Value> {
                let seed = a.opt("--artifact").ok_or_else(|| anyhow::anyhow!("USAGE: --artifact <seed> is required"))?;
                let budget = a.opt("--budget").map(|b| b.parse::<usize>().map_err(|_| anyhow::anyhow!("USAGE: --budget needs a number"))).transpose()?.unwrap_or(200);
                let st = open_store(&a)?;
                optimize::optimize(Path::new(&a.pos[1]), Path::new(seed), budget, a.opt("--out").map(Path::new), &st)
            })();
            match r {
                Ok(v) => {
                    emit("optimize", true, v, vec![]);
                    0
                }
                Err(e) => fail("optimize", e, 2),
            }
        }
        ("probe-silicon", 1) => match open_store(&a).and_then(|st| silicon_probe::probe(a.opt("--spec").map(Path::new), a.opt("--policy").map(Path::new), &st)) {
            Ok(v) => {
                emit("probe-silicon", true, v, vec![]);
                0
            }
            Err(e) => fail("probe-silicon", e, 4),
        },
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// Static examination only: nothing is executed (docs/07 7.2).
pub(crate) fn inspect(p: &Path, b: &[u8]) -> serde_json::Value {
    inspect_with(p, b, None, None, false).expect("default inspect never fails")
}

/// Static examination with optional `--symbol`, `--isa`, and `--disasm`.
pub(crate) fn inspect_with(
    p: &Path,
    b: &[u8],
    symbol: Option<&str>,
    isa_opt: Option<&str>,
    disasm: bool,
) -> anyhow::Result<serde_json::Value> {
    let parsed_isa = match isa_opt {
        Some(s) => Some(qualify::parse_isa(s)?),
        None => None,
    };
    let mut v = json!({
        "path": p.display().to_string(),
        "bytes": b.len(),
        "sha256": spec::sha256_hex(b),
        "head_hex": expr::hex(&b[..b.len().min(64)]),
    });
    if b.starts_with(b"\x7fELF") {
        let e_type = b.get(16..18).map(|t| u16::from_le_bytes([t[0], t[1]]));
        let machine = b.get(18..20).map(|m| u16::from_le_bytes([m[0], m[1]]));
        let elf_isa = match machine {
            Some(62) => Some(spec::Isa::X86_64),
            Some(183) => Some(spec::Isa::Aarch64),
            _ => None,
        };
        v["format"] = json!("elf");
        if let Some(sym) = symbol {
            let isa = parsed_isa.or(elf_isa);
            match isa {
                None => {
                    v["symbol"] = json!({ "name": sym });
                    v["load"] = json!({
                        "ok": false,
                        "code": "UNSUPPORTED_FEATURE",
                        "error": format!("UNSUPPORTED_FEATURE: ELF e_machine {machine:?} (x86_64 = 62 and aarch64 = 183 are supported)")
                    });
                }
                Some(isa) => {
                    let isa_str = if isa == spec::Isa::X86_64 { "x86_64" } else { "aarch64" };
                    let abi_str = if isa == spec::Isa::X86_64 { "sysv-x86_64" } else { "aapcs64" };
                    v["isa"] = json!(isa_str);
                    match image::Image::elf_object(b, isa, sym) {
                        Ok(img) => {
                            let code_bytes = img
                                .segments
                                .iter()
                                .find(|s| s.exec)
                                .map(|s| s.data.as_slice())
                                .unwrap_or(&[]);
                            let code_sha256 = spec::sha256_hex(code_bytes);
                            v["symbol"] = json!({
                                "name": sym,
                                "code_bytes": code_bytes.len(),
                                "sha256": code_sha256,
                                "entry": format!("0x{:x}", img.entry),
                            });
                            v["load"] = json!({
                                "ok": true,
                                "target": format!("{isa_str}/elf/{abi_str}/none"),
                                "symbol": sym,
                                "code_bytes": code_bytes.len(),
                                "code_sha256": code_sha256,
                                "entry": format!("0x{:x}", img.entry),
                                "segments": img.segments.iter().map(|s| json!({
                                    "addr": format!("0x{:x}", s.addr),
                                    "file_bytes": s.data.len(),
                                    "mem_bytes": s.mem_size,
                                    "flags": s.label,
                                })).collect::<Vec<_>>(),
                                "use": format!("as a routine: target {isa_str}/elf/{abi_str}/none with [entry] kind = \"object_symbol\", symbol = \"{sym}\""),
                            });
                            if disasm {
                                v["disassembly"] = show::disasm_bytes(isa, code_bytes);
                            }
                        }
                        Err(e) => {
                            let m = format!("{e:#}");
                            v["symbol"] = json!({ "name": sym });
                            v["load"] = json!({ "ok": false, "code": error_code(&m), "error": m });
                        }
                    }
                }
            }
        } else {
            if disasm {
                if e_type == Some(1) {
                    anyhow::bail!("USAGE: mukoz inspect --disasm on an ELF relocatable object requires --symbol <fn>");
                }
                anyhow::bail!("USAGE: mukoz inspect --disasm requires --symbol <fn> on an ELF relocatable object or --isa <x86_64|aarch64> on a raw binary");
            }
            match elf_isa {
                None => v["load"] = json!({ "ok": false, "error": format!("UNSUPPORTED_FEATURE: ELF e_machine {machine:?} (x86_64 = 62 and aarch64 = 183 are supported)") }),
                Some(isa) => {
                    v["isa"] = json!(if isa == spec::Isa::X86_64 { "x86_64" } else { "aarch64" });
                    v["load"] = match image::Image::elf(b, isa, u64::MAX) {
                        Ok(img) => json!({
                            "ok": true,
                            "target": format!("{}/elf/{}/linux", if isa == spec::Isa::X86_64 { "x86_64" } else { "aarch64" }, if isa == spec::Isa::X86_64 { "sysv-x86_64" } else { "aapcs64" }),
                            "entry": format!("0x{:x}", img.entry),
                            "segments": img.segments.iter().map(|s| json!({ "addr": format!("0x{:x}", s.addr), "file_bytes": s.data.len(), "mem_bytes": s.mem_size, "flags": s.label })).collect::<Vec<_>>(),
                            "use": "as a process: target <isa>/elf/<abi>/linux with [entry] kind = \"elf_entry\" (docs/12)",
                        }),
                        Err(e) => {
                            let m = format!("{e:#}");
                            json!({ "ok": false, "code": error_code(&m), "error": m })
                        }
                    };
                }
            }
        }
    } else if b.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) || b.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) || b.starts_with(&[0xce, 0xfa, 0xed, 0xfe]) {
        if symbol.is_some() {
            anyhow::bail!("USAGE: --symbol is only supported for ELF relocatable objects (.o)");
        }
        if disasm {
            anyhow::bail!("USAGE: mukoz inspect --disasm requires --symbol <fn> on an ELF relocatable object or --isa <x86_64|aarch64> on a raw binary");
        }
        v["format"] = json!("macho");
        let cpu = b.get(4..8).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        let isa = match cpu {
            Some(0x0100_000c) => spec::Isa::Aarch64,
            _ => spec::Isa::X86_64,
        };
        v["load"] = match image::Image::macho(b, isa) {
            Ok(img) => json!({
                "ok": true,
                "target": if isa == spec::Isa::Aarch64 { "aarch64/macho/apple-arm64/darwin" } else { "x86_64/macho/sysv-x86_64/darwin" },
                "entry": format!("0x{:x}", img.entry),
                "entry_kind": if img.main_call { "LC_MAIN (called as main; its return value is the exit status)" } else { "LC_UNIXTHREAD" },
                "segments": img.segments.iter().map(|s| json!({ "addr": format!("0x{:x}", s.addr), "file_bytes": s.data.len(), "mem_bytes": s.mem_size, "flags": s.label })).collect::<Vec<_>>(),
                "use": "as a process: target <isa>/macho/<abi>/darwin with [entry] kind = \"macho_entry\" (darwin-stdio/1: read, write, close, exit)",
            }),
            Err(e) => {
                let m = format!("{e:#}");
                json!({ "ok": false, "code": error_code(&m), "error": m })
            }
        };
    } else if b.starts_with(b"MZ") {
        if symbol.is_some() {
            anyhow::bail!("USAGE: --symbol is only supported for ELF relocatable objects (.o)");
        }
        if disasm {
            anyhow::bail!("USAGE: mukoz inspect --disasm requires --symbol <fn> on an ELF relocatable object or --isa <x86_64|aarch64> on a raw binary");
        }
        v["format"] = json!("pe");
        v["load"] = json!({ "ok": false, "code": "UNSUPPORTED_FEATURE", "error": "UNSUPPORTED_FEATURE: PE is not loaded" });
    } else {
        if symbol.is_some() {
            anyhow::bail!("USAGE: --symbol requires an ELF relocatable object (.o), got a raw file");
        }
        v["format"] = json!("raw");
        if let Some(isa) = parsed_isa {
            v["isa"] = json!(if isa == spec::Isa::X86_64 { "x86_64" } else { "aarch64" });
        }
        v["load"] = json!({ "ok": true, "use": "as raw code through a binding: a routine (<isa>/raw/<abi>/none) or a process image (<isa>/raw/<abi>/linux), entry by [entry] offset" });
        if disasm {
            let Some(isa) = parsed_isa else {
                anyhow::bail!("USAGE: mukoz inspect --disasm on a raw file requires --isa <x86_64|aarch64>");
            };
            v["disassembly"] = show::disasm_bytes(isa, b);
        }
    }
    Ok(v)
}
