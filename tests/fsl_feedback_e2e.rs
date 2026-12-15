//! End-to-end integration test for `examples/fsl_utf16_pos/`:
//! binary-first raw `.bin` super-optimization fed back into `#![forbid(unsafe_code)]` Rust ELF `.o`
//! (with intra-object `.rodata.cst16` `R_X86_64_PC32` relocations), verified with `mukoz check`,
//! `mukoz inspect --disasm`, and `mukoz compare --max-insn-ratio --gate`.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn mukoz_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mukoz"))
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn emu_bin() -> PathBuf {
    if let Ok(p) = std::env::var("MUKOZ_EMU") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb;
        }
    }
    let exe = mukoz_bin();
    let dir = exe.parent().unwrap();
    let candidate = dir.join("mukoz-emu-icicle");
    if candidate.exists() {
        return candidate;
    }
    let status = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "-p", "mukoz-emu-icicle"])
        .current_dir(root())
        .status()
        .expect("cargo build mukoz-emu-icicle");
    assert!(status.success(), "building mukoz-emu-icicle failed");
    assert!(candidate.exists(), "mukoz-emu-icicle missing at {}", candidate.display());
    candidate
}

fn mukoz_run(args: &[&str]) -> (Value, i32) {
    let emu = emu_bin();
    let out = Command::new(mukoz_bin())
        .args(args)
        .env("MUKOZ_EMU", &emu)
        .current_dir(root())
        .output()
        .expect("run mukoz");
    let code = out.status.code().unwrap_or(-1);
    let s = String::from_utf8(out.stdout).expect("utf8 stdout");
    let v: Value = serde_json::from_str(s.trim())
        .unwrap_or_else(|e| panic!("bad json ({e}): {s}\nstderr: {}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(v["api_version"], "mukoz/1");
    (v, code)
}

fn tempdir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("mukoz-fsl-e2e-{}-{tag}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn fsl_utf16_pos_inspect_raw_and_relocated_elf_objects() {
    // 1) Raw x86-64 SSE2+POPCNT machine-code routine (.bin)
    let (raw_v, raw_code) = mukoz_run(&[
        "inspect",
        "examples/fsl_utf16_pos/utf16_line_col.x86_64.bin",
        "--isa",
        "x86_64",
        "--disasm",
    ]);
    assert_eq!(raw_code, 0, "{raw_v:#}");
    assert_eq!(raw_v["ok"], true);
    assert_eq!(raw_v["data"]["format"], "raw");
    assert_eq!(raw_v["data"]["isa"], "x86_64");
    assert_eq!(raw_v["data"]["bytes"], 424);
    let dis_raw = &raw_v["data"]["disassembly"];
    assert_eq!(dis_raw["note"], "diagnostic only; verdicts never depend on it");
    if cfg!(feature = "disasm") {
        assert_eq!(dis_raw["available"], true);
        assert!(dis_raw["instruction_count"].as_u64().unwrap() > 50, "{dis_raw:#}");
        let insns = dis_raw["instructions"].as_array().unwrap();
        assert_eq!(insns.last().unwrap()["asm"], "ret");
    } else {
        assert_eq!(dis_raw["available"], false);
        assert_eq!(dis_raw["engine"], "none");
    }

    // 2) Safe SWAR Rust ELF64 relocatable object (.o) with `.rodata.cst16` PC32 relocations
    let (opt_v, opt_code) = mukoz_run(&[
        "inspect",
        "examples/fsl_utf16_pos/optimized.o",
        "--symbol",
        "utf16_line_col",
        "--disasm",
    ]);
    assert_eq!(opt_code, 0, "{opt_v:#}");
    assert_eq!(opt_v["ok"], true);
    assert_eq!(opt_v["data"]["format"], "elf");
    assert_eq!(opt_v["data"]["isa"], "x86_64");
    assert_eq!(opt_v["data"]["load"]["ok"], true, "{opt_v:#}");
    assert_eq!(opt_v["data"]["symbol"]["name"], "utf16_line_col");
    let segs = opt_v["data"]["load"]["segments"].as_array().expect("load segments");
    assert!(
        segs.len() >= 2 && segs.iter().any(|s| s["flags"].as_str().unwrap_or("").contains(".rodata")),
        "expected code + relocated .rodata segment in optimized.o: {segs:#?}"
    );
    let dis_opt = &opt_v["data"]["disassembly"];
    if cfg!(feature = "disasm") {
        assert_eq!(dis_opt["available"], true);
        assert!(dis_opt["instruction_count"].as_u64().unwrap() > 100, "{dis_opt:#}");
    } else {
        assert_eq!(dis_opt["available"], false);
    }
}

#[test]
fn fsl_utf16_pos_feedback_equivalence_bug_rejection_and_insn_gate() {
    let dir = tempdir("pipeline");

    // 1) Naive Mycroft `haszero` SWAR `.o` mutant is REJECTED on the `0x0a`/`0x0b` cross-byte borrow case
    let st_bug = dir.join("store-bug");
    let (bug_v, bug_code) = mukoz_run(&[
        "check",
        "examples/fsl_utf16_pos/suite.naive_bug_obj.x86_64.toml",
        "--fail-fast",
        "--gate",
        "--store",
        st_bug.to_str().unwrap(),
    ]);
    assert_eq!(bug_code, 11, "{bug_v:#}");
    assert_eq!(bug_v["data"]["assessment"]["admission"], "REJECT");
    let findings = bug_v["data"]["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert_eq!(findings[0]["inputs"]["input.src"]["hex"], "0a0b414243444546");

    // 2) Cross-format compare: raw x86-64 SSE2 `.bin` vs safe SWAR Rust ELF `.o` -> bit-exact equivalence
    let st_raw_vs_opt = dir.join("store-raw-vs-opt");
    let (eq_v, eq_code) = mukoz_run(&[
        "compare",
        "examples/fsl_utf16_pos/suite.raw.x86_64.toml",
        "examples/fsl_utf16_pos/suite.optimized_obj.x86_64.toml",
        "--gate",
        "--store",
        st_raw_vs_opt.to_str().unwrap(),
    ]);
    assert_eq!(eq_code, 0, "{eq_v:#}");
    assert_eq!(eq_v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{eq_v:#}");
    let eq_claim = eq_v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "equivalence.outputs")
        .expect("equivalence.outputs claim");
    assert_eq!(eq_claim["evaluation"], "SATISFIED_IN_SCOPE");
    assert_eq!(eq_v["data"]["comparison"]["cases_compared"], 373);
    assert_eq!(eq_v["data"]["comparison"]["ref_code_bytes"], 424);

    // 3) Baseline Rust `.o` vs optimized safe SWAR Rust `.o` passes `--max-insn-ratio 0.20 --gate`
    let st_base_vs_opt = dir.join("store-base-vs-opt");
    let (perf_v, perf_code) = mukoz_run(&[
        "compare",
        "examples/fsl_utf16_pos/suite.baseline_obj.x86_64.toml",
        "examples/fsl_utf16_pos/suite.optimized_obj.x86_64.toml",
        "--max-insn-ratio",
        "0.20",
        "--gate",
        "--store",
        st_base_vs_opt.to_str().unwrap(),
    ]);
    assert_eq!(perf_code, 0, "{perf_v:#}");
    assert_eq!(perf_v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{perf_v:#}");
    let perf_claim = perf_v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "performance.insn_ratio")
        .expect("performance.insn_ratio claim");
    assert_eq!(perf_claim["evaluation"], "SATISFIED_IN_SCOPE");
    let ratio = perf_v["data"]["comparison"]["total_insn_ratio"].as_f64().unwrap();
    assert!(ratio < 0.20, "expected >5x dynamic instruction reduction, got ratio={ratio}");

    // 4) Overly strict `--max-insn-ratio 0.05 --gate` fails closed with REJECT / INSN_RATIO_EXCEEDED (exit 11)
    let st_strict = dir.join("store-strict");
    let (strict_v, strict_code) = mukoz_run(&[
        "compare",
        "examples/fsl_utf16_pos/suite.baseline_obj.x86_64.toml",
        "examples/fsl_utf16_pos/suite.optimized_obj.x86_64.toml",
        "--max-insn-ratio",
        "0.05",
        "--gate",
        "--store",
        st_strict.to_str().unwrap(),
    ]);
    assert_eq!(strict_code, 11, "{strict_v:#}");
    assert_eq!(strict_v["data"]["assessment"]["admission"], "REJECT");
    assert!(
        strict_v["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["property"] == "performance.insn_ratio" && f["reason"] == "INSN_RATIO_EXCEEDED"),
        "{strict_v:#}"
    );
}
