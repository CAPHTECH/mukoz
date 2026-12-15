//! Integration tests for Community vs. Enterprise `mukoz compare` boundary:
//! - Syntax validation of `--min-cand-coverage` (`(0.0, 100.0]`) across CLI and library API
//! - Community fail-closed `ENTERPRISE_FEATURE_REQUIRED` (exit code 2) when `--min-cand-coverage` is used
//! - Enterprise automatic comparative coverage (`coverage.reference`, `coverage.candidate`),
//!   unexercised fallback-path warnings (`CANDIDATE_UNEXERCISED_CODE_PATH`, `REFERENCE_UNEXERCISED_CODE_PATH`),
//!   and `audit.candidate_coverage` CI gating (`REJECT` exit 11 / `HOLD` exit 10 / `ACCEPT_WITHIN_SCOPE` exit 0).

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn setup_api_emu() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("MUKOZ_EMU").is_none() {
            let emu = Path::new(env!("CARGO_BIN_EXE_mukoz")).with_file_name("mukoz-emu-icicle");
            if !emu.exists() {
                let mut cmd = Command::new(env!("CARGO"));
                cmd.args(["build", "--quiet", "--offline", "--locked", "-p", "mukoz-emu-icicle"]);
                if emu.to_string_lossy().contains("/release/") {
                    cmd.arg("--release");
                }
                if cfg!(feature = "enterprise") {
                    cmd.args(["--features", "enterprise"]);
                }
                let st = cmd.current_dir(root()).status().expect("build mukoz-emu-icicle");
                assert!(st.success(), "building mukoz-emu-icicle failed");
            }
            // SAFETY: runs once before library API calls in this test binary.
            unsafe { std::env::set_var("MUKOZ_EMU", emu) };
        }
    });
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        "mukoz-ent-cmp-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz_run(args: &[&str]) -> (Value, i32) {
    setup_api_emu();
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(args)
        .current_dir(root())
        .output()
        .expect("run mukoz");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bad json: {e}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(v["api_version"], "mukoz/1");
    (v, out.status.code().unwrap_or(-1))
}

/// Build a self-contained 64-bit little-endian ELF relocatable object (`ET_REL`, `e_type = 1`)
/// defining a single global `STT_FUNC` symbol `sym_name` in `.text` with `code`.
fn build_elf64_rel_obj(e_machine: u16, sym_name: &str, code: &[u8]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let push_str = |tab: &mut Vec<u8>, s: &str| -> u32 {
        let off = tab.len() as u32;
        tab.extend_from_slice(s.as_bytes());
        tab.push(0);
        off
    };
    let sh_text_name = push_str(&mut strtab, ".text");
    let sh_symtab_name = push_str(&mut strtab, ".symtab");
    let sh_strtab_name = push_str(&mut strtab, ".strtab");
    let sym_name_off = push_str(&mut strtab, sym_name);

    let mut buf = vec![0u8; 64];
    let align_to = |b: &mut Vec<u8>, align: usize| {
        let rem = b.len() % align;
        if rem != 0 {
            b.resize(b.len() + (align - rem), 0);
        }
    };

    align_to(&mut buf, 16);
    let text_off = buf.len() as u64;
    let text_size = code.len() as u64;
    buf.extend_from_slice(code);

    align_to(&mut buf, 8);
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&sym_name_off.to_le_bytes());
    buf.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
    buf.push(0);
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&text_size.to_le_bytes());
    let symtab_size = 48u64;

    let strtab_off = buf.len() as u64;
    let strtab_size = strtab.len() as u64;
    buf.extend_from_slice(&strtab);

    align_to(&mut buf, 8);
    let shoff = buf.len() as u64;

    let push_shdr = |b: &mut Vec<u8>,
                     name: u32,
                     ty: u32,
                     flags: u64,
                     offset: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     addralign: u64,
                     entsize: u64| {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&addralign.to_le_bytes());
        b.extend_from_slice(&entsize.to_le_bytes());
    };

    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(&mut buf, sh_text_name, 1, 0x6, text_off, text_size, 0, 0, 16, 0);
    push_shdr(&mut buf, sh_symtab_name, 2, 0, symtab_off, symtab_size, 3, 1, 8, 24);
    push_shdr(&mut buf, sh_strtab_name, 3, 0, strtab_off, strtab_size, 0, 0, 1, 0);

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&1u16.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&4u16.to_le_bytes());
    buf[62..64].copy_from_slice(&3u16.to_le_bytes());

    buf
}

struct Fixture {
    dir: PathBuf,
    suite_ref: PathBuf,
    suite_cand_fallback: PathBuf,
    suite_cand_tight: PathBuf,
}

fn setup_fixture(tag: &str) -> Fixture {
    let dir = tempdir(tag);

    // Bounded addition contract (`input.a < 1024`), modelling a verified hot kernel whose caller
    // domain makes a compiler-emitted `a >= 1024` fallback branch dead/unexercised in `.o`.
    std::fs::write(
        dir.join("contract.toml"),
        r#"schema = "mukoz.contract/1"
id = "ent.bounded_add64"
boundary = "routine"

[inputs]
a = "bv64"
b = "bv64"

[results]
value = "bv64"

[[requires]]
id = "bounded_a"
expr = "ult(input.a, bv64(1024))"

[[ensures]]
id = "sum"
expr = "result.value == input.a + input.b"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("binding.raw.toml"),
        r#"schema = "mukoz.binding/1"
id = "ent.bounded_add64.raw@x86_64"
contract = "ent.bounded_add64"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("binding.obj.toml"),
        r#"schema = "mukoz.binding/1"
id = "ent.bounded_add64.obj@x86_64"
contract = "ent.bounded_add64"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "bounded_add64"

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    // Reference raw .bin: `lea rax, [rdi + rsi]; ret` (5 bytes, 100% covered)
    let ref_bin = dir.join("ref.bin");
    std::fs::write(&ref_bin, [0x48, 0x8d, 0x04, 0x37, 0xc3]).unwrap();

    // Candidate ELF .o WITH an unexercised 20-byte fallback branch (>= 16 bytes):
    //   0x00: 48 81 ff 00 04 00 00   cmp rdi, 0x400
    //   0x07: 73 05                  jae 0x0e (fallback)
    //   0x09: 48 8d 04 37            lea rax, [rdi + rsi]
    //   0x0d: c3                     ret
    //   0x0e..0x22 (20 bytes unexercised fallback):
    //         48 89 f8               mov rax, rdi
    //         48 01 f0               add rax, rsi
    //         48 83 c0 00            add rax, 0
    //         48 83 e8 00            sub rax, 0
    //         0f 1f 44 00 00         nop dword ptr [rax + rax]
    //         c3                     ret
    let fallback_code: &[u8] = &[
        0x48, 0x81, 0xff, 0x00, 0x04, 0x00, 0x00,
        0x73, 0x05,
        0x48, 0x8d, 0x04, 0x37,
        0xc3,
        0x48, 0x89, 0xf8,
        0x48, 0x01, 0xf0,
        0x48, 0x83, 0xc0, 0x00,
        0x48, 0x83, 0xe8, 0x00,
        0x0f, 0x1f, 0x44, 0x00, 0x00,
        0xc3,
    ];
    let cand_fallback_obj = dir.join("cand_fallback.o");
    std::fs::write(&cand_fallback_obj, build_elf64_rel_obj(62, "bounded_add64", fallback_code)).unwrap();

    // Tight candidate ELF .o: `mov rax, rdi; add rax, rsi; ret` (7 bytes, 100% covered)
    let tight_code: &[u8] = &[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3];
    let cand_tight_obj = dir.join("cand_tight.o");
    std::fs::write(&cand_tight_obj, build_elf64_rel_obj(62, "bounded_add64", tight_code)).unwrap();

    let gen_block = r#"
[generate]
seed = "20261215"
boundary = "product"
random_cases = 64

[generate.vars.a]
max = "bv64(1023)"
"#;

    let suite_ref = dir.join("suite.ref.toml");
    std::fs::write(
        &suite_ref,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"ent.ref\"\ncontract = \"contract.toml\"\nbinding = \"binding.raw.toml\"\n\n[artifact]\npath = {:?}\n{gen_block}",
            ref_bin
        ),
    )
    .unwrap();

    let suite_cand_fallback = dir.join("suite.cand_fallback.toml");
    std::fs::write(
        &suite_cand_fallback,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"ent.cand.fallback\"\ncontract = \"contract.toml\"\nbinding = \"binding.obj.toml\"\n\n[artifact]\npath = {:?}\n{gen_block}",
            cand_fallback_obj
        ),
    )
    .unwrap();

    let suite_cand_tight = dir.join("suite.cand_tight.toml");
    std::fs::write(
        &suite_cand_tight,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"ent.cand.tight\"\ncontract = \"contract.toml\"\nbinding = \"binding.obj.toml\"\n\n[artifact]\npath = {:?}\n{gen_block}",
            cand_tight_obj
        ),
    )
    .unwrap();

    Fixture { dir, suite_ref, suite_cand_fallback, suite_cand_tight }
}

#[test]
fn min_cand_coverage_syntax_validation_fails_closed() {
    setup_api_emu();
    let fx = setup_fixture("syntax");

    for bad in ["0", "0.0", "-1.0", "100.01", "NaN", "inf", "not-a-pct"] {
        let (v, code) = mukoz_run(&[
            "compare",
            fx.suite_ref.to_str().unwrap(),
            fx.suite_cand_tight.to_str().unwrap(),
            "--min-cand-coverage",
            bad,
            "--store",
            fx.dir.join("st-bad-cli").to_str().unwrap(),
        ]);
        assert_eq!(code, 2, "{bad}: {v:#}");
        assert_eq!(v["ok"], false);
        assert_eq!(v["errors"][0]["code"], "USAGE", "{bad}: {v:#}");
    }

    for bad_api in [0.0, -5.0, 100.5, f64::NAN, f64::INFINITY] {
        let err = mukoz::api::compare_with_options(
            &fx.suite_ref,
            &fx.suite_cand_tight,
            &fx.dir.join("st-bad-api"),
            &mukoz::api::CompareOptions {
                min_cand_coverage: Some(bad_api),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").starts_with("USAGE:"), "{bad_api}: {err:#}");
    }
}

#[cfg(not(feature = "enterprise"))]
#[test]
fn community_compare_min_cand_coverage_fails_closed_with_enterprise_feature_required() {
    setup_api_emu();
    let fx = setup_fixture("community-gate");

    // 1) Basic `mukoz compare` remains available in Community with null coverage and empty warnings
    //    (even when candidate contains an unexercised fallback block).
    let (base_v, base_code) = mukoz_run(&[
        "compare",
        fx.suite_ref.to_str().unwrap(),
        fx.suite_cand_fallback.to_str().unwrap(),
        "--gate",
        "--store",
        fx.dir.join("st-base").to_str().unwrap(),
    ]);
    assert_eq!(base_code, 0, "{base_v:#}");
    assert_eq!(base_v["data"]["assessment"]["edition"], "community");
    assert_eq!(base_v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");
    assert!(base_v["data"]["coverage"].is_null(), "{base_v:#}");
    assert_eq!(base_v["data"]["warnings"], serde_json::json!([]), "{base_v:#}");

    // 2) `--min-cand-coverage 90.0` fails closed with ENTERPRISE_FEATURE_REQUIRED (exit code 2).
    let (ent_v, ent_code) = mukoz_run(&[
        "compare",
        fx.suite_ref.to_str().unwrap(),
        fx.suite_cand_tight.to_str().unwrap(),
        "--min-cand-coverage",
        "90.0",
        "--gate",
        "--store",
        fx.dir.join("st-ent-req").to_str().unwrap(),
    ]);
    assert_eq!(ent_code, 2, "{ent_v:#}");
    assert_eq!(ent_v["ok"], false);
    assert_eq!(ent_v["errors"][0]["code"], "ENTERPRISE_FEATURE_REQUIRED", "{ent_v:#}");
    let msg = ent_v["errors"][0]["message"].as_str().unwrap();
    assert!(
        msg.contains("candidate code-coverage gating (`--min-cand-coverage`) requires Mukoz Enterprise"),
        "unexpected message: {msg}"
    );
    assert!(msg.contains("LICENSE-ENTERPRISE.md"), "unexpected message: {msg}");

    // 3) Library API `CompareOptions { min_cand_coverage: Some(90.0), .. }` fails closed identically.
    let api_err = mukoz::api::compare_with_options(
        &fx.suite_ref,
        &fx.suite_cand_tight,
        &fx.dir.join("st-api-ent-req"),
        &mukoz::api::CompareOptions {
            min_cand_coverage: Some(90.0),
            ..Default::default()
        },
    )
    .unwrap_err();
    let api_msg = format!("{api_err:#}");
    assert!(api_msg.starts_with("ENTERPRISE_FEATURE_REQUIRED:"), "{api_msg}");
}

#[cfg(feature = "enterprise")]
#[test]
fn enterprise_comparative_coverage_fallback_warning_and_gate() {
    setup_api_emu();
    let fx = setup_fixture("ent-audit");

    // 1) Automatic comparative coverage + CANDIDATE_UNEXERCISED_CODE_PATH warning without `--min-cand-coverage`
    let (auto_v, auto_code) = mukoz_run(&[
        "compare",
        fx.suite_ref.to_str().unwrap(),
        fx.suite_cand_fallback.to_str().unwrap(),
        "--gate",
        "--store",
        fx.dir.join("st-auto").to_str().unwrap(),
    ]);
    assert_eq!(auto_code, 0, "{auto_v:#}");
    let d = &auto_v["data"];
    assert_eq!(d["assessment"]["edition"], "enterprise");
    assert_eq!(d["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");

    let ref_cov = &d["coverage"]["reference"];
    assert_eq!(ref_cov["total_code_bytes"], 5);
    assert_eq!(ref_cov["executed_bytes"], 5);
    assert_eq!(ref_cov["executed_pcs"], 2);
    assert_eq!(ref_cov["coverage_pct"], 100.0);
    assert_eq!(ref_cov["unexecuted_ranges"], serde_json::json!([]));

    let cand_cov = &d["coverage"]["candidate"];
    assert_eq!(cand_cov["total_code_bytes"], 34);
    assert_eq!(cand_cov["executed_bytes"], 14);
    assert_eq!(cand_cov["executed_pcs"], 4);
    assert_eq!(cand_cov["coverage_pct"], 41.18);
    let gaps = cand_cov["unexecuted_ranges"].as_array().expect("unexecuted_ranges array");
    assert_eq!(gaps.len(), 1, "{gaps:#?}");
    assert_eq!(gaps[0]["bytes"], 20);
    assert_eq!(d["warnings"], serde_json::json!(["CANDIDATE_UNEXERCISED_CODE_PATH"]));

    // Also verify REFERENCE_UNEXERCISED_CODE_PATH when reference itself has the unexercised fallback block
    let (ref_warn_v, ref_warn_code) = mukoz_run(&[
        "compare",
        fx.suite_cand_fallback.to_str().unwrap(),
        fx.suite_cand_tight.to_str().unwrap(),
        "--gate",
        "--store",
        fx.dir.join("st-ref-warn").to_str().unwrap(),
    ]);
    assert_eq!(ref_warn_code, 0, "{ref_warn_v:#}");
    assert_eq!(
        ref_warn_v["data"]["warnings"],
        serde_json::json!(["REFERENCE_UNEXERCISED_CODE_PATH"])
    );

    // 2) `--min-cand-coverage 95.0 --gate` REJECTS (exit 11) candidate with unexercised fallback branch
    let st_rej = fx.dir.join("st-reject");
    let (rej_v, rej_code) = mukoz_run(&[
        "compare",
        fx.suite_ref.to_str().unwrap(),
        fx.suite_cand_fallback.to_str().unwrap(),
        "--min-cand-coverage",
        "95.0",
        "--gate",
        "--store",
        st_rej.to_str().unwrap(),
    ]);
    assert_eq!(rej_code, 11, "{rej_v:#}");
    let rd = &rej_v["data"];
    assert_eq!(rd["assessment"]["admission"], "REJECT");
    assert_eq!(rd["assessment"]["scope"]["min_cand_coverage"], 95.0);
    assert!(
        rd["assessment"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "VIOLATED: audit.candidate_coverage"),
        "{rd:#}"
    );
    let cov_claim = rd["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "audit.candidate_coverage")
        .expect("audit.candidate_coverage claim");
    assert_eq!(cov_claim["evaluation"], "VIOLATED");

    let finding = rd["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["property"] == "audit.candidate_coverage")
        .expect("COVERAGE_BELOW_MINIMUM finding");
    assert_eq!(finding["reason"], "COVERAGE_BELOW_MINIMUM");
    assert_eq!(finding["detail"]["coverage_pct"], 41.18);
    assert_eq!(finding["detail"]["min_required_pct"], 95.0);
    assert_eq!(finding["detail"]["unexecuted_ranges"][0]["bytes"], 20);

    // Stored finding is retrievable via `mukoz show <finding_id>`
    let fd_id = finding["finding_id"].as_str().expect("finding_id");
    let (shown, show_code) = mukoz_run(&["show", fd_id, "--store", st_rej.to_str().unwrap()]);
    assert_eq!(show_code, 0, "{shown:#}");
    assert_eq!(shown["data"]["kind"], "finding");
    assert_eq!(shown["data"]["property"], "audit.candidate_coverage");
    assert_eq!(shown["data"]["failure_predicate"], "COVERAGE_BELOW_MINIMUM");

    // Library API parity for `--min-cand-coverage 95.0`
    let api_rej = mukoz::api::compare_with_options(
        &fx.suite_ref,
        &fx.suite_cand_fallback,
        &fx.dir.join("st-api-reject"),
        &mukoz::api::CompareOptions {
            min_cand_coverage: Some(95.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(api_rej["assessment"]["admission"], "REJECT");
    assert_eq!(api_rej["findings"][0]["reason"], "COVERAGE_BELOW_MINIMUM");

    // 3) `--min-cand-coverage 95.0 --gate` (and 100.0) ACCEPTS (exit 0) tight fully-covered candidate `.o`
    let (acc_v, acc_code) = mukoz_run(&[
        "compare",
        fx.suite_ref.to_str().unwrap(),
        fx.suite_cand_tight.to_str().unwrap(),
        "--min-cand-coverage",
        "95.0",
        "--gate",
        "--store",
        fx.dir.join("st-accept").to_str().unwrap(),
    ]);
    assert_eq!(acc_code, 0, "{acc_v:#}");
    let ad = &acc_v["data"];
    assert_eq!(ad["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");
    assert_eq!(ad["coverage"]["candidate"]["coverage_pct"], 100.0);
    assert_eq!(ad["warnings"], serde_json::json!([]));
    let acc_claim = ad["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "audit.candidate_coverage")
        .expect("audit.candidate_coverage claim");
    assert_eq!(acc_claim["evaluation"], "SATISFIED_IN_SCOPE");

    // 4) Unmeasured candidate emulated coverage (native-only candidate suite) -> NotEvaluated -> HOLD (exit 10)
    let suite_cand_native = fx.dir.join("suite.cand_native.toml");
    std::fs::write(
        &suite_cand_native,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"ent.cand.native\"\ncontract = \"contract.toml\"\nbinding = \"binding.obj.toml\"\nexecutors = [\"native-routine\"]\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"20261215\"\nboundary = \"product\"\nrandom_cases = 16\n\n[generate.vars.a]\nmax = \"bv64(1023)\"\n",
            fx.dir.join("cand_tight.o")
        ),
    )
    .unwrap();
    let (hold_v, hold_code) = mukoz_run(&[
        "compare",
        fx.suite_ref.to_str().unwrap(),
        suite_cand_native.to_str().unwrap(),
        "--min-cand-coverage",
        "95.0",
        "--gate",
        "--store",
        fx.dir.join("st-hold").to_str().unwrap(),
    ]);
    assert_eq!(hold_code, 10, "{hold_v:#}");
    assert_eq!(hold_v["data"]["assessment"]["admission"], "HOLD");
    let hold_claim = hold_v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "audit.candidate_coverage")
        .expect("audit.candidate_coverage claim");
    assert_eq!(hold_claim["evaluation"], "NOT_EVALUATED");

    // 5) Vacuous scope (0 admitted emulated cases) with `--min-cand-coverage 95.0 --gate` -> NotEvaluated -> HOLD (exit 10)
    std::fs::write(
        fx.dir.join("contract.vacuous.toml"),
        r#"schema = "mukoz.contract/1"
id = "ent.vacuous_add64"
boundary = "routine"

[inputs]
a = "bv64"
b = "bv64"

[results]
value = "bv64"

[[requires]]
id = "impossible"
expr = "ult(input.a, bv64(0))"

[[ensures]]
id = "sum"
expr = "result.value == input.a + input.b"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
    )
    .unwrap();
    let vac_raw_bind = fx.dir.join("binding.vac.raw.toml");
    std::fs::write(
        &vac_raw_bind,
        std::fs::read_to_string(fx.dir.join("binding.raw.toml"))
            .unwrap()
            .replace("ent.bounded_add64", "ent.vacuous_add64"),
    )
    .unwrap();
    let vac_obj_bind = fx.dir.join("binding.vac.obj.toml");
    std::fs::write(
        &vac_obj_bind,
        std::fs::read_to_string(fx.dir.join("binding.obj.toml"))
            .unwrap()
            .replace("ent.bounded_add64", "ent.vacuous_add64"),
    )
    .unwrap();
    let vac_ref_suite = fx.dir.join("suite.vac.ref.toml");
    std::fs::write(
        &vac_ref_suite,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"ent.vac.ref\"\ncontract = \"contract.vacuous.toml\"\nbinding = \"binding.vac.raw.toml\"\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"1\"\nboundary = \"none\"\nrandom_cases = 16\n",
            fx.dir.join("ref.bin")
        ),
    )
    .unwrap();
    let vac_cand_suite = fx.dir.join("suite.vac.cand.toml");
    std::fs::write(
        &vac_cand_suite,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"ent.vac.cand\"\ncontract = \"contract.vacuous.toml\"\nbinding = \"binding.vac.obj.toml\"\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"1\"\nboundary = \"none\"\nrandom_cases = 16\n",
            fx.dir.join("cand_fallback.o")
        ),
    )
    .unwrap();
    let (vac_v, vac_code) = mukoz_run(&[
        "compare",
        vac_ref_suite.to_str().unwrap(),
        vac_cand_suite.to_str().unwrap(),
        "--min-cand-coverage",
        "95.0",
        "--gate",
        "--store",
        fx.dir.join("st-vac").to_str().unwrap(),
    ]);
    assert_eq!(vac_code, 10, "{vac_v:#}");
    assert_eq!(vac_v["data"]["assessment"]["admission"], "HOLD");
    let vac_claim = vac_v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "audit.candidate_coverage")
        .expect("audit.candidate_coverage claim");
    assert_eq!(vac_claim["evaluation"], "NOT_EVALUATED");
}

#[cfg(feature = "enterprise")]
#[test]
fn enterprise_min_cand_coverage_gates_on_exact_bytes_not_rounded_percentage() {
    setup_api_emu();
    let fx = setup_fixture("ent-cov-boundary");

    // 20000-byte candidate `.o` with exactly 1 unexecuted byte (19999/20000 = 99.995%, reported
    // rounded as `coverage_pct = 100.0`):
    //   lea rax, [rdi + rsi]          (4)
    //   xchg ax, ax  (66 90)           (2)
    //   4998 x nop dword [rax + 0]     (4 each, 19992)
    //   ret                            (1)
    //   int3  (unexecuted)             (1)
    let mut code: Vec<u8> = vec![0x48, 0x8d, 0x04, 0x37, 0x66, 0x90];
    for _ in 0..4998 {
        code.extend_from_slice(&[0x0f, 0x1f, 0x40, 0x00]);
    }
    code.extend_from_slice(&[0xc3, 0xcc]);
    assert_eq!(code.len(), 20_000);
    let obj = fx.dir.join("cand_boundary.o");
    std::fs::write(&obj, build_elf64_rel_obj(62, "bounded_add64", &code)).unwrap();
    let cand_text = std::fs::read_to_string(&fx.suite_cand_tight).unwrap().replace(
        &format!("{:?}", fx.dir.join("cand_tight.o")),
        &format!("{:?}", obj),
    );
    let suite_cand = fx.dir.join("suite.cand_boundary.toml");
    std::fs::write(&suite_cand, cand_text).unwrap();

    let run = |min: &str, store: &str| {
        let st = fx.dir.join(store);
        mukoz_run(&[
            "compare",
            fx.suite_ref.to_str().unwrap(),
            suite_cand.to_str().unwrap(),
            "--min-cand-coverage",
            min,
            "--gate",
            "--store",
            st.to_str().unwrap(),
        ])
    };
    let claim_eval = |v: &Value| {
        v["data"]["claims"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["property"] == "audit.candidate_coverage")
            .expect("audit.candidate_coverage claim")["evaluation"]
            .clone()
    };

    // 100% minimum: the 1 unexecuted byte must REJECT even though `coverage_pct` reads 100.0.
    let (v100, code100) = run("100", "st-100");
    assert_eq!(v100["data"]["coverage"]["candidate"]["total_code_bytes"], 20_000, "{v100:#}");
    assert_eq!(v100["data"]["coverage"]["candidate"]["executed_bytes"], 19_999, "{v100:#}");
    assert_eq!(v100["data"]["coverage"]["candidate"]["coverage_pct"], 100.0, "{v100:#}");
    assert_eq!(code100, 11, "{v100:#}");
    assert_eq!(v100["data"]["assessment"]["admission"], "REJECT");
    assert_eq!(claim_eval(&v100), "VIOLATED");

    // 99.99% minimum: 99.995% is enough.
    let (v9999, code9999) = run("99.99", "st-9999");
    assert_eq!(code9999, 0, "{v9999:#}");
    assert_eq!(v9999["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");
    assert_eq!(claim_eval(&v9999), "SATISFIED_IN_SCOPE");

    let _ = std::fs::remove_dir_all(&fx.dir);
}
