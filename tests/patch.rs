//! ⑥ Data in instructions and Binding `[[patch]]` (docs/13-design-review.md §3.4): contract values bound to
//! instruction fields of a raw template, patched per case. Fixture decodings: fixtures/artifact/README.md.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-patch-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz(args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(root()).output().unwrap();
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
}

fn check(suite: &str, store: &Path, artifact: Option<&str>) -> Value {
    let mut a = vec!["check", suite, "--store", store.to_str().unwrap()];
    if let Some(x) = artifact {
        a.extend(["--artifact", x]);
    }
    mukoz(&a)
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn error(v: &Value) -> (String, String) {
    assert_eq!(v["ok"], false, "{v:#}");
    (v["errors"][0]["code"].as_str().unwrap().to_string(), v["errors"][0]["message"].as_str().unwrap().to_string())
}

const IMM12: &str = "examples/patch_add_k/suite.aarch64.toml";

/// A copy of examples/patch_add_k with `binding.aarch64.toml` replaced by `binding`.
fn add_k_with_binding(binding: &str) -> String {
    let d = tempdir("add_k");
    std::fs::copy(root().join("examples/patch_add_k/contract.toml"), d.join("contract.toml")).unwrap();
    std::fs::write(d.join("binding.aarch64.toml"), binding).unwrap();
    let suite = std::fs::read_to_string(root().join(IMM12)).unwrap().replace("../../fixtures", root().join("fixtures").to_str().unwrap());
    std::fs::write(d.join("suite.toml"), suite).unwrap();
    d.join("suite.toml").display().to_string()
}

fn binding_with_patch(target: &str, patch: &str) -> String {
    format!(
        "schema = \"mukoz.binding/1\"\nid = \"t\"\ncontract = \"arith.add_k\"\ntarget = \"{target}\"\n[entry]\nkind = \"raw_offset\"\noffset = 0\n\
         [arguments]\n{}\n[results]\nvalue = \"{}\"\n[completion]\nkind = \"return_to_sentinel\"\n{patch}\n",
        if target.starts_with("x86_64") { "rdi = \"input.a\"" } else { "x0 = \"input.a\"" },
        if target.starts_with("x86_64") { "rax" } else { "x0" },
    )
}

// ---------------------------------------------------------------- ⑥a data in instructions (no src support)

#[test]
fn a_table_in_movz_movk_immediates_is_judged_like_any_code() {
    let store = tempdir("store");
    let v = check("examples/dii_lookup/suite.aarch64.toml", &store, None);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    // movk x0, #0x5678, lsl #32 -> #0x5679: one table entry is wrong.
    let mut b = std::fs::read(root().join("fixtures/artifact/dii_lookup.bin")).unwrap();
    assert_eq!(b[0x10..0x14], 0xf2ca_cf00u32.to_le_bytes());
    b[0x10..0x14].copy_from_slice(&0xf2ca_cf20u32.to_le_bytes());
    let p = tempdir("mut").join("dii_lookup_mut.bin");
    std::fs::write(&p, &b).unwrap();
    let v = check("examples/dii_lookup/suite.aarch64.toml", &store, Some(p.to_str().unwrap()));
    assert_eq!(admission(&v), "REJECT");
    assert_eq!(v["data"]["findings"][0]["property"], "lab.dii_lookup/table");
}

// ---------------------------------------------------------------- ⑥b [[patch]]

#[test]
fn a_patched_template_is_swept_over_k_and_accepted() {
    for suite in [IMM12, "examples/patch_add_k/suite.movk.aarch64.toml"] {
        let v = check(suite, &tempdir("store"), None);
        assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{suite}: {:#}", v["data"]["assessment"]);
        let k = &v["data"]["assessment"]["scope"]["input_summary"]["input.k"];
        assert_eq!(k["max"], "0xffffff", "{suite}: the sweep reaches the top of the domain");
        assert!(k["distinct"].as_u64().unwrap() > 200, "{suite}: {k}");
        assert_eq!(v["data"]["assessment"]["scope"]["plan_stats"]["excluded_by_requires"], 0, "{suite}");
    }
}

#[test]
fn a_value_out_of_the_field_range_is_hold_never_accept() {
    let v = check("examples/patch_add_k/suite.narrow.aarch64.toml", &tempdir("store"), None);
    assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
    let reasons = v["data"]["assessment"]["reasons"].to_string();
    assert!(reasons.contains("SETUP_ERROR"), "{reasons}");
    assert!(!v["data"]["claims"].as_array().unwrap().iter().any(|c| c["evaluation"] == "VIOLATED"), "an unbuildable case blames no one");
}

#[test]
fn a_patched_counterexample_is_stored_replayed_and_rerun_as_a_regression() {
    let store = tempdir("store");
    // add w0, w0, #k: the 32-bit template mutant.
    let v = check(IMM12, &store, Some("fixtures/artifact/add_k_w.bin"));
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    let f = &v["data"]["findings"][0];
    assert_eq!(f["property"], "arith.add_k/sum");
    // The diagnostics show the bytes that ran: the first word carries this case's k.
    let k = u64::from_str_radix(f["inputs"]["input.k"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let word = 0x1100_0000u32 | ((k & 0xfff) as u32) << 10;
    let first = f["recent_instructions"].as_array().unwrap().iter().find(|i| i["offset"] == "0x0").unwrap_or_else(|| panic!("{f:#}"));
    assert_eq!(first["bytes"], hex(&word.to_le_bytes()), "k = {k:#x}");
    let cx = f["counterexample_id"].as_str().unwrap();
    let r = mukoz(&["replay", cx, "--store", store.to_str().unwrap()]);
    assert_eq!(r["data"]["same_artifact_contract_binding"], true, "{r:#}");
    assert_eq!(r["data"]["property_now"], "VIOLATED", "{r:#}");
    let r = mukoz(&["replay", cx, "--artifact", "fixtures/artifact/add_k.bin", "--store", store.to_str().unwrap()]);
    assert_eq!(r["data"]["property_now"], "SATISFIED_IN_SCOPE", "{r:#}");
    let v = check(IMM12, &store, None);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE");
    assert!(v["data"]["assessment"]["scope"]["regression_cases_run"].as_u64().unwrap() >= 1);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn native_process_with_patch_is_a_binding_mismatch() {
    let d = tempdir("hello");
    std::fs::copy(root().join("examples/hello/contract.toml"), d.join("contract.toml")).unwrap();
    let b = std::fs::read_to_string(root().join("examples/hello/binding.x86_64.raw.toml")).unwrap();
    std::fs::write(d.join("binding.x86_64.raw.toml"), b + "\n[[patch]]\noffset = 0\nencoding = \"u32_le\"\nvalue = \"bv32(0x90909090)\"\n").unwrap();
    let suite = std::fs::read_to_string(root().join("examples/hello/suite.x86_64.raw.native.toml")).unwrap().replace("../../fixtures", root().join("fixtures").to_str().unwrap());
    std::fs::write(d.join("suite.toml"), suite).unwrap();
    let (code, msg) = error(&check(d.join("suite.toml").to_str().unwrap(), &tempdir("store"), None));
    assert_eq!(code, "BINDING_MISMATCH", "{msg}");
    assert!(msg.contains("native-process"), "{msg}");
}

#[test]
fn templates_and_patch_sites_are_checked_at_load() {
    let store = tempdir("store");
    // The imm12 binding over the MOVZ/MOVK template: offset 0 is not an ADD (immediate).
    let (code, msg) = error(&check(IMM12, &store, Some("fixtures/artifact/add_k_movk.bin")));
    assert_eq!(code, "BINDING_MISMATCH", "{msg}");
    assert!(msg.contains("not ADD (immediate)"), "{msg}");
    let a64 = "aarch64/raw/aapcs64/none";
    let p = |offset: u64, enc: &str| format!("[[patch]]\noffset = {offset}\nencoding = \"{enc}\"\nvalue = \"input.k\"\n");
    for (target, patch, want) in [
        (a64, p(0, "aarch64_movz_movk64"), "exceeds the artifact (12 bytes)"),
        (a64, p(2, "aarch64_add_imm12"), "not 4-byte aligned"),
        (a64, p(8, "aarch64_b_imm26"), "not B"),
        (a64, p(0, "aarch64_add_imm12") + &p(0, "u32_le"), "overlaps another patch"),
        (a64, p(0, "arm_imm8"), "encoding `arm_imm8`"),
        (a64, "[[patch]]\noffset = 0\nencoding = \"u32_le\"\nvalue = \"input.k == bv64(1)\"\n".into(), "must be a bitvector, got bool"),
        ("x86_64/raw/sysv-x86_64/none", p(0, "aarch64_add_imm12"), "is an AArch64 encoding"),
    ] {
        let (code, msg) = error(&check(&add_k_with_binding(&binding_with_patch(target, &patch)), &store, None));
        assert_eq!(code, "BINDING_MISMATCH", "{patch}: {msg}");
        assert!(msg.contains(want), "{patch}: {msg}");
    }
}
