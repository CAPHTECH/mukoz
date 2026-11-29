//! ② encoding constraints and ⑦ slot surgery (docs/13-design-review.md §3.4): Suite `[artifact]` keys
//! `max_bytes`, `sfi_profile`, `base` + `slot`. They are load-time errors (no assessment), like the other
//! artifact checks of docs/06 6.1. Fixture decodings: fixtures/artifact/README.md.
//!
//! The `sfi_profile` verdicts on AArch64 code (`nop_free_code_*`) depend on `crate::sfi::check_bytes` (WS3).

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-art-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn abs(p: &str) -> String {
    root().join(p).display().to_string()
}

fn check(suite: &Path, artifact: Option<&str>) -> Value {
    let store = tempdir("store");
    let mut c = Command::new(env!("CARGO_BIN_EXE_mukoz"));
    c.args(["check", suite.to_str().unwrap(), "--store", store.to_str().unwrap()]).current_dir(root());
    if let Some(a) = artifact {
        c.args(["--artifact", a]);
    }
    let out = c.output().unwrap();
    let _ = std::fs::remove_dir_all(&store);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn error(v: &Value) -> (String, String) {
    assert_eq!(v["ok"], false, "{v:#}");
    assert!(v["data"].is_null(), "a load-time error has no assessment: {v:#}");
    (v["errors"][0]["code"].as_str().unwrap().to_string(), v["errors"][0]["message"].as_str().unwrap().to_string())
}

/// A suite over an existing contract and binding with extra `[artifact]` lines.
fn suite(contract: &str, binding: &str, artifact: &str, extra: &str) -> PathBuf {
    let p = tempdir("suite").join("suite.toml");
    let text = format!(
        "schema = \"mukoz.suite/1\"\nid = \"t\"\ncontract = {:?}\nbinding = {:?}\n\n[artifact]\npath = {:?}\n{extra}\n\n[generate]\nseed = \"1\"\nrandom_cases = 64\n",
        abs(contract),
        abs(binding),
        abs(artifact)
    );
    std::fs::write(&p, text).unwrap();
    p
}

fn add64_a64(artifact: &str, extra: &str) -> PathBuf {
    suite("examples/add64/contract.toml", "examples/add64/binding.aarch64.toml", artifact, extra)
}

fn write_tmp(name: &str, bytes: &[u8]) -> String {
    let p = tempdir("bin").join(name);
    std::fs::write(&p, bytes).unwrap();
    p.display().to_string()
}

const NOP_FREE: &str = "fixtures/aarch64/add64.bin";
const NOP_PADDED: &str = "fixtures/artifact/add64_nop.bin";

// ---------------------------------------------------------------- ② max_bytes

#[test]
fn max_bytes_rejects_a_larger_artifact_at_load() {
    let s = root().join("examples/artifact_checks/suite.max_bytes.aarch64.toml");
    assert_eq!(admission(&check(&s, None)), "ACCEPT_WITHIN_SCOPE");
    let (code, msg) = error(&check(&s, Some(NOP_PADDED)));
    assert_eq!(code, "ARTIFACT_TOO_LARGE", "{msg}");
    assert!(msg.contains("12 bytes") && msg.contains("max_bytes is 8"), "{msg}");
}

// ---------------------------------------------------------------- ② sfi_profile (NOP-free)

#[test]
fn nop_padded_and_nop_free_routines_are_both_correct_without_a_profile() {
    let s = root().join("examples/add64/suite.aarch64.toml");
    for a in [NOP_FREE, NOP_PADDED] {
        assert_eq!(admission(&check(&s, Some(a))), "ACCEPT_WITHIN_SCOPE", "{a}");
    }
}

#[test]
fn nop_free_code_passes_the_nopad_profile() {
    let s = root().join("examples/artifact_checks/suite.nopad.aarch64.toml");
    let v = check(&s, Some(NOP_FREE));
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{v:#}");
    // The profile does not change the subject's JSON: same keys as without it.
    let plain = check(&root().join("examples/add64/suite.aarch64.toml"), Some(NOP_FREE));
    let keys = |v: &Value| v["data"]["assessment"]["scope"].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&v), keys(&plain));
}

#[test]
fn nop_free_code_rejects_a_nop_padded_routine_at_load() {
    let s = root().join("examples/artifact_checks/suite.nopad.aarch64.toml");
    let (code, msg) = error(&check(&s, Some(NOP_PADDED)));
    assert_eq!(code, "SFI_VIOLATION", "{msg}");
}

#[test]
fn sfi_profile_needs_an_aarch64_raw_target() {
    let s = suite("examples/add64/contract.toml", "examples/add64/binding.x86_64.toml", "fixtures/x86_64/add64.bin", "sfi_profile = \"aarch64-leaf-v1\"");
    let (code, msg) = error(&check(&s, None));
    assert_eq!(code, "UNSUPPORTED_FEATURE", "{msg}");
    assert!(msg.contains("sfi_profile"), "{msg}");
}

// ---------------------------------------------------------------- ⑦ base + slot

const SLOT: &str = "examples/artifact_checks/suite.slot.aarch64.toml";
const HOST: &str = "fixtures/artifact/slot_host.bin";
const FILLED: &str = "fixtures/artifact/slot_add64.bin";

#[test]
fn a_change_inside_the_slot_is_judged_by_the_contract() {
    let s = root().join(SLOT);
    let v = check(&s, None);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{v:#}");
    assert_eq!(v["data"]["assessment"]["scope"]["artifact"]["bytes"], 12);
    // Still inside the slot, but wrong: sub x0, x0, x1 (0xcb010000).
    let mut b = std::fs::read(root().join(FILLED)).unwrap();
    b[4..8].copy_from_slice(&0xcb01_0000u32.to_le_bytes());
    assert_eq!(admission(&check(&s, Some(&write_tmp("slot_sub.bin", &b)))), "REJECT");
}

#[test]
fn a_change_outside_the_slot_is_a_load_error() {
    let mut b = std::fs::read(root().join(FILLED)).unwrap();
    b[0] ^= 0x20; // movz x9, #0 -> movz x9, #1: harmless, but not the base
    let (code, msg) = error(&check(&root().join(SLOT), Some(&write_tmp("slot_outside.bin", &b))));
    assert_eq!(code, "SLOT_MISMATCH", "{msg}");
    assert!(msg.contains("byte 0x0 lies outside the slot [0x4, 0x8)"), "{msg}");
    let mut b = std::fs::read(root().join(FILLED)).unwrap();
    b[8] ^= 1; // the byte just past the slot
    let (code, msg) = error(&check(&root().join(SLOT), Some(&write_tmp("slot_after.bin", &b))));
    assert_eq!(code, "SLOT_MISMATCH", "{msg}");
    assert!(msg.contains("byte 0x8"), "{msg}");
}

#[test]
fn a_length_change_is_a_load_error() {
    let mut b = std::fs::read(root().join(FILLED)).unwrap();
    b.extend_from_slice(&0xd503_201fu32.to_le_bytes());
    let (code, msg) = error(&check(&root().join(SLOT), Some(&write_tmp("slot_longer.bin", &b))));
    assert_eq!(code, "SLOT_MISMATCH", "{msg}");
    assert!(msg.contains("16 bytes") && msg.contains("is 12"), "{msg}");
}

#[test]
fn a_slot_outside_the_base_or_without_a_base_is_a_usage_error() {
    let s = add64_a64(FILLED, &format!("base = {:?}\nslot = {{ offset = 8, len = 8 }}", abs(HOST)));
    let (code, msg) = error(&check(&s, None));
    assert_eq!(code, "USAGE", "{msg}");
    assert!(msg.contains("exceeds the base"), "{msg}");
    let s = add64_a64(FILLED, &format!("base = {:?}\nslot = {{ offset = {}, len = {} }}", abs(HOST), i64::MAX, i64::MAX));
    assert_eq!(error(&check(&s, None)).0, "USAGE");
    let s = add64_a64(FILLED, "slot = { offset = 4, len = 4 }");
    assert_eq!(error(&check(&s, None)).0, "USAGE");
    let s = add64_a64(FILLED, &format!("base = {:?}", abs(HOST)));
    assert_eq!(error(&check(&s, None)).0, "USAGE");
}

#[test]
fn slots_are_file_offsets_in_a_mach_o_too() {
    // The whole Mach-O is the base; the slot covers the "hello\n" bytes it prints.
    let base = std::fs::read(root().join("fixtures/process/hello_a64.macho")).unwrap();
    let at = base.windows(6).position(|w| w == b"hello\n").unwrap();
    let extra = format!("base = {:?}\nslot = {{ offset = {at}, len = 6 }}", abs("fixtures/process/hello_a64.macho"));
    let s = suite("examples/hello/contract.toml", "examples/hello/binding.aarch64.macho.toml", "fixtures/process/hello_a64.macho", &extra);
    assert_eq!(admission(&check(&s, None)), "ACCEPT_WITHIN_SCOPE");
    let mut b = base.clone();
    b[at] = b'j'; // inside the slot: loads, and the contract rejects the output
    assert_eq!(admission(&check(&s, Some(&write_tmp("jello.macho", &b)))), "REJECT");
    let mut b = base.clone();
    b[at + 6] ^= 0xff; // outside the slot
    assert_eq!(error(&check(&s, Some(&write_tmp("hello_outside.macho", &b)))).0, "SLOT_MISMATCH");
}
