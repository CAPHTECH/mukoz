//! ③ Overlapping instructions and a two-ISA polyglot (docs/13-design-review.md §3.4): no `src/` support is
//! needed. The existing per-ISA suites run on the same file and the test joins the two verdicts.
//! Fixture decodings: fixtures/artifact/README.md.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-poly-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn check(suite: &str, artifact: &str) -> Value {
    let store = tempdir("store");
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(["check", suite, "--artifact", artifact, "--store", store.to_str().unwrap()]).output().unwrap();
    let _ = std::fs::remove_dir_all(&store);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

const X86: &str = "examples/add64/suite.x86_64.toml";
const A64: &str = "examples/add64/suite.aarch64.toml";
const POLY: &str = "fixtures/artifact/poly_add64.bin";

#[test]
fn one_polyglot_file_is_accepted_by_both_isa_suites() {
    let (x, a) = (check(X86, POLY), check(A64, POLY));
    for (isa, v) in [("x86_64", &x), ("aarch64", &a)] {
        assert_eq!(admission(v), "ACCEPT_WITHIN_SCOPE", "{isa}: {:#}", v["data"]["assessment"]);
        assert_eq!(v["data"]["assessment"]["scope"]["cases_completed"], 4160, "{isa}");
    }
    let digest = |v: &Value| v["data"]["assessment"]["scope"]["artifact"]["digest"].clone();
    assert!(digest(&x).is_string());
    assert_eq!(digest(&x), digest(&a), "both verdicts are about the same bytes");
    assert_ne!(x["data"]["assessment"]["scope"]["target"], a["data"]["assessment"]["scope"]["target"]);
}

#[test]
fn breaking_the_x86_half_rejects_only_the_x86_reading() {
    let mut b = std::fs::read(POLY).unwrap();
    // 0x10: lea rax, [rdi+rsi] (48 8d 04 37) -> lea rax, [rdi+rdi] (48 8d 04 3f); AArch64 never reaches it.
    assert_eq!(b[0x13], 0x37);
    b[0x13] = 0x3f;
    let p = tempdir("mut").join("poly_add64_mut_x86.bin");
    std::fs::write(&p, &b).unwrap();
    let p = p.to_str().unwrap();
    let x = check(X86, p);
    assert_eq!(admission(&x), "REJECT", "{:#}", x["data"]["assessment"]);
    assert!(x["data"]["claims"].as_array().unwrap().iter().any(|c| c["property"] == "arith.add64/sum" && c["evaluation"] == "VIOLATED"), "{:#}", x["data"]["claims"]);
    let a = check(A64, p);
    assert_eq!(admission(&a), "ACCEPT_WITHIN_SCOPE", "{:#}", a["data"]["assessment"]);
}

#[test]
fn a_jump_into_the_middle_of_an_instruction_is_executed_as_written() {
    // `jmp -1` lands on the displacement byte 0xff of the jmp itself: `ff c0` = inc eax.
    let v = check("examples/add32/suite.x86_64.toml", "fixtures/artifact/overlap_add32.bin");
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
}
