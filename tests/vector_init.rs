//! v0..v31 do not start at 0 (docs/10-decisions.md §10.3, docs/05-execution.md): an accumulator
//! the routine forgets to zero is a value mismatch, not a lucky ACCEPT. Emulated only.

use serde_json::Value;
use std::process::Command;

const SUITE: &str = "examples/vec_acc/suite.aarch64_apple.toml";

fn check(artifact: &str) -> Value {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let store = std::env::temp_dir().join(format!("mukoz-vec-init-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(["check", SUITE, "--artifact", artifact, "--store", store.to_str().unwrap()])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run mukoz");
    let _ = std::fs::remove_dir_all(&store);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)))
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn sum(v: &Value) -> &str {
    v["data"]["claims"].as_array().unwrap().iter().find(|c| c["property"] == "simd.vec_acc/sum").expect("sum claim")["evaluation"].as_str().unwrap()
}

#[test]
fn an_accumulator_zeroed_by_the_routine_is_accepted() {
    let v = check("examples/vec_acc/acc.bin");
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
}

#[test]
fn a_missing_accumulator_init_is_rejected() {
    let v = check("examples/vec_acc/acc_mut_noinit.bin");
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    assert_eq!(sum(&v), "VIOLATED");
}

/// The high 64 bits are filled too: zeroing only v0.d[0] is not enough.
#[test]
fn zeroing_only_the_low_half_is_rejected() {
    let v = check("examples/vec_acc/acc_mut_lo.bin");
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    assert_eq!(sum(&v), "VIOLATED");
}
