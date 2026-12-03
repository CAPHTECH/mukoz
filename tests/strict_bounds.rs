//! Strict-bounds tails (examples/strict_bounds, from Phase 8 Stage 1: exp8/tasks, exp8/reference):
//! find_byte and utf8_validate, a correct NEON routine each, and three mutants whose over-reads stay
//! inside the page. Native execution with PROT_NONE guard pages passes them; Mukoz rejects each
//! for `machine.memory.access`, because the emulator checks every access against the exact region.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// (task directory, artifact, admission, the only reason).
const SUBJECTS: &[(&str, &str, &str, Option<&str>)] = &[
    ("find_byte", "find_byte_ref", "ACCEPT_WITHIN_SCOPE", None),
    // The last partial block is read with an aligned 16-byte load ending past the buffer.
    ("find_byte", "find_byte_mut_m2_tail_aligned", "REJECT", Some("VIOLATED: machine.memory.access")),
    // The first block is read from the 16-byte boundary below the buffer.
    ("find_byte", "find_byte_mut_m3_head_aligned", "REJECT", Some("VIOLATED: machine.memory.access")),
    ("utf8_validate", "utf8_ref", "ACCEPT_WITHIN_SCOPE", None),
    // The continuation check looks back before the start of the buffer.
    ("utf8_validate", "utf8_mut_m3b_lookback", "REJECT", Some("VIOLATED: machine.memory.access")),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-strict-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn check(suite: &str, artifact: &str, policy: Option<&Path>) -> Value {
    let store = tempdir("store");
    let mut a = vec!["check", suite, "--artifact", artifact, "--store", store.to_str().unwrap()];
    if let Some(p) = policy {
        a.extend(["--policy", p.to_str().unwrap()]);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(&a).current_dir(root()).output().expect("run mukoz");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn claim<'a>(v: &'a Value, p: &str) -> &'a Value {
    v["data"]["claims"].as_array().unwrap().iter().find(|c| c["property"] == p).unwrap_or_else(|| panic!("no claim {p}: {v:#}"))
}

fn assert_verdict(v: &Value, artifact: &str, admission: &str, reason: Option<&str>) {
    let a = &v["data"]["assessment"];
    assert_eq!(a["admission"], admission, "{artifact}: {a:#}");
    assert_eq!(a["reasons"], serde_json::json!(reason.into_iter().collect::<Vec<_>>()), "{artifact}");
}

#[test]
fn page_safe_over_reads_are_rejected_in_the_emulator() {
    for (task, name, admission, reason) in SUBJECTS {
        let v = check(&format!("examples/strict_bounds/{task}/suite.aarch64_apple.toml"), &format!("examples/strict_bounds/{task}/{name}.bin"), None);
        assert_verdict(&v, name, admission, *reason);
    }
}

/// Apple silicon: the hardware runs every mutant case to a normal return (its over-reads hit no
/// guard page), so the differential is NOT_EVALUATED below page granularity in the cases the
/// emulator stopped, never a divergence (and never a native fault, which would count as agreement);
/// the verdict is the emulator's REJECT. A native case that does not finish within the wall limit
/// on a loaded host is BUDGETS_DIFFER: that says nothing about the subject.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn page_safe_over_reads_pass_natively_and_are_rejected() {
    for (task, name, admission, reason) in SUBJECTS {
        let dir = root().join(format!("examples/strict_bounds/{task}"));
        let policy = tempdir("policy").join("policy.toml");
        std::fs::write(
            &policy,
            format!(
                "[[native_trial_zones]]\nid = \"strict\"\nartifact_dir = \"{}\"\nexecutors = [\"native-routine\"]\ntargets = [\"aarch64/raw/apple-arm64/none\"]\nrequire_isolation = [\"network_restriction\", \"filesystem_restriction\", \"resource_limits\", \"descendant_process_control\", \"credential_isolation\"]\nmax_wall_ms_per_case = 1000\n",
                dir.display()
            ),
        )
        .unwrap();
        let v = check(&format!("examples/strict_bounds/{task}/suite.diff.aarch64_apple.toml"), &format!("examples/strict_bounds/{task}/{name}.bin"), Some(&policy));
        assert_verdict(&v, name, admission, *reason);
        let diff = claim(&v, "differential.emulated_vs_native-routine");
        assert_eq!(diff["cases_inconclusive"], 0, "{name}: {diff:#}");
        let stopped = claim(&v, "machine.memory.access")["cases_violated"].as_u64().unwrap();
        let why = |r: &str| diff["not_evaluated_reasons"][r].as_u64().unwrap_or(0);
        assert_eq!(why("BELOW_NATIVE_PAGE_GRANULARITY") + why("BUDGETS_DIFFER"), stopped, "{name}: {diff:#}");
        if *admission == "REJECT" {
            assert!(why("BELOW_NATIVE_PAGE_GRANULARITY") > 0, "{name}: {diff:#}");
        } else {
            assert_eq!(diff["evaluation"], "SATISFIED_IN_SCOPE", "{name}: {diff:#}");
        }
    }
}
