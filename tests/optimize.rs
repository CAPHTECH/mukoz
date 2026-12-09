//! ⑧ `mukoz optimize`: deletion-only greedy search with `check` as the oracle.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const SUITE: &str = "examples/add64/suite.aarch64.toml";
/// nop ; add x0, x0, #0 ; add x0, x0, x1 ; nop ; add x0, x0, #0 ; ret
const SEED: &str = "examples/optimize/add64_padded.aarch64.bin";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!("mukoz-opt-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)))
}

fn mukoz(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(root()).output().unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.code().unwrap(), v)
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd {
            let p = e.unwrap().path();
            if p.is_dir() { v.extend(files(&p)) } else { v.push(p) }
        }
    }
    v
}

#[test]
fn a_padded_seed_shrinks_to_the_minimal_routine_and_only_the_winner_reaches_the_store() {
    let store = tempdir("store");
    let out = tempdir("out").with_extension("bin");
    let (st, v) = mukoz(&["optimize", SUITE, "--artifact", SEED, "--out", out.to_str().unwrap(), "--store", store.to_str().unwrap()]);
    assert_eq!(st, 0, "{v:#}");
    let d = &v["data"];
    assert_eq!(d["admission"], "ACCEPT_WITHIN_SCOPE");
    assert_eq!((d["seed_bytes"].as_u64(), d["best_bytes"].as_u64()), (Some(24), Some(8)));
    assert_eq!(d["removed_offsets"], serde_json::json!([0, 4, 12, 16]));
    assert_eq!(d["completed"], true);
    // The seed, one pass over 6 words (4 kept deletions, 2 refused) and one pass over the 2 left.
    assert_eq!(d["checks_used"], 9);
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(root().join("fixtures/aarch64/add64.bin")).unwrap());

    // Candidates that lost the sum or the RET were REJECTed in the scratch store: the user's store holds the
    // final run only, with no counterexample and no regression case.
    let kept = files(&store);
    assert!(files(&store.join("regressions")).is_empty(), "{kept:?}");
    let items = files(&store.join("items"));
    assert_eq!(items.len(), 1, "{items:?}");
    let run: Value = serde_json::from_slice(&std::fs::read(&items[0]).unwrap()).unwrap();
    assert_eq!(run["kind"], "run");
    assert_eq!(run["data"]["run_id"], d["run_id"]);
    assert_eq!(run["data"]["assessment"]["scope"]["artifact"]["digest"], d["best_digest"]);
    assert_eq!(run["data"]["assessment"]["scope"]["cases_completed"], 4160, "the winner is checked in full");
}

#[test]
fn budget_exhaustion_is_reported() {
    let store = tempdir("budget");
    let (st, v) = mukoz(&["optimize", SUITE, "--artifact", SEED, "--budget", "3", "--store", store.to_str().unwrap()]);
    assert_eq!(st, 0, "{v:#}");
    let d = &v["data"];
    assert_eq!((d["completed"].clone(), d["checks_used"].clone(), d["budget"].clone()), (Value::Bool(false), Value::from(3), Value::from(3)));
    assert_eq!(d["removed_offsets"], serde_json::json!([0, 4]));
    assert_eq!(d["best_bytes"], 16);
    assert_eq!(d["admission"], "ACCEPT_WITHIN_SCOPE");
    assert_eq!(d["out"], Value::Null);
}

#[test]
fn a_seed_that_is_not_accepted_is_refused_without_touching_the_store() {
    let store = tempdir("reject");
    let (st, v) = mukoz(&["optimize", SUITE, "--artifact", "fixtures/aarch64/add64_mut_sub.bin", "--store", store.to_str().unwrap()]);
    assert_eq!(st, 2);
    assert_eq!(v["errors"][0]["code"], "SEED_NOT_ACCEPTED", "{v:#}");
    assert!(files(&store.join("regressions")).is_empty() && files(&store.join("items")).is_empty());
}

#[test]
fn a_winner_not_accepted_against_the_users_store_is_not_written() {
    // The user's store holds a failed engine qualification for this host and engine: every check against
    // it is HOLD, while the search (scratch store, qualified afresh) still accepts candidates.
    let store = tempdir("unqualified");
    mukoz(&["platform", "qualify", "--isa", "aarch64", "--store", store.to_str().unwrap()]);
    let rec = store.join("host/qualification-aarch64.json");
    let mut q: Value = serde_json::from_slice(&std::fs::read(&rec).unwrap()).unwrap();
    q["passed"] = Value::Bool(false);
    std::fs::write(&rec, serde_json::to_vec(&q).unwrap()).unwrap();
    let out = tempdir("not-written").with_extension("bin");
    let (st, v) = mukoz(&["optimize", SUITE, "--artifact", SEED, "--out", out.to_str().unwrap(), "--store", store.to_str().unwrap()]);
    assert_eq!(st, 2, "{v:#}");
    assert_eq!(v["errors"][0]["code"], "OPTIMIZE_NOT_ACCEPTED", "{v:#}");
    assert!(v["errors"][0]["message"].as_str().unwrap().contains("HOLD"), "{v:#}");
    assert!(!out.exists(), "--out must stay untouched");
}

#[test]
fn only_raw_aarch64_routines_are_optimized() {
    let store = tempdir("x86");
    let (st, v) = mukoz(&["optimize", "examples/add64/suite.x86_64.toml", "--artifact", "fixtures/x86_64/add64.bin", "--store", store.to_str().unwrap()]);
    assert_eq!((st, v["errors"][0]["code"].clone()), (2, Value::from("UNSUPPORTED_FEATURE")), "{v:#}");
    let (st, v) = mukoz(&["optimize", SUITE, "--store", store.to_str().unwrap()]);
    assert_eq!((st, v["errors"][0]["code"].clone()), (2, Value::from("USAGE")), "{v:#}");
}

#[test]
fn optimize_skips_deletions_that_violate_sfi_profile() {
    let dir = tempdir("sfi-opt");
    std::fs::create_dir_all(&dir).unwrap();
    let ex = root().join("examples/add64");
    let suite = dir.join("suite.sfi.toml");
    std::fs::write(
        &suite,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"opt.sfi.add64\"\ncontract = {:?}\nbinding = {:?}\n\n[artifact]\npath = {:?}\nsfi_profile = \"aarch64-leaf-v1\"\n\n[generate]\nboundary = \"none\"\nrandom_cases = 16\n",
            ex.join("contract.toml"),
            ex.join("binding.aarch64.toml"),
            root().join(SEED),
        ),
    )
    .unwrap();
    let store = dir.join("store");
    let out = dir.join("best.bin");
    let (st, v) = mukoz(&[
        "optimize",
        suite.to_str().unwrap(),
        "--artifact",
        SEED,
        "--out",
        out.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(st, 0, "{v:#}");
    assert_eq!(v["data"]["admission"], "ACCEPT_WITHIN_SCOPE");
    assert_eq!(v["data"]["best_bytes"], 8);
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(root().join("fixtures/aarch64/add64.bin")).unwrap());
}
