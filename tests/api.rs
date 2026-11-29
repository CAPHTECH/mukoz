//! ⑤ `mukoz::api::check`: parity with `mukoz check`, and a non-gating warm-call benchmark.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// This test executable does not sit next to `mukoz-emu-icicle`, so it names the emulator the way any
/// library caller would. A `MUKOZ_EMU` already set (the Unicorn CI job) is kept. Every test calls this first.
fn setup() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("MUKOZ_EMU").is_none() {
            let emu = Path::new(env!("CARGO_BIN_EXE_mukoz")).with_file_name("mukoz-emu-icicle");
            // SAFETY: runs once, before any test of this binary reads the environment or starts a thread.
            unsafe { std::env::set_var("MUKOZ_EMU", emu) };
        }
    });
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!("mukoz-api-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)))
}

fn cli(suite: &Path, artifact: &Path, store: &Path) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(["check", suite.to_str().unwrap(), "--artifact", artifact.to_str().unwrap(), "--store", store.to_str().unwrap()])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true, "{v:#}");
    v["data"].clone()
}

/// The values that legitimately differ between two runs: the run id (it hashes the start time) and the
/// counterexample / divergence ids derived from it.
fn normalize(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Some((p, h)) = s.split_once('-') {
                if ["run", "cx", "dv"].contains(&p) && h.len() == 12 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    *s = format!("{p}-<id>");
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(normalize),
        Value::Object(m) => m.values_mut().for_each(normalize),
        _ => {}
    }
}

#[test]
fn api_data_equals_the_cli_data() {
    setup();
    let cases = [
        ("examples/add64/suite.aarch64.toml", "fixtures/aarch64/add64.bin", "ACCEPT_WITHIN_SCOPE"),
        ("examples/add64/suite.aarch64.toml", "fixtures/aarch64/add64_mut_sub.bin", "REJECT"),
        ("examples/add64/suite.x86_64.toml", "fixtures/x86_64/add64.bin", "ACCEPT_WITHIN_SCOPE"),
    ];
    for (suite, artifact, admission) in cases {
        let (suite, artifact) = (root().join(suite), root().join(artifact));
        let mut c = cli(&suite, &artifact, &tempdir("cli"));
        let mut a = mukoz::api::check(&suite, Some(&artifact), &tempdir("api")).unwrap();
        let mut again = mukoz::api::check(&suite, Some(&artifact), &tempdir("api")).unwrap();
        assert_eq!(a["assessment"]["admission"], admission, "{}", artifact.display());
        assert_ne!(a["run_id"], again["run_id"]);
        for v in [&mut c, &mut a, &mut again] {
            normalize(v);
        }
        assert_eq!(a, c, "{}", artifact.display());
        assert_eq!(again, a, "repeated warm call, {}", artifact.display());
    }
}

#[test]
fn api_errors_are_the_cli_errors() {
    setup();
    let e = mukoz::api::check(&root().join("examples/add64/suite.aarch64.toml"), Some(&root().join("no/such.bin")), &tempdir("err")).unwrap_err();
    assert!(format!("{e:#}").contains("no/such.bin"), "{e:#}");
    let e = mukoz::api::check(&root().join("examples/no_such_suite.toml"), None, &tempdir("err")).unwrap_err();
    assert!(format!("{e:#}").contains("no_such_suite.toml"), "{e:#}");
}

/// Prints p50 / max of 200 warm calls; it asserts nothing about time.
#[test]
fn bench_warm_calls() {
    setup();
    let dir = tempdir("bench");
    std::fs::create_dir_all(&dir).unwrap();
    let ex = root().join("examples/add64");
    for n in [1, 4] {
        let suite = dir.join(format!("suite.{n}.toml"));
        std::fs::write(
            &suite,
            format!(
                "schema = \"mukoz.suite/1\"\nid = \"bench.add64.{n}\"\ncontract = {:?}\nbinding = {:?}\n\n[artifact]\npath = {:?}\n\n[generate]\nboundary = \"none\"\nrandom_cases = {n}\n",
                ex.join("contract.toml"),
                ex.join("binding.aarch64.toml"),
                root().join("fixtures/aarch64/add64.bin")
            ),
        )
        .unwrap();
        let store = dir.join(format!("store.{n}"));
        let first = mukoz::api::check(&suite, None, &store).unwrap();
        assert_eq!(first["assessment"]["scope"]["cases_completed"], n, "{:#}", first["assessment"]);
        let mut ms: Vec<f64> = (0..200)
            .map(|_| {
                let t = std::time::Instant::now();
                mukoz::api::check(&suite, None, &store).unwrap();
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        ms.sort_by(f64::total_cmp);
        println!("bench api::check {n} case(s), 200 warm calls: p50 {:.3} ms, max {:.3} ms", ms[100], ms[199]);
    }
}
