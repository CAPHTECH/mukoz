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

fn cli_args(args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(root()).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(v["ok"], true, "{v:#}");
    v["data"].clone()
}

fn cli(suite: &Path, artifact: &Path, store: &Path) -> Value {
    cli_args(&["check", suite.to_str().unwrap(), "--artifact", artifact.to_str().unwrap(), "--store", store.to_str().unwrap()])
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

#[test]
fn check_with_options_supports_fail_fast_modules_and_policy() {
    setup();

    // --fail-fast parity
    let suite = root().join("examples/add64/suite.aarch64.toml");
    let bad = root().join("fixtures/aarch64/add64_mut_sub.bin");
    let mut cli_ff = cli_args(&[
        "check",
        suite.to_str().unwrap(),
        "--artifact",
        bad.to_str().unwrap(),
        "--fail-fast",
        "--store",
        tempdir("ff-cli").to_str().unwrap(),
    ]);
    let mut api_ff = mukoz::api::check_with_options(
        &suite,
        Some(&bad),
        &tempdir("ff-api"),
        &mukoz::api::CheckOptions { fail_fast: true, ..Default::default() },
    )
    .unwrap();
    assert_eq!(api_ff["assessment"]["admission"], "REJECT");
    assert!(api_ff["assessment"]["scope"]["cases_skipped"].as_u64().unwrap() > 0);
    normalize(&mut cli_ff);
    normalize(&mut api_ff);
    assert_eq!(api_ff, cli_ff);

    // --module parity
    let link_suite = root().join("examples/link_sum3/suite.toml");
    let mod_art = root().join("fixtures/x86_64/add64_mut_sub.bin");
    let mut cli_mod = cli_args(&[
        "check",
        link_suite.to_str().unwrap(),
        "--module",
        &format!("arith={}", mod_art.display()),
        "--store",
        tempdir("mod-cli").to_str().unwrap(),
    ]);
    let mut api_mod = mukoz::api::check_with_options(
        &link_suite,
        None,
        &tempdir("mod-api"),
        &mukoz::api::CheckOptions { modules: vec![("arith", &mod_art)], ..Default::default() },
    )
    .unwrap();
    assert_eq!(api_mod["assessment"]["admission"], "REJECT");
    normalize(&mut cli_mod);
    normalize(&mut api_mod);
    assert_eq!(api_mod, cli_mod);

    // --policy parity
    let pol_dir = tempdir("pol");
    std::fs::create_dir_all(&pol_dir).unwrap();
    let pol_path = pol_dir.join("policy.toml");
    std::fs::write(&pol_path, "").unwrap();
    let diff_suite = root().join("examples/add64/suite.diff.aarch64_apple.toml");
    let good = root().join("fixtures/aarch64/add64.bin");
    let mut cli_pol = cli_args(&[
        "check",
        diff_suite.to_str().unwrap(),
        "--artifact",
        good.to_str().unwrap(),
        "--policy",
        pol_path.to_str().unwrap(),
        "--store",
        tempdir("pol-cli").to_str().unwrap(),
    ]);
    let mut api_pol = mukoz::api::check_with_options(
        &diff_suite,
        Some(&good),
        &tempdir("pol-api"),
        &mukoz::api::CheckOptions { policy: Some(&pol_path), ..Default::default() },
    )
    .unwrap();
    assert_eq!(api_pol["assessment"]["scope"]["platform"]["policy"]["path"], pol_path.display().to_string());
    normalize(&mut cli_pol);
    normalize(&mut api_pol);
    assert_eq!(api_pol, cli_pol);
}

/// A library caller may check from several threads at once: every native-routine child must report to
/// its own caller, so each differential run agrees with the emulator.
#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn concurrent_native_checks_each_see_their_own_results() {
    setup();
    let (binding, artifact, target) = if cfg!(target_os = "linux") {
        ("binding.x86_64.toml", "fixtures/x86_64/add64.bin", "x86_64/raw/sysv-x86_64/none")
    } else {
        ("binding.aarch64_apple.toml", "fixtures/aarch64/add64.bin", "aarch64/raw/apple-arm64/none")
    };
    let dir = tempdir("concurrent");
    std::fs::create_dir_all(&dir).unwrap();
    let ex = root().join("examples/add64");
    let suite = dir.join("suite.toml");
    std::fs::write(
        &suite,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"concurrent.add64\"\ncontract = {:?}\nbinding = {:?}\nexecutors = [\"emulated\", \"native-routine\"]\n\n[artifact]\npath = {:?}\n\n[generate]\nboundary = \"none\"\nrandom_cases = 200\n",
            ex.join("contract.toml"),
            ex.join(binding),
            root().join(artifact)
        ),
    )
    .unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "[[native_trial_zones]]\nid = \"z\"\nartifact_dir = {:?}\nexecutors = [\"native-routine\"]\ntargets = [\"{target}\"]\nrequire_isolation = []\nmax_wall_ms_per_case = 1000\n",
            root().join("fixtures")
        ),
    )
    .unwrap();
    let runs: Vec<_> = (0..4)
        .map(|i| {
            let (suite, policy, store) = (suite.clone(), policy.clone(), dir.join(format!("store.{i}")));
            std::thread::spawn(move || {
                mukoz::api::check_with_options(&suite, None, &store, &mukoz::api::CheckOptions { policy: Some(&policy), ..Default::default() }).unwrap()
            })
        })
        .collect();
    for r in runs {
        let v = r.join().unwrap();
        assert_eq!(v["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{:#}", v["assessment"]);
    }
}

#[test]
fn show_replay_shrink_and_regressions_parity() {
    setup();
    let store = tempdir("loop");
    let suite = root().join("examples/todo/suite.x86_64.elf.toml");
    let bad = root().join("fixtures/process/todo_x86_mut_nonl.elf");
    let fixed = root().join("fixtures/process/todo_x86.elf");

    let checked = mukoz::api::check_with_options(
        &suite,
        Some(&bad),
        &store,
        &mukoz::api::CheckOptions { fail_fast: true, ..Default::default() },
    )
    .unwrap();
    assert_eq!(checked["assessment"]["admission"], "REJECT");
    let run_id = checked["run_id"].as_str().unwrap();
    let cx_id = checked["findings"][0]["counterexample_id"].as_str().unwrap();

    // show
    let shown_run = mukoz::api::show(run_id, None, false, &store).unwrap();
    assert_eq!(shown_run["kind"], "run");
    assert_eq!(shown_run, cli_args(&["show", run_id, "--store", store.to_str().unwrap()]));

    let shown_cx = mukoz::api::show(cx_id, Some(2), true, &store).unwrap();
    assert_eq!(shown_cx["kind"], "counterexample");
    assert_eq!(shown_cx, cli_args(&["show", cx_id, "--page", "2", "--disasm", "--store", store.to_str().unwrap()]));

    // replay (original failing, then fixed)
    let rep_bad = mukoz::api::replay(cx_id, None, &store).unwrap();
    assert_eq!(rep_bad["property_now"], "VIOLATED");
    assert_eq!(rep_bad["same_artifact_contract_binding"], true);
    assert_eq!(rep_bad, cli_args(&["replay", cx_id, "--store", store.to_str().unwrap()]));

    let rep_fixed = mukoz::api::replay(cx_id, Some(&fixed), &store).unwrap();
    assert_eq!(rep_fixed["property_now"], "SATISFIED_IN_SCOPE");
    assert_eq!(rep_fixed["same_artifact_contract_binding"], false);
    assert_eq!(
        rep_fixed,
        cli_args(&["replay", cx_id, "--artifact", fixed.to_str().unwrap(), "--store", store.to_str().unwrap()])
    );

    // shrink
    let shrunk = mukoz::api::shrink(cx_id, Some(200), &store).unwrap();
    assert_eq!(shrunk["completed"], true, "{shrunk:#}");
    let shrunk_id = shrunk["counterexample_id"].as_str().unwrap();
    assert_eq!(mukoz::api::replay(shrunk_id, None, &store).unwrap()["property_now"], "VIOLATED");

    // regressions_list + regressions_prune
    let regs = mukoz::api::regressions_list(&suite, &store).unwrap();
    assert_eq!(regs, cli_args(&["regressions", "list", suite.to_str().unwrap(), "--store", store.to_str().unwrap()]));
    let total_before = regs["total"].as_u64().unwrap();
    assert!(total_before >= 1);
    let case_id = regs["items"][0]["id"].as_str().unwrap().to_string();
    let pruned = mukoz::api::regressions_prune(&suite, &case_id, &store).unwrap();
    assert_eq!(pruned["pruned"], case_id);
    let regs_after = mukoz::api::regressions_list(&suite, &store).unwrap();
    assert_eq!(regs_after["total"], total_before - 1);
}

#[test]
fn sfi_platform_inspect_and_optimize_parity() {
    setup();

    // sfi_check, sfi_check_bytes, sfi_export
    let add64 = root().join("fixtures/aarch64/add64.bin");
    let sfi_file = mukoz::api::sfi_check(&add64, None).unwrap();
    assert_eq!(sfi_file["allowed"], true);
    assert_eq!(sfi_file, cli_args(&["sfi", "check", add64.to_str().unwrap()]));

    let bytes = std::fs::read(&add64).unwrap();
    let mut sfi_mem = mukoz::api::sfi_check_bytes(&bytes, None).unwrap();
    assert_eq!(sfi_mem["allowed"], true);
    assert_eq!(sfi_mem["path"], Value::Null);
    sfi_mem["path"] = Value::String(add64.display().to_string());
    assert_eq!(sfi_mem, sfi_file);

    // Denied instruction returns Ok(data) with allowed = false and violations populated.
    let bad_bytes: Vec<u8> = [0xd400_0001u32, 0xd65f_03c0].iter().flat_map(|w| w.to_le_bytes()).collect();
    let denied = mukoz::api::sfi_check_bytes(&bad_bytes, Some("aarch64-leaf-nopad-v1")).unwrap();
    assert_eq!(denied["allowed"], false);
    assert!(!denied["violations"].as_array().unwrap().is_empty());
    assert!(mukoz::api::sfi_check_bytes(&bytes, Some("no-such-profile")).is_err());

    let exported = mukoz::api::sfi_export(Some("aarch64-apple-amx-leaf-v1")).unwrap();
    assert_eq!(exported, cli_args(&["sfi", "export", "--profile", "aarch64-apple-amx-leaf-v1"]));

    // platform_probe, platform_qualify, platform_show
    let st = tempdir("platform");
    let probe = mukoz::api::platform_probe(&st).unwrap();
    let qual = mukoz::api::platform_qualify("aarch64", &st).unwrap();
    assert_eq!(qual["passed"], true);
    let shown = mukoz::api::platform_show(&st).unwrap();
    assert_eq!(shown["probe"], probe);
    assert_eq!(shown["engine_qualification"]["aarch64"], qual);
    assert_eq!(shown, cli_args(&["platform", "show", "--store", st.to_str().unwrap()]));
    assert!(mukoz::api::platform_qualify("riscv64", &st).is_err());

    // inspect
    let insp = mukoz::api::inspect(&add64).unwrap();
    assert_eq!(insp, cli_args(&["inspect", add64.to_str().unwrap()]));

    // optimize
    let opt_dir = tempdir("optimize");
    std::fs::create_dir_all(&opt_dir).unwrap();
    let opt_out = opt_dir.join("best.bin");
    let opt_store = opt_dir.join("store");
    let suite = root().join("examples/add64/suite.aarch64.toml");
    let seed = root().join("examples/optimize/add64_padded.aarch64.bin");
    let opt = mukoz::api::optimize(&suite, &seed, Some(20), Some(&opt_out), &opt_store).unwrap();
    assert_eq!(opt["admission"], "ACCEPT_WITHIN_SCOPE");
    assert_eq!(opt["best_bytes"], 8);
    assert_eq!(std::fs::read(&opt_out).unwrap(), bytes);
}
