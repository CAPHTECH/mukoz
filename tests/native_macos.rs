//! native-routine on aarch64 macOS: fork + Seatbelt deny-default, the shifted aarch64 layout and
//! the emulated/native differential (docs/13-design-review.md §3.1, D1, D2). Apple silicon only;
//! verified on the development machine, not in CI.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const NATIVE: &str = "examples/add64/suite.native.aarch64_apple.toml";
const DIFF: &str = "examples/add64/suite.diff.aarch64_apple.toml";
const TARGET: &str = "aarch64/raw/apple-arm64/none";
const ISOLATION: &str = r#"["network_restriction", "filesystem_restriction", "resource_limits", "descendant_process_control", "credential_isolation"]"#;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-native-macos-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz(args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(root()).output().expect("run mukoz");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// Raw aarch64 code from instruction words, in a fresh zone directory.
fn routine(name: &str, words: &[u32]) -> (PathBuf, PathBuf) {
    let dir = tempdir("zone");
    let p = dir.join(format!("{name}.bin"));
    std::fs::write(&p, words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>()).unwrap();
    (dir, p)
}

/// One trial zone per directory, each for the apple-arm64 routine target.
fn policy(dirs: &[&Path]) -> PathBuf {
    let p = tempdir("policy").join("policy.toml");
    let zones: String = dirs
        .iter()
        .enumerate()
        .map(|(i, d)| format!("[[native_trial_zones]]\nid = \"z{i}\"\nartifact_dir = \"{}\"\nexecutors = [\"native-routine\"]\ntargets = [\"{TARGET}\"]\nrequire_isolation = {ISOLATION}\nmax_wall_ms_per_case = 1000\n", d.display()))
        .collect();
    std::fs::write(&p, zones).unwrap();
    p
}

fn check(suite: &str, artifact: &Path, policy: &Path, extra: &[&str]) -> Value {
    let st = tempdir("store");
    let mut a = vec!["check", suite, "--artifact", artifact.to_str().unwrap(), "--store", st.to_str().unwrap(), "--policy", policy.to_str().unwrap()];
    a.extend(extra);
    mukoz(&a)
}

fn claim<'a>(v: &'a Value, p: &str) -> &'a Value {
    v["data"]["claims"].as_array().unwrap().iter().find(|c| c["property"] == p).unwrap_or_else(|| panic!("no claim {p}: {v:#}"))
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn fixture(name: &str) -> PathBuf {
    root().join(format!("fixtures/aarch64/{name}.bin"))
}

/// Crash reports macOS wrote for mukoz since `since`.
fn crash_reports(since: std::time::SystemTime) -> Vec<String> {
    let dir = std::env::var_os("HOME").map(PathBuf::from).unwrap().join("Library/Logs/DiagnosticReports");
    std::fs::read_dir(dir)
        .map(|r| r.filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with("mukoz") && e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t >= since)).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

#[test]
fn add64_runs_natively_and_agrees_with_the_emulator() {
    let pol = policy(&[&root().join("fixtures")]);
    let v = check(NATIVE, &fixture("add64"), &pol, &[]);
    assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
    for p in ["arith.add64/sum", "machine.returned", "machine.abi.callee_saved", "effects.no_forbidden"] {
        assert_eq!(claim(&v, p)["evaluation"], "SATISFIED_IN_SCOPE", "{p}");
    }
    // Page-granular guards and an unobserved x18 cannot establish these claims.
    for p in ["machine.memory.access", "machine.abi.reserved"] {
        assert_eq!(claim(&v, p)["evaluation"], "NOT_EVALUATED", "{p}");
        assert!(claim(&v, p)["not_evaluated_reasons"]["REQUIRED_CAPABILITY_UNAVAILABLE"].as_u64().unwrap() > 0);
    }
    let p = &v["data"]["assessment"]["scope"]["platform"]["native-routine"];
    assert_eq!(p["permitted_by"], "zone:z0");
    for c in ["network_restriction", "filesystem_restriction", "descendant_process_control", "resource_limits"] {
        assert!(p["isolation_applied"].as_array().unwrap().iter().any(|x| x == c), "{c}: {p}");
    }

    let d = check(DIFF, &fixture("add64"), &pol, &[]);
    assert_eq!(admission(&d), "ACCEPT_WITHIN_SCOPE", "{:#}", d["data"]["assessment"]);
    assert_eq!(claim(&d, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
}

#[test]
fn native_mutants_are_rejected_for_the_announced_property() {
    let (zone, wild) = routine("wild", &[0xf900_0020, 0xd65f_03c0]); // str x0, [x1]; ret
    let pol = policy(&[&root().join("fixtures"), &zone]);
    for (art, prop) in [
        (fixture("add64_mut_sub"), "arith.add64/sum"),
        (fixture("add64_mut_clobber_x19"), "machine.abi.callee_saved"),
        (fixture("add64_mut_brk"), "effects.no_forbidden"),
        (wild, "machine.memory.access"),
    ] {
        let v = check(NATIVE, &art, &pol, &["--fail-fast"]);
        assert_eq!(admission(&v), "REJECT", "{}", art.display());
        assert_eq!(claim(&v, prop)["evaluation"], "VIOLATED", "{}", art.display());
    }
}

#[test]
fn a_nonterminating_routine_times_out_and_holds() {
    let v = check(NATIVE, &fixture("add64_mut_loop"), &policy(&[&root().join("fixtures")]), &[]);
    assert_eq!(admission(&v), "HOLD");
    assert!(claim(&v, "machine.returned")["inconclusive_reasons"]["TIMEOUT"].as_u64().unwrap() > 0);
    assert!(v["data"]["assessment"]["limitations"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().starts_with("native_cases_stopped_after")));
}

#[test]
fn faults_are_classified_and_leave_no_crash_report() {
    let since = std::time::SystemTime::now() - std::time::Duration::from_secs(1);
    let (zone, wild) = routine("wild", &[0xf900_0020, 0xd65f_03c0]); // str x0, [x1]; ret
    let jump = zone.join("jump.bin");
    std::fs::write(&jump, 0xd61f_0020u32.to_le_bytes()).unwrap(); // br x1
    let pol = policy(&[&root().join("fixtures"), &zone]);
    let v = check(NATIVE, &wild, &pol, &["--fail-fast"]);
    let f = &v["data"]["findings"][0];
    assert_eq!(f["stop"]["kind"], "memory_violation", "{f:#}");
    assert_eq!(f["stop"]["access"], "write");
    assert_eq!(f["stop"]["pc_offset"], "0x0");
    let v = check(NATIVE, &jump, &pol, &["--fail-fast"]);
    assert_eq!(v["data"]["findings"][0]["stop"]["kind"], "left_code", "{:#}", v["data"]["findings"]);
    let v = check(NATIVE, &fixture("add64_mut_udf"), &pol, &["--fail-fast"]);
    assert_eq!(admission(&v), "HOLD");
    assert!(claim(&v, "machine.returned")["inconclusive_reasons"]["UNSUPPORTED_DURING_RUN"].as_u64().unwrap() > 0);
    let v = check(NATIVE, &fixture("add64_mut_brk"), &pol, &["--fail-fast"]);
    assert_eq!(v["data"]["findings"][0]["stop"]["kind"], "forbidden_effect");
    // ReportCrash writes asynchronously.
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(crash_reports(since), Vec::<String>::new());
}

#[test]
fn what_native_cannot_observe_is_not_a_divergence() {
    // x18 written: the emulator stops on the reserved register; natively x18 is not observed.
    let pol = policy(&[&root().join("fixtures")]);
    let v = check(DIFF, &fixture("add64_x18_temp"), &pol, &["--fail-fast"]);
    assert_eq!(admission(&v), "REJECT");
    assert_eq!(claim(&v, "machine.abi.reserved")["evaluation"], "VIOLATED");
    let d = claim(&v, "differential.emulated_vs_native-routine");
    assert_eq!(d["evaluation"], "NOT_EVALUATED", "{d}");
    assert!(d["not_evaluated_reasons"]["OUTSIDE_NATIVE_ROUTINE_OBSERVATION"].as_u64().unwrap() > 0);
    // A system call with a valid number: Seatbelt or the kernel refuses it and the routine returns.
    let (zone, svc) = routine("svc", &[0xd280_0090, 0xd400_1001, 0x8b01_0000, 0xd65f_03c0]); // mov x16, #4; svc #0x80; add x0, x0, x1; ret
    let v = check(DIFF, &svc, &policy(&[&zone]), &["--fail-fast"]);
    assert_eq!(claim(&v, "effects.no_forbidden")["evaluation"], "VIOLATED");
    let d = claim(&v, "differential.emulated_vs_native-routine");
    assert_eq!(d["evaluation"], "NOT_EVALUATED", "{d}");
    assert!(d["not_evaluated_reasons"]["OUTSIDE_NATIVE_ROUTINE_OBSERVATION"].as_u64().unwrap() > 0);
}

#[test]
fn aapcs64_routines_are_not_run_natively_on_macos() {
    let st = tempdir("aapcs");
    let suite = st.join("suite.toml");
    let text = std::fs::read_to_string(root().join(NATIVE)).unwrap();
    let text = text.replace("contract = \"contract.toml\"", &format!("contract = \"{}\"", root().join("examples/add64/contract.toml").display()));
    let text = text.replace("binding = \"binding.aarch64_apple.toml\"", &format!("binding = \"{}\"", root().join("examples/add64/binding.aarch64.toml").display()));
    std::fs::write(&suite, text).unwrap();
    let v = check(suite.to_str().unwrap(), &fixture("add64"), &policy(&[&root().join("fixtures")]), &[]);
    assert_eq!(admission(&v), "HOLD");
    let why = v["data"]["assessment"]["scope"]["platform"]["native-routine"]["not_run"].as_str().unwrap();
    assert!(why.starts_with("REQUIRED_CAPABILITY_UNAVAILABLE") && why.contains("x18"), "{why}");
}

/// ①, native side: AMX set/clr around an add, in the sandboxed child. Gated at run time by the
/// probe-silicon AMX probe; without AMX the test reports a structured skip and checks nothing.
#[test]
fn amx_routine_runs_natively_inside_the_sandbox() {
    let (zone, amx) = routine("amx", &[0x0020_1220, 0x8b01_0000, 0x0020_1221, 0xd65f_03c0]); // amx set; add x0, x0, x1; amx clr; ret
    let pol = policy(&[&zone]);
    if !amx_available(&pol) {
        return;
    }
    let v = check(NATIVE, &amx, &pol, &[]);
    assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
    for c in ["arith.add64/sum", "machine.returned", "machine.abi.callee_saved", "effects.no_forbidden"] {
        assert_eq!(claim(&v, c)["evaluation"], "SATISFIED_IN_SCOPE", "{c}");
    }
}

/// Whether this CPU runs AMX in the sandbox, from the built-in probe-silicon AMX probe; prints a
/// structured skip reason when it does not.
fn amx_available(pol: &Path) -> bool {
    let st = tempdir("probe");
    let p = mukoz(&["probe-silicon", "--policy", pol.to_str().unwrap(), "--store", st.to_str().unwrap()]);
    let probe = p["data"]["results"].as_array().unwrap_or_else(|| panic!("{p:#}")).iter().find(|r| r["preamble"][0] == "0x00201220").unwrap().clone();
    if probe["class"] != "accepted" {
        eprintln!("{}", serde_json::json!({ "skipped": "AMX_UNAVAILABLE", "probe": probe }));
    }
    probe["class"] == "accepted"
}

/// ① end to end: the emulator's AMX subset and the hardware agree on the outer-product routine, and a
/// mutant that stores the wrong Z row is rejected by the contract under both executors.
#[test]
fn amx_emulation_agrees_with_the_hardware() {
    let dir = root().join("examples/amx");
    let pol = policy(&[&dir]);
    if !amx_available(&pol) {
        return;
    }
    let suite = "examples/amx/suite.diff.aarch64_apple.toml";
    let v = check(suite, &dir.join("outer16.bin"), &pol, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    assert_eq!(v["data"]["assessment"]["scope"]["platform"]["native-routine"]["permitted_by"], "zone:z0");
    let m = check(suite, &dir.join("outer16_mut_row.bin"), &pol, &[]);
    assert_eq!(admission(&m), "REJECT", "{:#}", m["data"]["assessment"]);
    assert_eq!(claim(&m, "amx.outer16/outer_product")["evaluation"], "VIOLATED");
}

/// Whether the emulator in use carries the Enterprise SLEIGH pack (SMMLA and SDOT semantics).
fn enterprise_engine(v: &Value) -> bool {
    v["data"]["assessment"]["scope"]["platform"]["emulated"]["engine"].as_str().unwrap_or("").contains("enterprise edition")
}

/// SMMLA, USMMLA, UMMLA (and SMMLA with Vd == Vn) agree byte for byte with the hardware over 381
/// cases (boundary bytes and accumulators at the 32-bit wrap, then random). With the Community
/// SLEIGH tree the emulator keeps the upstream pcodeop stubs, so the same suite holds.
#[test]
fn smmla_family_emulation_agrees_with_the_hardware() {
    let dir = root().join("examples/smmla");
    let pol = policy(&[&dir]);
    let i8mm = Command::new("sysctl").args(["-n", "hw.optional.arm.FEAT_I8MM"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1").unwrap_or(false);
    if !i8mm {
        eprintln!("{}", serde_json::json!({ "skipped": "FEAT_I8MM_UNAVAILABLE" }));
        return;
    }
    let suite = "examples/smmla/suite.diff.aarch64_apple.toml";
    let v = check(suite, &dir.join("mmla.bin"), &pol, &[]);
    if !enterprise_engine(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        assert!(v["data"]["assessment"]["reasons"].to_string().contains("UNSUPPORTED_DURING_RUN"));
        return;
    }
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(v["data"]["assessment"]["scope"]["cases_completed"], 381);
    assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    let m = check(suite, &dir.join("mmla_mut_swap.bin"), &pol, &[]);
    assert_eq!(admission(&m), "REJECT", "{:#}", m["data"]["assessment"]);
    assert_eq!(claim(&m, "simd.mmla/smmla")["evaluation"], "VIOLATED");
    assert_eq!(claim(&m, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
}

/// AMX fma32 with pair loads: the emulator and the hardware agree byte for byte on arbitrary bit
/// patterns (NaN results are the default NaN, subnormals kept) and, under Enterprise, the float
/// contract holds under both executors.
#[test]
fn amx_fma32_emulation_agrees_with_the_hardware() {
    let dir = root().join("examples/amx");
    let pol = policy(&[&dir]);
    if !amx_available(&pol) {
        return;
    }
    let v = check("examples/amx/suite.fma32_bits.diff.aarch64_apple.toml", &dir.join("fma32.bin"), &pol, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    if cfg!(feature = "enterprise") {
        let v = check("examples/amx/suite.fma32.diff.aarch64_apple.toml", &dir.join("fma32.bin"), &pol, &[]);
        assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
        assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    }
}

/// AMX fma16, f16 and f32 Z: the emulator and the hardware agree byte for byte on arbitrary bit
/// patterns and, under Enterprise, the exact f32-Z contract holds under both executors.
#[test]
fn amx_fma16_emulation_agrees_with_the_hardware() {
    let dir = root().join("examples/amx");
    let pol = policy(&[&dir]);
    if !amx_available(&pol) {
        return;
    }
    let v = check("examples/amx/suite.fma16_bits.diff.aarch64_apple.toml", &dir.join("fma16.bin"), &pol, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    if cfg!(feature = "enterprise") {
        let v = check("examples/amx/suite.fma16.diff.aarch64_apple.toml", &dir.join("fma16.bin"), &pol, &[]);
        assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
        assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
        let m = check("examples/amx/suite.fma16.diff.aarch64_apple.toml", &dir.join("fma16_mut_skip.bin"), &pol, &[]);
        assert_eq!(admission(&m), "REJECT", "{:#}", m["data"]["assessment"]);
        assert_eq!(claim(&m, "amx.fma16/f32_accumulate")["evaluation"], "VIOLATED");
        assert_eq!(claim(&m, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    }
}

/// v0..v31 start natively at the same nonzero per-case values as in the emulator (low and high
/// 64 bits): a routine that never zeroes its accumulator, or zeroes only v0.d[0], is REJECTed for
/// the value while the two executors still agree on every byte.
#[test]
fn vector_registers_start_at_the_same_nonzero_values_natively() {
    let dir = root().join("examples/vec_acc");
    let pol = policy(&[&dir]);
    let suite = "examples/vec_acc/suite.diff.aarch64_apple.toml";
    let v = check(suite, &dir.join("acc.bin"), &pol, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(claim(&v, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE");
    for m in ["acc_mut_noinit.bin", "acc_mut_lo.bin"] {
        let r = check(suite, &dir.join(m), &pol, &[]);
        assert_eq!(admission(&r), "REJECT", "{m}: {:#}", r["data"]["assessment"]);
        assert_eq!(claim(&r, "simd.vec_acc/sum")["evaluation"], "VIOLATED", "{m}");
        assert_eq!(claim(&r, "differential.emulated_vs_native-routine")["evaluation"], "SATISFIED_IN_SCOPE", "{m}");
    }
}
