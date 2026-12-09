//! Optional `import_table_addr` in `mukoz.link/1` (docs/12 §12.3): enables native-mappable import
//! tables (e.g. `0x80_000f_0000` on macOS arm64) while preserving the `0xf0000` default.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-link-addr-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(root()).output().expect("run mukoz");
    let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)));
    (out.status.code().unwrap_or(-1), v)
}

/// `sum3(a, b, c)` calling slot 0 at `0x80_000f_0000` via:
/// `movz x16, #0x80, lsl #32; movk x16, #0xf, lsl #16; ldr x16, [x16]; blr x16`
fn sum3_high_table_bin() -> Vec<u8> {
    let words: [u32; 16] = [
        0xa9be_7bfd, // stp x29, x30, [sp, #-32]!
        0x9100_03fd, // mov x29, sp
        0xf900_0bf3, // str x19, [sp, #16]
        0xaa02_03f3, // mov x19, x2
        0xd2c0_1010, // movz x16, #0x80, lsl #32
        0xf2a0_01f0, // movk x16, #0xf, lsl #16
        0xf940_0210, // ldr x16, [x16]
        0xd63f_0200, // blr x16
        0xaa13_03e1, // mov x1, x19
        0xd2c0_1010, // movz x16, #0x80, lsl #32
        0xf2a0_01f0, // movk x16, #0xf, lsl #16
        0xf940_0210, // ldr x16, [x16]
        0xd63f_0200, // blr x16
        0xf940_0bf3, // ldr x19, [sp, #16]
        0xa8c2_7bfd, // ldp x29, x30, [sp], #32
        0xd65f_03c0, // ret
    ];
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn write_link_project(dir: &Path, abi: &str, import_table_addr: Option<&str>, with_monitor: bool, executors: Option<&str>) -> PathBuf {
    let main_bin = dir.join("sum3_high.bin");
    std::fs::write(&main_bin, sum3_high_table_bin()).unwrap();

    let arith_bin = dir.join("add64.bin");
    std::fs::copy(root().join("fixtures/aarch64/add64.bin"), &arith_bin).unwrap();

    let header = match import_table_addr {
        Some(a) => format!("schema = \"mukoz.link/1\"\nimport_table_addr = {a}\n"),
        None => "schema = \"mukoz.link/1\"\n".to_string(),
    };
    let monitor = if with_monitor {
        format!("\n[monitors]\n\"arith.add64\" = {:?}\n", root().join("examples/add64/suite.aarch64.toml"))
    } else {
        String::new()
    };
    let link_path = dir.join("link.toml");
    std::fs::write(
        &link_path,
        format!(
            "{header}\n[[modules]]\nname = \"main\"\npath = \"sum3_high.bin\"\nexports = {{ sum3 = 0 }}\n\n[[modules]]\nname = \"arith\"\npath = \"add64.bin\"\nexports = {{ add64 = 0 }}\n\n[imports]\n0 = \"arith.add64\"\n{monitor}",
        ),
    )
    .unwrap();

    let binding_path = dir.join("binding.toml");
    std::fs::write(
        &binding_path,
        format!(
            "schema = \"mukoz.binding/1\"\nid = \"arith.sum3@aarch64-{abi}\"\ncontract = \"arith.sum3\"\ntarget = \"aarch64/raw/{abi}/none\"\nlink = \"link.toml\"\n\n[entry]\nkind = \"symbol\"\nsymbol = \"main.sum3\"\n\n[arguments]\nx0 = \"input.a\"\nx1 = \"input.b\"\nx2 = \"input.c\"\n\n[results]\nvalue = \"x0\"\n\n[completion]\nkind = \"return_to_sentinel\"\n"
        ),
    )
    .unwrap();

    let exec_line = executors.map(|e| format!("executors = {e}\n")).unwrap_or_default();
    let suite_path = dir.join("suite.toml");
    std::fs::write(
        &suite_path,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"arith.sum3.aarch64.high_table\"\ncontract = {:?}\nbinding = \"binding.toml\"\n{exec_line}\n[generate]\nseed = \"20261210\"\nboundary = \"product\"\nrandom_cases = 64\n",
            root().join("examples/link_sum3/contract.toml"),
        ),
    )
    .unwrap();
    suite_path
}

#[test]
fn aarch64_link_with_high_import_table_addr_accepts_and_monitors() {
    let dir = tempdir("accept");
    let store = tempdir("store");
    let suite = write_link_project(&dir, "aapcs64", Some("0x80000f0000"), true, None);
    let (code, v) = mukoz(&["check", suite.to_str().unwrap(), "--store", store.to_str().unwrap()]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v:#}");
    let high_digest = v["data"]["assessment"]["scope"]["artifact"]["digest"].as_str().unwrap().to_string();

    // Changing import_table_addr changes the composite linked artifact digest, while omitting it keeps
    // the legacy module-only digest.
    let dir_other = tempdir("accept-other");
    let suite_other = write_link_project(&dir_other, "aapcs64", Some("0x80000e0000"), false, None);
    let (_, v_other) = mukoz(&["check", suite_other.to_str().unwrap(), "--store", store.to_str().unwrap()]);
    assert_ne!(v_other["data"]["assessment"]["scope"]["artifact"]["digest"].as_str().unwrap(), high_digest);

    let (code, v) = mukoz(&[
        "check",
        suite.to_str().unwrap(),
        "--module",
        &format!("arith={}", root().join("fixtures/aarch64/add64_mut_sub.bin").display()),
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["data"]["assessment"]["admission"], "REJECT", "{v:#}");
    let violated: Vec<&str> = v["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["property"].as_str())
        .collect();
    assert!(violated.contains(&"link.arith.add64.ensures"), "{violated:?}");
}

#[test]
fn invalid_import_table_addr_fails_closed() {
    let bad = [
        ("zero", "0"),
        ("below_min", "0x4000"),
        ("unaligned", "0x80000f0004"),
        ("overlaps_module_0", "0x8000100000"),
        ("overlaps_module_1", "0x8000200000"),
        ("overlaps_reserved_sentinel", "0x8004000000"),
        ("overlaps_data_base", "0x8010000000"),
        ("above_user_half_boundary", "0x800000000000"),
        ("above_user_half_high", "0x7000000000000000"),
    ];
    for (tag, addr) in bad {
        let dir = tempdir(tag);
        let store = tempdir("err-store");
        let suite = write_link_project(&dir, "aapcs64", Some(addr), false, None);
        let (code, v) = mukoz(&["check", suite.to_str().unwrap(), "--store", store.to_str().unwrap()]);
        assert_eq!(code, 2, "{tag}: {v:#}");
        assert_eq!(v["ok"], false, "{tag}: {v:#}");
        assert_eq!(v["errors"][0]["code"], "LINK_ERROR", "{tag}: {v:#}");
    }
}

#[test]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn aarch64_link_with_high_import_table_addr_maps_natively_on_macos() {
    let store = tempdir("native-store");
    let (_, probe) = mukoz(&["platform", "probe", "--store", store.to_str().unwrap()]);
    if probe["data"]["capabilities"]["seatbelt_deny_default"]["confirmed"] != true {
        eprintln!("skipping native link test: seatbelt_deny_default not confirmed");
        return;
    }

    let dir = tempdir("native-zone");
    let pol = tempdir("native-pol").join("policy.toml");
    let isolation = r#"["network_restriction", "filesystem_restriction", "resource_limits", "descendant_process_control", "credential_isolation"]"#;
    std::fs::write(
        &pol,
        format!(
            "[[native_trial_zones]]\nid = \"link-zone\"\nartifact_dir = \"{}\"\nexecutors = [\"native-routine\"]\ntargets = [\"aarch64/raw/apple-arm64/none\"]\nrequire_isolation = {isolation}\nmax_wall_ms_per_case = 1000\n",
            dir.display(),
        ),
    )
    .unwrap();

    let suite = write_link_project(&dir, "apple-arm64", Some("0x80000f0000"), false, Some("[\"emulated\", \"native-routine\"]"));
    let (code, v) = mukoz(&["check", suite.to_str().unwrap(), "--policy", pol.to_str().unwrap(), "--store", store.to_str().unwrap()]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v:#}");
    let high_digest = v["data"]["assessment"]["scope"]["artifact"]["digest"].as_str().unwrap().to_string();

    // Changing import_table_addr changes the composite linked artifact digest, while omitting it keeps
    // the legacy module-only digest.
    let dir_other = tempdir("accept-other");
    let suite_other = write_link_project(&dir_other, "aapcs64", Some("0x80000e0000"), false, None);
    let (_, v_other) = mukoz(&["check", suite_other.to_str().unwrap(), "--store", store.to_str().unwrap()]);
    assert_ne!(v_other["data"]["assessment"]["scope"]["artifact"]["digest"].as_str().unwrap(), high_digest);
    let diff = v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "differential.emulated_vs_native-routine")
        .unwrap();
    assert_eq!(diff["evaluation"], "SATISFIED_IN_SCOPE", "{diff:#}");
}
