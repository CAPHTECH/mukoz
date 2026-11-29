//! ④ `mukoz probe-silicon` (docs/13-design-review.md §3.2). The probes run on Apple silicon only;
//! elsewhere the command is UNSUPPORTED_FEATURE.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-probe-silicon-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz(args: &[&str]) -> (Value, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().expect("run mukoz");
    let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)));
    (v, out.status.code().unwrap_or(-1))
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn zone_policy(dir: &std::path::Path) -> PathBuf {
    let p = tempdir("policy").join("policy.toml");
    std::fs::write(
        &p,
        format!(
            "[[native_trial_zones]]\nid = \"probe\"\nartifact_dir = \"{}\"\nexecutors = [\"native-routine\"]\ntargets = [\"aarch64/raw/apple-arm64/none\"]\nrequire_isolation = [\"network_restriction\", \"filesystem_restriction\", \"resource_limits\", \"descendant_process_control\", \"credential_isolation\"]\n",
            dir.display()
        ),
    )
    .unwrap();
    p
}

#[test]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn default_probes_are_classified_and_stored() {
    let st = tempdir("store");
    let pol = zone_policy(&tempdir("zone"));
    let (v, code) = mukoz(&["probe-silicon", "--policy", pol.to_str().unwrap(), "--store", st.to_str().unwrap()]);
    assert_eq!(code, 0, "{v:#}");
    let d = &v["data"];
    assert_eq!(d["permitted_by"], "zone:probe");
    assert_eq!(d["probe_set"]["source"], "builtin");
    let class = |name: &str| d["results"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap_or_else(|| panic!("no probe {name}: {d:#}")).clone();
    assert_eq!(class("nop")["class"], "accepted");
    assert_eq!(class("nop")["reg_diff"], serde_json::json!({}));
    assert_eq!(class("add x0, x0, x1")["class"], "accepted");
    assert_eq!(class("add x0, x0, x1")["reg_diff"]["x0"], serde_json::json!(["0x0", "0x1010101"]));
    assert_eq!(class("udf #0")["class"], "sigill");
    assert_eq!(class("svc #0x80 (x16 is not a system call number)")["class"], "sigsys");
    assert_eq!(class("mrs x0, midr_el1")["class"], "sigill");
    // AMX depends on the chip (verified accepted on M4 Max); the preamble is part of the record.
    let amx = class("amx clr after amx set");
    assert!(amx["class"] == "accepted" || amx["class"] == "sigill", "{amx}");
    assert_eq!(amx["preamble"], serde_json::json!(["0x00201220"]));
    assert!(d["timing"].as_str().unwrap().starts_with("not recorded"));
    let stored: Value = serde_json::from_slice(&std::fs::read(st.join("host/silicon-probe.json")).unwrap()).unwrap();
    assert_eq!(&stored, d);
}

#[test]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn nothing_is_probed_without_a_permit_and_a_spec_outside_the_zone_is_refused() {
    let st = tempdir("store");
    let (v, _) = mukoz(&["probe-silicon", "--store", st.to_str().unwrap()]);
    assert_eq!(v["errors"][0]["code"], "NATIVE_NOT_PERMITTED", "{v:#}");
    assert!(!st.join("host/silicon-probe.json").exists());

    let zone = tempdir("zone");
    let spec = "schema = \"mukoz.silicon-probe/1\"\n[[probe]]\nname = \"mov x0, #7\"\nwords = [0xd28000e0]\n";
    let outside = tempdir("outside").join("probe.toml");
    std::fs::write(&outside, spec).unwrap();
    let pol = zone_policy(&zone);
    let (v, _) = mukoz(&["probe-silicon", "--spec", outside.to_str().unwrap(), "--policy", pol.to_str().unwrap(), "--store", st.to_str().unwrap()]);
    assert_eq!(v["errors"][0]["code"], "NATIVE_NOT_PERMITTED", "{v:#}");

    let inside = zone.join("probe.toml");
    std::fs::write(&inside, spec).unwrap();
    let (v, code) = mukoz(&["probe-silicon", "--spec", inside.to_str().unwrap(), "--policy", pol.to_str().unwrap(), "--store", st.to_str().unwrap()]);
    assert_eq!(code, 0, "{v:#}");
    let r = &v["data"]["results"][0];
    assert_eq!(r["class"], "accepted");
    assert_eq!(r["reg_diff"]["x0"], serde_json::json!(["0x0", "0x7"]));
}

#[test]
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn probe_silicon_is_unsupported_off_apple_silicon() {
    let st = tempdir("store");
    let (v, code) = mukoz(&["probe-silicon", "--store", st.to_str().unwrap()]);
    assert_eq!(code, 4);
    assert_eq!(v["errors"][0]["code"], "UNSUPPORTED_FEATURE", "{v:#}");
}
