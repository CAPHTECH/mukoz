//! ① Apple AMX in the emulated executor (examples/amx): enabled only for the apple-arm64 ABI.
//! Emulated only, so the result does not depend on the host. The routine's AMX sequence was
//! cross-checked byte for byte against an Apple M4 Max (docs/13-design-review.md §3.2).

use serde_json::Value;
use std::process::Command;

fn check(suite: &str, artifact: Option<&str>) -> Value {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let store = std::env::temp_dir().join(format!("mukoz-amx-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let mut c = Command::new(env!("CARGO_BIN_EXE_mukoz"));
    c.args(["check", suite, "--store", store.to_str().unwrap()]).current_dir(env!("CARGO_MANIFEST_DIR"));
    if let Some(a) = artifact {
        c.args(["--artifact", a]);
    }
    let out = c.output().expect("run mukoz");
    let _ = std::fs::remove_dir_all(&store);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)))
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn reasons(v: &Value) -> String {
    v["data"]["assessment"]["reasons"].to_string()
}

const APPLE: &str = "examples/amx/suite.aarch64_apple.toml";

/// The Unicorn emulator (mukoz-emu, selected with MUKOZ_EMU) ignores the `amx` field, so AMX
/// words stay undefined instructions there.
fn unicorn(v: &Value) -> bool {
    v["data"]["assessment"]["scope"]["platform"]["emulated"]["engine"].as_str().unwrap_or("").starts_with("unicorn")
}

#[test]
fn the_amx_routine_is_accepted_on_the_apple_abi() {
    let v = check(APPLE, None);
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        assert!(reasons(&v).contains("UNSUPPORTED_DURING_RUN"), "{}", reasons(&v));
        return;
    }
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(v["data"]["assessment"]["scope"]["cases_completed"], 257);
}

#[test]
fn the_same_bytes_are_not_accepted_without_amx() {
    let v = check("examples/amx/suite.aarch64.toml", None);
    assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
    assert!(reasons(&v).contains("UNSUPPORTED_DURING_RUN"), "{}", reasons(&v));
}

#[test]
fn an_amx_op_without_set_is_unsupported_not_accepted() {
    let v = check(APPLE, Some("examples/amx/outer16_mut_noset.bin"));
    assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
    assert!(reasons(&v).contains("UNSUPPORTED_DURING_RUN"), "{}", reasons(&v));
}

#[test]
fn an_amx_load_outside_the_regions_is_a_memory_violation() {
    let v = check(APPLE, Some("examples/amx/outer16_mut_oob.bin"));
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    let f = &v["data"]["findings"][0];
    assert_eq!(f["property"], "machine.memory.access");
    assert_eq!(f["stop"]["kind"], "memory_violation");
    assert_eq!(f["stop"]["access"], "read");
    assert_eq!(f["stop"]["size"], 64);
    assert_eq!(f["stop"]["pc_offset"], "0x8");
    assert!(f["stop"]["detail"].as_str().unwrap().contains("8 bytes past the end of region `x`"), "{}", f["stop"]);
}

#[test]
fn storing_the_wrong_z_row_is_rejected() {
    let v = check(APPLE, Some("examples/amx/outer16_mut_row.bin"));
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    assert_eq!(v["data"]["findings"][0]["property"], "amx.outer16/outer_product");
}

const FMA32: &str = "examples/amx/suite.fma32.aarch64_apple.toml";
/// The same routine under a contract that asserts no value (Community: no f32 builtins needed).
const FMA32_BITS: &str = "examples/amx/suite.fma32_bits.aarch64_apple.toml";

#[test]
fn fma32_with_pair_loads_is_accepted_under_the_float_contract() {
    let v = check(FMA32, None);
    if !cfg!(feature = "enterprise") {
        assert_eq!(v["ok"], false, "{v:#}");
        assert!(v.to_string().contains("ENTERPRISE_FEATURE_REQUIRED"), "{v:#}");
        return;
    }
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(v["data"]["assessment"]["scope"]["cases_completed"], 257);
    let m = check(FMA32, Some("examples/amx/fma32_mut_skip.bin"));
    assert_eq!(admission(&m), "REJECT", "{:#}", m["data"]["assessment"]);
    assert_eq!(m["data"]["findings"][0]["property"], "amx.fma32/skip_z_product");
}

#[test]
fn an_unmodelled_fma32_operand_bit_is_unsupported_not_accepted() {
    let v = check(FMA32_BITS, None);
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    let m = check(FMA32_BITS, Some("examples/amx/fma32_mut_bit.bin"));
    assert_eq!(admission(&m), "HOLD", "{:#}", m["data"]["assessment"]);
    assert!(reasons(&m).contains("UNSUPPORTED_DURING_RUN"), "{}", reasons(&m));
}

const FMA16: &str = "examples/amx/suite.fma16.aarch64_apple.toml";

/// fma16 with f32 Z (bit 62): f16 x f16 is exact in f32, so the contract is bit equality with
/// f32_add(f32_mul(x, y), z). Dropping z (skip Z) is REJECTed; an unmodelled operand bit HOLDs.
#[test]
fn fma16_with_f32_z_is_exact_under_the_float_contract() {
    let v = check(FMA16, None);
    if !cfg!(feature = "enterprise") {
        assert_eq!(v["ok"], false, "{v:#}");
        assert!(v.to_string().contains("ENTERPRISE_FEATURE_REQUIRED"), "{v:#}");
        return;
    }
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{:#}", v["data"]["assessment"]);
    assert_eq!(v["data"]["assessment"]["scope"]["cases_completed"], 257);
    let m = check(FMA16, Some("examples/amx/fma16_mut_skip.bin"));
    assert_eq!(admission(&m), "REJECT", "{:#}", m["data"]["assessment"]);
    assert_eq!(m["data"]["findings"][0]["property"], "amx.fma16/f32_accumulate");
    let m = check(FMA16, Some("examples/amx/fma16_mut_bit.bin"));
    assert_eq!(admission(&m), "HOLD", "{:#}", m["data"]["assessment"]);
    assert!(reasons(&m).contains("UNSUPPORTED_DURING_RUN"), "{}", reasons(&m));
}

#[test]
fn a_pair_load_past_the_region_is_a_128_byte_memory_violation() {
    let v = check(FMA32_BITS, Some("examples/amx/fma32_mut_oob.bin"));
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    let f = &v["data"]["findings"][0];
    assert_eq!(f["property"], "machine.memory.access");
    assert_eq!(f["stop"]["size"], 128);
    assert_eq!(f["stop"]["pc_offset"], "0xc");
    assert!(f["stop"]["detail"].as_str().unwrap().contains("8 bytes past the end of region `x`"), "{}", f["stop"]);
}

#[test]
fn returning_with_amx_enabled_violates_the_reserved_state() {
    let v = check(FMA32_BITS, Some("examples/amx/fma32_mut_noclr.bin"));
    if unicorn(&v) {
        assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
        return;
    }
    assert_eq!(admission(&v), "REJECT", "{:#}", v["data"]["assessment"]);
    let f = &v["data"]["findings"][0];
    assert_eq!(f["property"], "machine.abi.reserved");
    assert_eq!(f["stop"]["register"], "amx");
    assert_eq!(f["reason"], "AMX_LEFT_ENABLED");
}
