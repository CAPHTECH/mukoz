//! ⑨ AArch64 instruction-subset / closed-control-flow policy: `mukoz sfi check` and `mukoz sfi export`.
//! Encodings were assembled with clang and read back with objdump; only the fixed words appear here.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;

const RET: u32 = 0xd65f03c0;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn mukoz(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(args).current_dir(root()).output().unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.code().unwrap(), v)
}

fn file(bytes: &[u8]) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-sfi-{}-{}.bin", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::write(&p, bytes).unwrap();
    p.display().to_string()
}

fn code(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// `sfi check` of `words` under `profile`: (exit status, data).
fn check(words: &[u32], profile: &str) -> (i32, Value) {
    let (code, v) = mukoz(&["sfi", "check", &file(&code(words)), "--profile", profile]);
    (code, v["data"].clone())
}

fn reasons(d: &Value) -> Vec<String> {
    d["violations"].as_array().unwrap().iter().map(|v| format!("{} {}", v["word"].as_str().unwrap_or("-"), v["reason"].as_str().unwrap())).collect()
}

const DENIED: &[(&str, u32)] = &[
    ("svc #0", 0xd4000001),
    ("hvc #0", 0xd4000002),
    ("smc #0", 0xd4000003),
    ("brk #0", 0xd4200000),
    ("hlt #0", 0xd4400000),
    ("dcps1", 0xd4a00001),
    ("br x16", 0xd61f0200),
    ("blr x16", 0xd63f0200),
    ("ret x16", 0xd65f0200),
    ("eret", 0xd69f03e0),
    ("drps", 0xd6bf03e0),
    ("braa x16, x17", 0xd71f0a11),
    ("blraa x16, x17", 0xd73f0a11),
    ("retaa", 0xd65f0bff),
    ("mrs x0, tpidr_el0", 0xd53bd040),
    ("mrs x0, nzcv", 0xd53b4200),
    ("msr tpidr_el0, x0", 0xd51bd040),
    ("msr daifset, #2", 0xd50342df),
    ("ic iallu (sys)", 0xd508751f),
    ("sysl x0, #0, c0, c0, #0", 0xd5280000),
    ("paciasp", 0xd503233f),
    ("autiasp", 0xd50323bf),
    ("pacia1716", 0xd503211f),
    ("yield", 0xd503203f),
    ("bl .+8", 0x94000002),
    ("udf #0", 0x00000000),
];

const X18_OR_X30: &[(&str, u32, &str)] = &[
    ("mov x18, #1", 0xd2800032, "x18"),
    ("stxr w18, x0, [x1]", 0xc8127c20, "x18"),
    ("ldp x0, x18, [x1]", 0xa9404820, "x18"),
    ("ldr x0, [x18, #8]!", 0xf8408e40, "x18"),
    ("cas x18, x0, [x1]", 0xc8b27c20, "x18"),
    ("umov x18, v0.d[0]", 0x4e083c12, "x18"),
    ("fmov x18, d0", 0x9e660012, "x18"),
    ("mrs x18, cntvct_el0", 0xd53be052, "x18"),
    ("mov x30, x0", 0xaa0003fe, "x30"),
    ("ldr x30, [sp]", 0xf94003fe, "x30"),
];

const ADMITTED: &[(&str, u32)] = &[
    ("add x0, x0, x1", 0x8b010000),
    ("add x0, x0, #0", 0x91000000),
    ("madd x0, x1, x2, x3", 0x9b020c20),
    ("csel x0, x1, x2, eq", 0x9a820020),
    ("add v18.4s, v0.4s, v1.4s", 0x4ea18412),
    ("fmla v0.4s, v1.4s, v2.4s", 0x4e22cc20),
    ("ld1 {v0.4s}, [x0], #16", 0x4cdf7800),
    ("st1 {v18.4s}, [x1]", 0x4c007832),
    ("ldr q18, [x0, #16]", 0x3dc00412),
    ("fmov d0, x0", 0x9e670000),
    ("fmov x0, d0", 0x9e660000),
    ("umov w0, v1.s[2]", 0x0e143c20),
    ("stxr w2, x0, [x1]", 0xc8027c20),
    ("ldp x0, x1, [x2], #16", 0xa8c10440),
    ("cas x2, x0, [x1]", 0xc8a27c20),
    ("mrs x0, cntvct_el0", 0xd53be040),
    ("mrs x1, ctr_el0", 0xd53b0021),
    ("nop", 0xd503201f),
    ("bti c", 0xd503245f),
];

#[test]
fn denied_words_are_refused_and_clean_code_is_admitted() {
    for (name, w) in DENIED {
        let (st, d) = check(&[*w, RET], "aarch64-leaf-v1");
        assert_eq!((st, &d["allowed"]), (1, &Value::Bool(false)), "{name}: {d:#}");
        assert_eq!(reasons(&d), vec![format!("0x{w:08x} not in the aarch64-leaf-v1 allowlist")], "{name}");
        assert_eq!(d["violations"][0]["offset"], "0x0", "{name}");
    }
    let all: Vec<u32> = ADMITTED.iter().map(|(_, w)| *w).chain([RET]).collect();
    let (st, d) = check(&all, "aarch64-leaf-v1");
    assert_eq!((st, &d["allowed"]), (0, &Value::Bool(true)), "{d:#}");
    assert_eq!(d["words"], all.len());
    assert_eq!(d["sha256"].as_str().unwrap(), format!("{:x}", Sha256::digest(code(&all))));
}

#[test]
fn every_write_to_x18_or_x30_is_refused_through_its_destination_field() {
    for (name, w, reg) in X18_OR_X30 {
        let (st, d) = check(&[*w, RET], "aarch64-leaf-v1");
        assert_eq!(st, 1, "{name}: {d:#}");
        let r = reasons(&d);
        assert_eq!(r.len(), 1, "{name}: {r:?}");
        assert!(r[0].starts_with(&format!("0x{w:08x} writes {reg}")), "{name}: {r:?}");
    }
    // The field that names the register differs per class.
    let field = |w: u32| reasons(&check(&[w, RET], "aarch64-leaf-v1").1)[0].clone();
    assert!(field(0xc8127c20).contains("bits [20:16]"), "stxr status register");
    assert!(field(0xa9404820).contains("bits [14:10]"), "ldp second register");
    assert!(field(0xf8408e40).contains("bits [9:5]"), "writeback base");
    assert!(field(0xc8b27c20).contains("bits [20:16]"), "cas compare register");
}

#[test]
fn control_flow_must_stay_inside_the_code() {
    let leaf = "aarch64-leaf-v1";
    // mov x30, x0 ; ret: an arbitrary jump.
    let (st, d) = check(&[0xaa0003fe, RET], leaf);
    assert_eq!(st, 1);
    assert!(reasons(&d)[0].contains("writes x30"), "{d:#}");
    // b.eq .+12 from offset 0 in 8 bytes of code, and b .-4 from offset 0.
    let (st, d) = check(&[0x54000060, RET], leaf);
    assert_eq!((st, reasons(&d)), (1, vec!["0x54000060 b.cond target 0xc is outside [0, 0x8)".to_string()]));
    let (st, d) = check(&[0x17ffffff, RET], leaf);
    assert_eq!((st, reasons(&d)), (1, vec!["0x17ffffff b target -0x4 is outside [0, 0x8)".to_string()]));
    // cbz x0, .+4 lands on the RET; tbz w0, #0, .+4; b . (an infinite loop stays inside).
    assert_eq!(check(&[0xb4000020, RET], leaf).0, 0);
    assert_eq!(check(&[0x36000020, RET], leaf).0, 0);
    assert_eq!(check(&[0x14000000], leaf).0, 0);
    // Tail fall-through: the last word is neither B nor RET.
    let (st, d) = check(&[0x8b010000, 0x8b010000], leaf);
    assert_eq!(st, 1);
    assert_eq!(reasons(&d), vec!["0x8b010000 the last word must be B or RET (control would run past the end)".to_string()]);
    let (st, d) = check(&[0xb4000020, 0x8b010000], leaf);
    assert_eq!((st, d["violations"].as_array().unwrap().len()), (1, 1), "{d:#}");
    // BL writes x30 and leaves the routine.
    assert_eq!(check(&[0x94000001, RET], leaf).0, 1);
    // Length not a multiple of 4, and no code at all.
    let (st, v) = mukoz(&["sfi", "check", &file(&[0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, 0x00]), "--profile", leaf]);
    assert_eq!(st, 1);
    assert_eq!(reasons(&v["data"]), vec!["- length 9 is not a multiple of 4".to_string()]);
    assert_eq!(v["data"]["violations"][0]["offset"], "0x8");
    let (st, v) = mukoz(&["sfi", "check", &file(&[])]);
    assert_eq!((st, v["data"]["allowed"].clone()), (1, Value::Bool(false)));
}

#[test]
fn the_nopad_profile_refuses_nop_and_bti() {
    for w in [0xd503201f, 0xd503245f] {
        assert_eq!(check(&[w, RET], "aarch64-leaf-v1").0, 0);
        let (st, d) = check(&[w, RET], "aarch64-leaf-nopad-v1");
        assert_eq!(st, 1);
        assert_eq!(reasons(&d), vec![format!("0x{w:08x} not in the aarch64-leaf-nopad-v1 allowlist")]);
    }
    assert_eq!(check(&[0x8b010000, RET], "aarch64-leaf-nopad-v1").0, 0);
}

struct Row {
    mask: u32,
    value: u32,
    dst: Vec<u32>,
}

fn rows(export: &Value) -> Vec<Row> {
    let hex = |v: &Value| u32::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    export["policy"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Row {
            mask: hex(&r["mask"]),
            value: hex(&r["value"]),
            dst: r["gpr_destination_fields"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().split(':').nth(1).unwrap().trim_end_matches(']').parse().unwrap()).collect(),
        })
        .collect()
}

#[test]
fn export_is_the_table_check_interprets() {
    let (st, v) = mukoz(&["sfi", "export"]);
    assert_eq!(st, 0);
    let e = &v["data"];
    assert_eq!(e["policy"]["profile"], "aarch64-leaf-v1");
    assert!(e["policy"]["scope"].as_str().unwrap().contains("no memory isolation"));
    // The digest covers the compact serialization of `policy` (sorted keys) and is pinned: changing the
    // table changes the profile.
    let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&e["policy"]).unwrap()));
    assert_eq!(e["policy_digest"], digest);
    assert_eq!(digest, "13d3c62daad5c135557fdb79d7dbe8409d592591ac07c9b22aeb173c9c3670e2");
    assert_eq!(mukoz(&["sfi", "export"]).1, v, "export is deterministic");
    let nopad = mukoz(&["sfi", "export", "--profile", "aarch64-leaf-nopad-v1"]).1;
    assert_eq!(nopad["data"]["policy_digest"], "713878b13543c7b5d2b81daea00e1bb0bc0bf0d7d901974528e80bc739116bd1");
    assert_eq!(nopad["data"]["policy"]["rows"].as_array().unwrap().len() + 2, e["policy"]["rows"].as_array().unwrap().len());
    // `sfi check` reports the same digest.
    assert_eq!(check(&[RET], "aarch64-leaf-v1").1["policy_digest"], digest);

    let table = rows(e);
    for (i, a) in table.iter().enumerate() {
        for b in &table[i + 1..] {
            assert!((a.value ^ b.value) & a.mask & b.mask != 0, "rows 0x{:08x}/0x{:08x} and 0x{:08x}/0x{:08x} overlap", a.mask, a.value, b.mask, b.value);
        }
    }
    let matching = |w: u32| table.iter().filter(|r| w & r.mask == r.value).collect::<Vec<_>>();
    for (name, w) in DENIED {
        assert!(matching(*w).is_empty(), "{name} matches a row");
    }
    for (name, w, reg) in X18_OR_X30 {
        let m = matching(*w);
        let n: u32 = reg[1..].parse().unwrap();
        assert!(m.len() == 1 && m[0].dst.iter().any(|lo| (w >> lo) & 31 == n), "{name}: the exported row does not name the {reg} field");
    }
    for (name, w) in ADMITTED.iter().chain([&("ret", RET)]) {
        let m = matching(*w);
        assert!(m.len() == 1 && m[0].dst.iter().all(|lo| !matches!((w >> lo) & 31, 18 | 30)), "{name}");
    }
}

#[test]
fn cli_exit_status_and_errors() {
    assert_eq!(mukoz(&["sfi", "check", "fixtures/aarch64/add64.bin"]).0, 0);
    assert_eq!(mukoz(&["sfi", "check", "fixtures/aarch64/add64_mut_brk.bin"]).0, 1);
    let (st, v) = mukoz(&["sfi", "check", "no/such/file.bin"]);
    assert_eq!((st, v["ok"].clone()), (2, Value::Bool(false)));
    let (st, v) = mukoz(&["sfi", "check", "fixtures/aarch64/add64.bin", "--profile", "x86_64-v1"]);
    assert_eq!((st, v["errors"][0]["code"].clone()), (2, Value::from("UNSUPPORTED_FEATURE")));
    let (st, v) = mukoz(&["sfi", "export", "--profile", "x86_64-v1"]);
    assert_eq!((st, v["errors"][0]["code"].clone()), (2, Value::from("UNSUPPORTED_FEATURE")));
}

/// Every raw aarch64 routine under examples/, fixtures/aarch64/ and fixtures/artifact/, with the ones that
/// genuinely violate the policy: they call (BL/BLR and restore x30), make a system call, write x18, hold UDF
/// or AMX words, or carry non-AArch64 bytes.
const ROUTINES: &[(&str, bool)] = &[
    ("fixtures/aarch64/add64.bin", true),
    ("fixtures/aarch64/checked_inc.bin", true),
    ("fixtures/aarch64/cmp.bin", true),
    ("fixtures/aarch64/copy.bin", true),
    ("fixtures/aarch64/add64_mut_clobber_x19.bin", true),
    ("fixtures/aarch64/add64_mut_loop.bin", true),
    ("fixtures/aarch64/add64_mut_sub.bin", true),
    ("fixtures/aarch64/checked_inc_mut_nocheck.bin", true),
    ("fixtures/aarch64/cmp_mut_signed_as_unsigned.bin", true),
    ("fixtures/aarch64/copy_mut_offbyone.bin", true),
    ("fixtures/aarch64/add64_mut_brk.bin", false),
    ("fixtures/aarch64/add64_mut_udf.bin", false),
    ("fixtures/aarch64/add64_nested.bin", false),
    ("fixtures/aarch64/add64_x18_temp.bin", false),
    ("examples/security_access/aarch64/correct.bin", true),
    ("examples/security_access/aarch64/read_audit.bin", true),
    ("examples/security_access/aarch64/read_past_source.bin", true),
    ("examples/security_access/aarch64/restore_source.bin", true),
    ("examples/security_access/aarch64/scratch.bin", true),
    ("examples/security_checks/aarch64/sign_extend.bin", true),
    ("examples/security_checks/aarch64/upper_bits.bin", true),
    ("examples/security_checks/aarch64/zero_extend.bin", true),
    ("examples/security_checks/aarch64/syscall.bin", false),
    ("examples/link_sum3/sum3_a64.bin", false),
    // [[patch]] templates: a patch rewrites only the immediate of ADD/MOVZ/MOVK, so every patched word stays
    // in the template word's row (a Suite cannot combine sfi_profile with [[patch]]).
    ("fixtures/artifact/add_k.bin", true),
    ("fixtures/artifact/add_k_w.bin", true),
    ("fixtures/artifact/add_k_movk.bin", true),
    ("fixtures/artifact/dii_lookup.bin", true),
    ("fixtures/artifact/add64_nop.bin", true),
    ("fixtures/artifact/slot_add64.bin", true),
    // The slot host holds a UDF placeholder; the polyglot carries x86-64 bytes after a UDF.
    ("fixtures/artifact/slot_host.bin", false),
    ("fixtures/artifact/poly_add64.bin", false),
    // AMX words (0x00201000..=0x002012df) are not in the table.
    ("examples/amx/outer16.bin", false),
    ("examples/amx/outer16_mut_noset.bin", false),
    ("examples/amx/outer16_mut_oob.bin", false),
    ("examples/amx/outer16_mut_row.bin", false),
    ("examples/amx/fma32.bin", false),
    ("examples/amx/fma32_mut_bit.bin", false),
    ("examples/amx/fma32_mut_noclr.bin", false),
    ("examples/amx/fma32_mut_oob.bin", false),
    ("examples/amx/fma32_mut_skip.bin", false),
    ("examples/amx/fma16.bin", false),
    ("examples/amx/fma16_mut_bit.bin", false),
    ("examples/amx/fma16_mut_skip.bin", false),
    // SMMLA / USMMLA / UMMLA are Advanced SIMD words (simd.vector_permute_extract).
    ("examples/smmla/mmla.bin", true),
    ("examples/smmla/mmla_mut_swap.bin", true),
    ("examples/vec_acc/acc.bin", true),
    ("examples/vec_acc/acc_mut_noinit.bin", true),
    ("examples/vec_acc/acc_mut_lo.bin", true),
];

#[test]
fn example_routines_are_admitted_unless_they_violate_the_policy() {
    for (path, allowed) in ROUTINES {
        let (st, v) = mukoz(&["sfi", "check", path]);
        assert_eq!(v["data"]["allowed"], *allowed, "{path}: {:#}", v["data"]["violations"]);
        assert_eq!(st, if *allowed { 0 } else { 1 }, "{path}");
    }
    // The list covers every raw aarch64 routine artifact an example suite or link file names.
    let listed = |p: PathBuf| {
        let rel = std::fs::canonicalize(&p).unwrap();
        ROUTINES.iter().any(|(r, _)| std::fs::canonicalize(root().join(r)).unwrap() == rel)
    };
    let toml = |p: &PathBuf| -> toml::Value { toml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap() };
    let mut seen = 0;
    for d in std::fs::read_dir(root().join("examples")).unwrap() {
        let dir = d.unwrap().path();
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_str().unwrap().to_string();
            if !name.ends_with(".toml") {
                continue;
            }
            let t = toml(&p);
            match t.get("schema").and_then(|s| s.as_str()) {
                Some("mukoz.suite/1") => {
                    let binding = toml(&dir.join(t["binding"].as_str().unwrap()));
                    let target = binding["target"].as_str().unwrap();
                    if let (true, Some(a)) = (target.starts_with("aarch64/raw/") && target.ends_with("/none"), t.get("artifact")) {
                        for k in ["path", "base"] {
                            if let Some(p) = a.get(k) {
                                assert!(listed(dir.join(p.as_str().unwrap())), "{name}: {k}");
                                seen += 1;
                            }
                        }
                    }
                }
                Some("mukoz.link/1") if name.contains("aarch64") => {
                    for m in t["modules"].as_array().unwrap() {
                        assert!(listed(dir.join(m["path"].as_str().unwrap())), "{name}");
                        seen += 1;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(seen >= 10, "{seen}");
}

const AMX: &str = "aarch64-apple-amx-leaf-v1";

#[test]
fn the_amx_profile_admits_the_modelled_amx_words_only() {
    // set, clr, ldx ldy stx sty ldz stz (op 0..=5), fma32 (12), mac16 (14), fma16 (15), with any operand register.
    let admitted = [0x00201220, 0x00201221, 0x00201000, 0x00201021, 0x0020104a, 0x00201073, 0x00201085, 0x002010be, 0x0020118a, 0x002011c3, 0x0020119e, 0x002011e0, 0x002011ea];
    for w in admitted {
        let (st, d) = check(&[w, RET], AMX);
        assert_eq!(st, 0, "0x{w:08x}: {d:#}");
        assert_eq!(check(&[w, RET], "aarch64-leaf-nopad-v1").0, 1, "0x{w:08x} outside the AMX profile");
    }
    // Other AMX ops (ldzi 6, extrx 8, fms32 13, fms16 16, vecint 18, genlut 22), op 17 operand 2, the
    // padding words of the nopad base, and everything the base profile refuses.
    for w in [0x002010c0, 0x00201100, 0x002011a0, 0x00201200, 0x00201240, 0x002012c0, 0x00201222, 0xd503201f, 0xd503245f, 0xd4000001, 0xd61f0200] {
        let (st, d) = check(&[w, RET], AMX);
        assert_eq!((st, reasons(&d)), (1, vec![format!("0x{w:08x} not in the {AMX} allowlist")]));
    }
    // x18 / x30 and control flow rules are those of the base profile.
    assert!(reasons(&check(&[0xd2800032, 0x00201220, RET], AMX).1)[0].contains("writes x18"));
    assert!(reasons(&check(&[0x00201221], AMX).1)[0].contains("the last word must be B or RET"));
    // The AMX routines: operand bits and set/clr balance are run-time properties, so the mutants with
    // an unmodelled fma32 bit or no clr pass this policy; `mukoz check` holds or rejects them (tests/amx.rs).
    for (path, allowed) in [
        ("examples/amx/outer16.bin", true),
        ("examples/amx/fma32.bin", true),
        ("examples/amx/fma32_mut_bit.bin", true),
        ("examples/amx/fma32_mut_noclr.bin", true),
        ("examples/amx/fma16.bin", true),
        ("examples/amx/fma16_mut_bit.bin", true),
        ("fixtures/aarch64/add64.bin", true),
        ("fixtures/aarch64/add64_mut_brk.bin", false),
    ] {
        let (st, v) = mukoz(&["sfi", "check", path, "--profile", AMX]);
        assert_eq!((st, v["data"]["allowed"].clone()), (if allowed { 0 } else { 1 }, Value::Bool(allowed)), "{path}: {:#}", v["data"]["violations"]);
    }
}

#[test]
fn the_amx_profile_exports_the_nopad_table_plus_its_amx_rows() {
    let (st, v) = mukoz(&["sfi", "export", "--profile", AMX]);
    assert_eq!(st, 0);
    let e = &v["data"];
    let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&e["policy"]).unwrap()));
    assert_eq!(e["policy_digest"], digest);
    assert_eq!(digest, "4045b8e8901b55bdf07fc9eced8a3a327dbf43e541e6bec4672ebf3b679afb13");
    let nopad = mukoz(&["sfi", "export", "--profile", "aarch64-leaf-nopad-v1"]).1;
    let amx_rows: Vec<&Value> = e["policy"]["rows"].as_array().unwrap().iter().filter(|r| r["class"].as_str().unwrap().starts_with("amx.")).collect();
    assert_eq!(amx_rows.len(), 11);
    assert_eq!(e["policy"]["rows"].as_array().unwrap().len(), nopad["data"]["policy"]["rows"].as_array().unwrap().len() + 11);
    assert!(amx_rows.iter().all(|r| r["gpr_destination_fields"] == serde_json::json!([])));
    assert!(e["policy"]["rules"]["amx"].as_str().unwrap().contains("run-time properties"));
    let table = rows(e);
    for (i, a) in table.iter().enumerate() {
        for b in &table[i + 1..] {
            assert!((a.value ^ b.value) & a.mask & b.mask != 0, "rows 0x{:08x}/0x{:08x} and 0x{:08x}/0x{:08x} overlap", a.mask, a.value, b.mask, b.value);
        }
    }
    // The two existing profiles are unchanged (their pinned digests in export_is_the_table_check_interprets).
}
