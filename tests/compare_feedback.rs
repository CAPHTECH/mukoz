//! Compiler-feedback integration tests:
//! - `instruction_stats` in `mukoz check`
//! - `mukoz inspect [--symbol <fn>] [--isa <isa>] --disasm` on raw `.bin` and ELF64 `.o`
//! - `mukoz compare` cross-artifact equivalence (`raw` `.bin` vs ELF `.o` `object_symbol`),
//!   partial-contract divergence catching (`equivalence.outputs` / `OUTPUT_MISMATCH`),
//!   memory post-state (`after.*`) divergence catching, replay/show/shrink integration,
//!   and dynamic instruction ratio gating (`--max-insn-ratio` / `INSN_RATIO_EXCEEDED` / `--gate`).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn setup_api_emu() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("MUKOZ_EMU").is_none() {
            let emu = Path::new(env!("CARGO_BIN_EXE_mukoz")).with_file_name("mukoz-emu-icicle");
            // SAFETY: runs once before library API calls in this test binary.
            unsafe { std::env::set_var("MUKOZ_EMU", emu) };
        }
    });
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        "mukoz-cmp-fb-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz_run(args: &[&str]) -> (Value, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(args)
        .current_dir(root())
        .output()
        .expect("run mukoz");
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("bad json: {e}\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    (v, out.status.code().unwrap_or(-1))
}

fn sha256_hex(b: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(b) {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Build a self-contained 64-bit little-endian ELF relocatable object (`ET_REL`, `e_type = 1`)
/// defining a single global `STT_FUNC` symbol `sym_name` in `.text` with `code`.
fn build_elf64_rel_obj(e_machine: u16, sym_name: &str, code: &[u8]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let push_str = |tab: &mut Vec<u8>, s: &str| -> u32 {
        let off = tab.len() as u32;
        tab.extend_from_slice(s.as_bytes());
        tab.push(0);
        off
    };
    let sh_text_name = push_str(&mut strtab, ".text");
    let sh_symtab_name = push_str(&mut strtab, ".symtab");
    let sh_strtab_name = push_str(&mut strtab, ".strtab");
    let sym_name_off = push_str(&mut strtab, sym_name);

    let mut buf = vec![0u8; 64]; // ELF64 header placeholder
    let align_to = |b: &mut Vec<u8>, align: usize| {
        let rem = b.len() % align;
        if rem != 0 {
            b.resize(b.len() + (align - rem), 0);
        }
    };

    align_to(&mut buf, 16);
    let text_off = buf.len() as u64;
    let text_size = code.len() as u64;
    buf.extend_from_slice(code);

    align_to(&mut buf, 8);
    let symtab_off = buf.len() as u64;
    // Entry 0: null symbol (24 bytes)
    buf.extend_from_slice(&[0u8; 24]);
    // Entry 1: global STT_FUNC in section 1 (.text), offset 0, size = code.len()
    buf.extend_from_slice(&sym_name_off.to_le_bytes()); // st_name
    buf.push((1 << 4) | 2); // st_info: STB_GLOBAL | STT_FUNC
    buf.push(0); // st_other
    buf.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = 1 (.text)
    buf.extend_from_slice(&0u64.to_le_bytes()); // st_value = 0
    buf.extend_from_slice(&text_size.to_le_bytes()); // st_size
    let symtab_size = 48u64;

    let strtab_off = buf.len() as u64;
    let strtab_size = strtab.len() as u64;
    buf.extend_from_slice(&strtab);

    align_to(&mut buf, 8);
    let shoff = buf.len() as u64;

    let push_shdr = |b: &mut Vec<u8>,
                     name: u32,
                     ty: u32,
                     flags: u64,
                     offset: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     addralign: u64,
                     entsize: u64| {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&addralign.to_le_bytes());
        b.extend_from_slice(&entsize.to_le_bytes());
    };

    // Section 0: NULL
    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // Section 1: .text (SHT_PROGBITS = 1, SHF_ALLOC | SHF_EXECINSTR = 0x6)
    push_shdr(&mut buf, sh_text_name, 1, 0x6, text_off, text_size, 0, 0, 16, 0);
    // Section 2: .symtab (SHT_SYMTAB = 2, link = 3 (.strtab), info = 1)
    push_shdr(&mut buf, sh_symtab_name, 2, 0, symtab_off, symtab_size, 3, 1, 8, 24);
    // Section 3: .strtab (SHT_STRTAB = 3)
    push_shdr(&mut buf, sh_strtab_name, 3, 0, strtab_off, strtab_size, 0, 0, 1, 0);

    // Fill ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    buf
}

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
fn raw_bin_vs_elf_object_equivalence_and_metrics() {
    setup_api_emu();
    let dir = tempdir("raw-vs-obj");

    // Contract: exact 64-bit addition
    std::fs::write(
        dir.join("contract.toml"),
        r#"schema = "mukoz.contract/1"
id = "fb.add64"
boundary = "routine"

[inputs]
a = "bv64"
b = "bv64"

[results]
value = "bv64"

[[ensures]]
id = "sum"
expr = "result.value == input.a + input.b"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
    )
    .unwrap();

    // Binding 1: raw x86-64 binary
    std::fs::write(
        dir.join("binding.raw.toml"),
        r#"schema = "mukoz.binding/1"
id = "fb.add64.raw@x86_64"
contract = "fb.add64"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    // Binding 2: ELF64 relocatable object (`object_symbol`)
    std::fs::write(
        dir.join("binding.obj.toml"),
        r#"schema = "mukoz.binding/1"
id = "fb.add64.obj@x86_64"
contract = "fb.add64"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "add64_rs"

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    // Reference raw .bin: `lea rax, [rdi + rsi]; ret` (5 bytes, 2 instructions)
    let ref_code: &[u8] = &[0x48, 0x8d, 0x04, 0x37, 0xc3];
    let ref_bin = dir.join("add64_fast.bin");
    std::fs::write(&ref_bin, ref_code).unwrap();

    // Candidate ELF .o: `mov rax, rdi; add rax, rsi; ret` (7 code bytes, 3 instructions)
    let cand_code: &[u8] = &[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3];
    let cand_obj = dir.join("add64_rs.o");
    std::fs::write(&cand_obj, build_elf64_rel_obj(62, "add64_rs", cand_code)).unwrap();

    let suite_raw = dir.join("suite.raw.toml");
    std::fs::write(
        &suite_raw,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"fb.add64.raw\"\ncontract = \"contract.toml\"\nbinding = \"binding.raw.toml\"\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"42\"\nboundary = \"product\"\nrandom_cases = 128\n",
            ref_bin
        ),
    )
    .unwrap();

    let suite_obj = dir.join("suite.obj.toml");
    std::fs::write(
        &suite_obj,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"fb.add64.obj\"\ncontract = \"contract.toml\"\nbinding = \"binding.obj.toml\"\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"42\"\nboundary = \"product\"\nrandom_cases = 128\n",
            cand_obj
        ),
    )
    .unwrap();

    let store_cli = dir.join("store-cli");
    let (v, code) = mukoz_run(&[
        "compare",
        suite_raw.to_str().unwrap(),
        suite_obj.to_str().unwrap(),
        "--gate",
        "--store",
        store_cli.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["ok"], true, "{v:#}");
    assert_eq!(v["command"], "compare");
    let mut cli_data = v["data"].clone();
    assert_eq!(cli_data["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{cli_data:#}");

    let eq_claim = cli_data["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "equivalence.outputs")
        .expect("equivalence.outputs claim");
    assert_eq!(eq_claim["evaluation"], "SATISFIED_IN_SCOPE");
    let cases = cli_data["assessment"]["scope"]["cases_completed"].as_u64().unwrap();
    assert_eq!(cases, 64 + 128); // 8x8 boundary product + 128 random

    let cmp = &cli_data["comparison"];
    assert_eq!(cmp["ref_code_bytes"], 5);
    assert_eq!(cmp["cand_code_bytes"], 7);
    assert_eq!(cmp["code_bytes_delta"], 2);
    assert_eq!(cmp["cases_compared"], cases);
    assert_eq!(cmp["ref_instructions"]["min"], 2);
    assert_eq!(cmp["ref_instructions"]["median"], 2);
    assert_eq!(cmp["ref_instructions"]["max"], 2);
    assert_eq!(cmp["ref_instructions"]["total"], 2 * cases);
    assert_eq!(cmp["cand_instructions"]["min"], 3);
    assert_eq!(cmp["cand_instructions"]["median"], 3);
    assert_eq!(cmp["cand_instructions"]["max"], 3);
    assert_eq!(cmp["cand_instructions"]["total"], 3 * cases);
    assert!((cmp["total_insn_ratio"].as_f64().unwrap() - 1.5).abs() < 1e-9, "{cmp:#}");
    assert!((cmp["max_case_insn_ratio"].as_f64().unwrap() - 1.5).abs() < 1e-9, "{cmp:#}");

    // Library API parity with CLI
    let store_api = dir.join("store-api");
    let mut api_data = mukoz::api::compare(&suite_raw, &suite_obj, None, None, &store_api).unwrap();
    normalize(&mut cli_data);
    normalize(&mut api_data);
    assert_eq!(api_data, cli_data);
}

#[test]
fn partial_contract_divergence_caught_and_replayable() {
    let dir = tempdir("partial-div");

    // Partial/weak contract: only requires small inputs (< 20) and checks result.value < 100.
    // Both `a + b` and `a + b + 1` satisfy this weak contract!
    std::fs::write(
        dir.join("contract.toml"),
        r#"schema = "mukoz.contract/1"
id = "fb.weak_sum"
boundary = "routine"

[inputs]
a = "bv64"
b = "bv64"

[results]
value = "bv64"

[[requires]]
id = "small_inputs"
expr = "ult(input.a, bv64(20)) and ult(input.b, bv64(20))"

[[ensures]]
id = "under_hundred"
expr = "ult(result.value, bv64(100))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("binding.raw.toml"),
        r#"schema = "mukoz.binding/1"
id = "fb.weak_sum.raw@x86_64"
contract = "fb.weak_sum"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("binding.obj.toml"),
        r#"schema = "mukoz.binding/1"
id = "fb.weak_sum.obj@x86_64"
contract = "fb.weak_sum"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "weak_sum"

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    // Reference (.bin): `lea rax, [rdi + rsi]; ret` -> a + b
    let ref_bin = dir.join("ref_add.bin");
    std::fs::write(&ref_bin, [0x48, 0x8d, 0x04, 0x37, 0xc3]).unwrap();

    // Divergent candidate (.o): `lea rax, [rdi + rsi + 1]; ret` -> a + b + 1
    let cand_bad_obj = dir.join("cand_plus1.o");
    std::fs::write(&cand_bad_obj, build_elf64_rel_obj(62, "weak_sum", &[0x48, 0x8d, 0x44, 0x37, 0x01, 0xc3])).unwrap();

    // Fixed candidate (.o): `mov rax, rdi; add rax, rsi; ret` -> a + b
    let cand_good_obj = dir.join("cand_fixed.o");
    std::fs::write(&cand_good_obj, build_elf64_rel_obj(62, "weak_sum", &[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3])).unwrap();

    // Also test same-suite-twice mode with a divergent raw .bin!
    let cand_bad_bin = dir.join("cand_plus1.bin");
    std::fs::write(&cand_bad_bin, [0x48, 0x8d, 0x44, 0x37, 0x01, 0xc3]).unwrap();

    let gen_block = r#"
[generate]
seed = "7"
boundary = "product"
random_cases = 64

[generate.vars.a]
max = "bv64(19)"

[generate.vars.b]
max = "bv64(19)"
"#;

    let suite_raw = dir.join("suite.raw.toml");
    std::fs::write(
        &suite_raw,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"fb.weak.raw\"\ncontract = \"contract.toml\"\nbinding = \"binding.raw.toml\"\n\n[artifact]\npath = {:?}\n{gen_block}",
            ref_bin
        ),
    )
    .unwrap();

    let suite_obj = dir.join("suite.obj.toml");
    std::fs::write(
        &suite_obj,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"fb.weak.obj\"\ncontract = \"contract.toml\"\nbinding = \"binding.obj.toml\"\n\n[artifact]\npath = {:?}\n{gen_block}",
            cand_bad_obj
        ),
    )
    .unwrap();

    // Verify BOTH reference and divergent candidate pass `mukoz check` individually!
    let (chk_ref, c1) = mukoz_run(&["check", suite_raw.to_str().unwrap(), "--gate", "--store", dir.join("st-r").to_str().unwrap()]);
    assert_eq!(c1, 0, "{chk_ref:#}");
    assert_eq!(chk_ref["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");

    let (chk_cand, c2) = mukoz_run(&["check", suite_obj.to_str().unwrap(), "--gate", "--store", dir.join("st-c").to_str().unwrap()]);
    assert_eq!(c2, 0, "{chk_cand:#}");
    assert_eq!(chk_cand["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");

    // 1) Same suite path passed twice with `--ref-artifact` and `--artifact` catches OUTPUT_MISMATCH!
    let (same_suite_cmp, sc) = mukoz_run(&[
        "compare",
        suite_raw.to_str().unwrap(),
        suite_raw.to_str().unwrap(),
        "--ref-artifact",
        ref_bin.to_str().unwrap(),
        "--artifact",
        cand_bad_bin.to_str().unwrap(),
        "--fail-fast",
        "--gate",
        "--store",
        dir.join("st-same").to_str().unwrap(),
    ]);
    assert_eq!(sc, 11, "{same_suite_cmp:#}");
    assert_eq!(same_suite_cmp["data"]["assessment"]["admission"], "REJECT");
    assert_eq!(same_suite_cmp["data"]["findings"][0]["property"], "equivalence.outputs");
    assert_eq!(same_suite_cmp["data"]["findings"][0]["reason"], "OUTPUT_MISMATCH");

    // 2) Cross-format `.bin` vs `.o` catches OUTPUT_MISMATCH, stores counterexample, supports show & replay!
    let store = dir.join("st-cross");
    let (cmp, code) = mukoz_run(&[
        "compare",
        suite_raw.to_str().unwrap(),
        suite_obj.to_str().unwrap(),
        "--gate",
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(code, 11, "{cmp:#}");
    let d = &cmp["data"];
    assert_eq!(d["assessment"]["admission"], "REJECT");
    // Contract claims on both sides are SATISFIED_IN_SCOPE, only equivalence.outputs is VIOLATED
    for c in d["claims"].as_array().unwrap() {
        let p = c["property"].as_str().unwrap();
        if p == "equivalence.outputs" {
            assert_eq!(c["evaluation"], "VIOLATED");
        } else {
            assert_eq!(c["evaluation"], "SATISFIED_IN_SCOPE", "unexpected failure on {p}: {c:#}");
        }
    }
    let f = &d["findings"][0];
    assert_eq!(f["property"], "equivalence.outputs");
    assert_eq!(f["reason"], "OUTPUT_MISMATCH");
    assert!(f["inputs"]["input.a"].is_string(), "{f:#}");
    assert!(f["ref_observed"]["result.value"].is_string(), "{f:#}");
    assert!(f["cand_observed"]["result.value"].is_string(), "{f:#}");
    assert_ne!(f["ref_observed"]["result.value"], f["cand_observed"]["result.value"]);
    assert_eq!(f["ref_instructions"], 2);
    assert_eq!(f["cand_instructions"], 2);

    let cx_id = f["counterexample_id"].as_str().unwrap();
    let (shown, _) = mukoz_run(&["show", cx_id, "--disasm", "--store", store.to_str().unwrap()]);
    assert_eq!(shown["ok"], true, "{shown:#}");
    assert_eq!(shown["data"]["kind"], "counterexample");
    assert_eq!(shown["data"]["property"], "equivalence.outputs");

    // Replay on original candidate reproduces VIOLATED
    let (rep_bad, _) = mukoz_run(&["replay", cx_id, "--store", store.to_str().unwrap()]);
    assert_eq!(rep_bad["ok"], true, "{rep_bad:#}");
    assert_eq!(rep_bad["data"]["property_now"], "VIOLATED");
    assert_eq!(rep_bad["data"]["same_artifact_contract_binding"], true);

    // Replay against fixed candidate `.o` passes SATISFIED_IN_SCOPE
    let (rep_good, _) = mukoz_run(&[
        "replay",
        cx_id,
        "--artifact",
        cand_good_obj.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(rep_good["ok"], true, "{rep_good:#}");
    assert_eq!(rep_good["data"]["property_now"], "SATISFIED_IN_SCOPE");
    assert_eq!(rep_good["data"]["same_artifact_contract_binding"], false);
}

#[test]
fn memory_post_state_region_divergence_is_caught() {
    let dir = tempdir("mem-after");

    // Weak contract on 8-byte output region: only checks first byte == input.x, leaving bytes 1..8 underspecified.
    std::fs::write(
        dir.join("contract.toml"),
        r#"schema = "mukoz.contract/1"
id = "fb.buf_write"
boundary = "routine"
modifies = ["out"]

[inputs]
x = "bv8"

[state]
out = { type = "bytes", max_len = 8 }

[[requires]]
id = "len8"
expr = "len(before.out) == bv64(8)"

[[ensures]]
id = "first_byte"
expr = "after.out[bv64(0)] == input.x"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("binding.toml"),
        r#"schema = "mukoz.binding/1"
id = "fb.buf_write@x86_64"
contract = "fb.buf_write"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(out)"
rsi = "input.x"

[regions.out]
size = "len(before.out)"
init = "before.out"
access = "rw"
observe_as = "after.out"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    // Reference: writes sil to [rdi], ret (`40 88 37 c3`)
    let ref_bin = dir.join("ref.bin");
    std::fs::write(&ref_bin, [0x40, 0x88, 0x37, 0xc3]).unwrap();

    // Candidate: writes sil to [rdi] AND zeros [rdi + 1] (`40 88 37 c6 47 01 00 c3`)
    let cand_bin = dir.join("cand.bin");
    std::fs::write(&cand_bin, [0x40, 0x88, 0x37, 0xc6, 0x47, 0x01, 0x00, 0xc3]).unwrap();

    let suite = dir.join("suite.toml");
    std::fs::write(
        &suite,
        r#"schema = "mukoz.suite/1"
id = "fb.buf_write.suite"
contract = "contract.toml"
binding = "binding.toml"

[generate]
seed = "9"
boundary = "product"
random_cases = 32

[generate.vars.out]
len = "bv64(8)"
"#,
    )
    .unwrap();

    let (cmp, code) = mukoz_run(&[
        "compare",
        suite.to_str().unwrap(),
        suite.to_str().unwrap(),
        "--ref-artifact",
        ref_bin.to_str().unwrap(),
        "--artifact",
        cand_bin.to_str().unwrap(),
        "--gate",
        "--store",
        dir.join("store").to_str().unwrap(),
    ]);
    assert_eq!(code, 11, "{cmp:#}");
    assert_eq!(cmp["data"]["assessment"]["admission"], "REJECT");
    assert_eq!(cmp["data"]["findings"][0]["property"], "equivalence.outputs");
    assert_eq!(cmp["data"]["findings"][0]["reason"], "OUTPUT_MISMATCH");
    let diff_var = cmp["data"]["findings"][0]["detail"]["differences"][0]["variable"].as_str().unwrap();
    assert_eq!(diff_var, "after.out");
}

#[test]
fn performance_regression_gate_and_fail_closed_validation() {
    setup_api_emu();
    let dir = tempdir("perf-gate");

    for f in ["contract.toml", "binding.x86_64.toml"] {
        std::fs::copy(root().join("examples/add64").join(f), dir.join(f)).unwrap();
    }

    // Lean reference: `lea rax, [rdi + rsi]; ret` (2 instructions/case, 5 bytes)
    let ref_bin = dir.join("lean.bin");
    std::fs::write(&ref_bin, [0x48, 0x8d, 0x04, 0x37, 0xc3]).unwrap();

    // Bloated candidate (.o): 6 NOPs + `mov rax, rdi; add rax, rsi; ret` (9 instructions/case -> 4.5x ratio!)
    let bloated_code: &[u8] = &[
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x89, 0xf8,
        0x48, 0x01, 0xf0,
        0xc3,
    ];
    let cand_obj = dir.join("bloated.o");
    std::fs::write(&cand_obj, build_elf64_rel_obj(62, "add64_bloated", bloated_code)).unwrap();

    std::fs::write(
        dir.join("binding.obj.toml"),
        r#"schema = "mukoz.binding/1"
id = "arith.add64.obj@x86_64"
contract = "arith.add64"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "add64_bloated"

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();

    let suite_ref = dir.join("suite.ref.toml");
    std::fs::write(
        &suite_ref,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"perf.ref\"\ncontract = \"contract.toml\"\nbinding = \"binding.x86_64.toml\"\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"1\"\nboundary = \"product\"\nrandom_cases = 64\n",
            ref_bin
        ),
    )
    .unwrap();

    let suite_cand = dir.join("suite.cand.toml");
    std::fs::write(
        &suite_cand,
        format!(
            "schema = \"mukoz.suite/1\"\nid = \"perf.cand\"\ncontract = \"contract.toml\"\nbinding = \"binding.obj.toml\"\n\n[artifact]\npath = {:?}\n\n[generate]\nseed = \"1\"\nboundary = \"product\"\nrandom_cases = 64\n",
            cand_obj
        ),
    )
    .unwrap();

    // 1) Fails `--max-insn-ratio 1.1 --gate` with REJECT, INSN_RATIO_EXCEEDED, exit code 11
    let (fail_v, fail_code) = mukoz_run(&[
        "compare",
        suite_ref.to_str().unwrap(),
        suite_cand.to_str().unwrap(),
        "--max-insn-ratio",
        "1.1",
        "--gate",
        "--store",
        dir.join("st-fail").to_str().unwrap(),
    ]);
    assert_eq!(fail_code, 11, "{fail_v:#}");
    assert_eq!(fail_v["data"]["assessment"]["admission"], "REJECT");
    let perf_claim = fail_v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "performance.insn_ratio")
        .expect("performance.insn_ratio claim");
    assert_eq!(perf_claim["evaluation"], "VIOLATED");
    let finding = fail_v["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["property"] == "performance.insn_ratio")
        .expect("INSN_RATIO_EXCEEDED finding");
    assert_eq!(finding["reason"], "INSN_RATIO_EXCEEDED");
    assert!((fail_v["data"]["comparison"]["total_insn_ratio"].as_f64().unwrap() - 4.5).abs() < 1e-9);

    // 2) Passes `--max-insn-ratio 5.0 --gate` with ACCEPT_WITHIN_SCOPE, exit code 0
    let (pass_v, pass_code) = mukoz_run(&[
        "compare",
        suite_ref.to_str().unwrap(),
        suite_cand.to_str().unwrap(),
        "--max-insn-ratio",
        "5.0",
        "--gate",
        "--store",
        dir.join("st-pass").to_str().unwrap(),
    ]);
    assert_eq!(pass_code, 0, "{pass_v:#}");
    assert_eq!(pass_v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");
    let perf_claim = pass_v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == "performance.insn_ratio")
        .unwrap();
    assert_eq!(perf_claim["evaluation"], "SATISFIED_IN_SCOPE");

    // 3) Invalid `--max-insn-ratio` values are USAGE errors (exit code 2)
    for bad in ["0", "-1.0", "NaN", "inf", "not-a-number"] {
        let (err_v, err_code) = mukoz_run(&[
            "compare",
            suite_ref.to_str().unwrap(),
            suite_cand.to_str().unwrap(),
            "--max-insn-ratio",
            bad,
            "--store",
            dir.join("st-bad").to_str().unwrap(),
        ]);
        assert_eq!(err_code, 2, "{bad}: {err_v:#}");
        assert_eq!(err_v["ok"], false);
        assert_eq!(err_v["errors"][0]["code"], "USAGE", "{bad}: {err_v:#}");
    }
    let api_err = mukoz::api::compare_with_options(
        &suite_ref,
        &suite_cand,
        &dir.join("st-api-bad"),
        &mukoz::api::CompareOptions { max_insn_ratio: Some(0.0), ..Default::default() },
    )
    .unwrap_err();
    assert!(format!("{api_err:#}").starts_with("USAGE:"), "{api_err:#}");

    // 4) Contract mismatch between two suites is refused with CONTRACT_MISMATCH
    let (mm_v, mm_code) = mukoz_run(&[
        "compare",
        "examples/add64/suite.x86_64.toml",
        "examples/add32/suite.x86_64.toml",
        "--ref-artifact",
        "fixtures/x86_64/add64.bin",
        "--artifact",
        "fixtures/x86_64/add32.bin",
        "--store",
        dir.join("st-mm").to_str().unwrap(),
    ]);
    assert_eq!(mm_code, 2, "{mm_v:#}");
    assert_eq!(mm_v["ok"], false);
    assert_eq!(mm_v["errors"][0]["code"], "CONTRACT_MISMATCH");

    // 5) Non-terminating candidate (`BudgetExhausted`) is fail-closed HOLD (exit code 10 with `--gate`)
    let (hold_v, hold_code) = mukoz_run(&[
        "compare",
        suite_ref.to_str().unwrap(),
        suite_ref.to_str().unwrap(),
        "--ref-artifact",
        ref_bin.to_str().unwrap(),
        "--artifact",
        "fixtures/x86_64/add64_mut_loop.bin",
        "--fail-fast",
        "--gate",
        "--store",
        dir.join("st-hold").to_str().unwrap(),
    ]);
    assert_eq!(hold_code, 10, "{hold_v:#}");
    assert_eq!(hold_v["data"]["assessment"]["admission"], "HOLD");
}

#[test]
fn inspect_disasm_on_bin_and_elf_object_and_check_instruction_stats() {
    let dir = tempdir("inspect-stats");

    // 1) `instruction_stats` presence and consistency in `mukoz check`
    let (chk, code) = mukoz_run(&[
        "check",
        "examples/add64/suite.x86_64.toml",
        "--artifact",
        "fixtures/x86_64/add64.bin",
        "--store",
        dir.join("st-chk").to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{chk:#}");
    assert_eq!(chk["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE");
    let stats = &chk["data"]["instruction_stats"];
    assert!(stats.is_object(), "missing instruction_stats: {chk:#}");
    let n = stats["cases"].as_u64().unwrap();
    let min = stats["min"].as_u64().unwrap();
    let median = stats["median"].as_u64().unwrap();
    let max = stats["max"].as_u64().unwrap();
    let total = stats["total"].as_u64().unwrap();
    assert_eq!(n, 4160);
    assert!(min >= 1 && min <= median && median <= max, "{stats:#}");
    assert!(total >= n * min && total <= n * max, "{stats:#}");

    // 2) `mukoz inspect <raw.bin> --isa x86_64 --disasm`
    let raw_code: &[u8] = &[0x48, 0x8d, 0x04, 0x37, 0xc3]; // lea rax, [rdi + rsi]; ret
    let raw_path = dir.join("routine.bin");
    std::fs::write(&raw_path, raw_code).unwrap();

    let (insp_raw, c_raw) = mukoz_run(&["inspect", raw_path.to_str().unwrap(), "--isa", "x86_64", "--disasm"]);
    assert_eq!(c_raw, 0, "{insp_raw:#}");
    assert_eq!(insp_raw["ok"], true);
    assert_eq!(insp_raw["data"]["format"], "raw");
    assert_eq!(insp_raw["data"]["isa"], "x86_64");
    let dis_raw = &insp_raw["data"]["disassembly"];
    assert_eq!(dis_raw["note"], "diagnostic only; verdicts never depend on it");
    if cfg!(feature = "disasm") {
        assert_eq!(dis_raw["available"], true);
        assert_eq!(dis_raw["instruction_count"], 2, "{dis_raw:#}");
        let insns = dis_raw["instructions"].as_array().unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0]["offset"], "0x0");
        assert_eq!(insns[0]["bytes"], "488d0437");
        assert!(insns[0]["asm"].as_str().unwrap().starts_with("lea"), "{insns:?}");
        assert_eq!(insns[1]["offset"], "0x4");
        assert_eq!(insns[1]["bytes"], "c3");
        assert_eq!(insns[1]["asm"], "ret");
    } else {
        assert_eq!(dis_raw["available"], false);
        assert_eq!(dis_raw["engine"], "none");
    }

    // 3) `mukoz inspect <elf.o> --symbol <fn> --disasm`
    let obj_code: &[u8] = &[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3]; // mov rax, rdi; add rax, rsi; ret
    let obj_path = dir.join("routine.o");
    std::fs::write(&obj_path, build_elf64_rel_obj(62, "my_kernel", obj_code)).unwrap();

    let (insp_obj, c_obj) = mukoz_run(&["inspect", obj_path.to_str().unwrap(), "--symbol", "my_kernel", "--disasm"]);
    assert_eq!(c_obj, 0, "{insp_obj:#}");
    assert_eq!(insp_obj["ok"], true);
    assert_eq!(insp_obj["data"]["format"], "elf");
    assert_eq!(insp_obj["data"]["isa"], "x86_64");
    assert_eq!(insp_obj["data"]["load"]["ok"], true, "{insp_obj:#}");
    assert_eq!(insp_obj["data"]["symbol"]["name"], "my_kernel");
    assert_eq!(insp_obj["data"]["symbol"]["code_bytes"], obj_code.len());
    assert_eq!(insp_obj["data"]["symbol"]["sha256"], sha256_hex(obj_code));
    let dis_obj = &insp_obj["data"]["disassembly"];
    assert_eq!(dis_obj["note"], "diagnostic only; verdicts never depend on it");
    if cfg!(feature = "disasm") {
        assert_eq!(dis_obj["available"], true);
        assert_eq!(dis_obj["instruction_count"], 3, "{dis_obj:#}");
        let insns = dis_obj["instructions"].as_array().unwrap();
        assert_eq!(insns[0]["offset"], "0x0");
        assert_eq!(insns[2]["asm"], "ret");
    } else {
        assert_eq!(dis_obj["available"], false);
    }

    // API `inspect_with_options` matches CLI
    let api_insp = mukoz::api::inspect_with_options(
        &obj_path,
        &mukoz::api::InspectOptions { symbol: Some("my_kernel"), isa: None, disasm: true },
    )
    .unwrap();
    assert_eq!(api_insp, insp_obj["data"]);

    // Missing symbol in `.o` reports `load.ok = false` with `BINDING_MISMATCH`
    let (insp_miss, _) = mukoz_run(&["inspect", obj_path.to_str().unwrap(), "--symbol", "no_such_symbol"]);
    assert_eq!(insp_miss["ok"], true);
    assert_eq!(insp_miss["data"]["load"]["ok"], false);
    assert_eq!(insp_miss["data"]["load"]["code"], "BINDING_MISMATCH");

    // Raw `--disasm` without `--isa` and `.o` `--disasm` without `--symbol` fail closed with USAGE (exit 2)
    let (err_raw, ec_raw) = mukoz_run(&["inspect", raw_path.to_str().unwrap(), "--disasm"]);
    assert_eq!(ec_raw, 2);
    assert_eq!(err_raw["ok"], false);
    assert_eq!(err_raw["errors"][0]["code"], "USAGE");

    let (err_obj, ec_obj) = mukoz_run(&["inspect", obj_path.to_str().unwrap(), "--disasm"]);
    assert_eq!(ec_obj, 2);
    assert_eq!(err_obj["ok"], false);
    assert_eq!(err_obj["errors"][0]["code"], "USAGE");
}
