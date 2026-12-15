//! Intra-object read-only `.rodata*` relocation resolution for `object_symbol` (`ET_REL`),
//! plus fail-closed `UNRESOLVED_DEPENDENCY` checks for external calls, writable/executable
//! sections, nested relocations, `SHT_REL`, and out-of-range offsets/displacements.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        "mukoz-obj-rodata-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mukoz(args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(args)
        .current_dir(root())
        .output()
        .expect("run mukoz");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bad json: {e}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn check(suite: &Path, extra: &[&str]) -> Value {
    let st = tempdir("store");
    let mut args = vec!["check", suite.to_str().unwrap(), "--store", st.to_str().unwrap()];
    args.extend_from_slice(extra);
    mukoz(&args)
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"]
        .as_str()
        .unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn error_code(v: &Value) -> &str {
    v["errors"][0]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error: {v:#}"))
}

// ---------------------------------------------------------------- ELF64 ET_REL builder

struct SecSpec<'a> {
    name: &'a str,
    ty: u32,
    flags: u64,
    align: u64,
    entsize: u64,
    link: u32,
    info: u32,
    data: Vec<u8>,
}

struct SymSpec<'a> {
    name: &'a str,
    bind: u8,
    ty: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

fn rela_entry(offset: u64, sym: u32, r_type: u32, addend: i64) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..8].copy_from_slice(&offset.to_le_bytes());
    let info = ((sym as u64) << 32) | (r_type as u64);
    b[8..16].copy_from_slice(&info.to_le_bytes());
    b[16..24].copy_from_slice(&addend.to_le_bytes());
    b
}

fn rel_entry(offset: u64, sym: u32, r_type: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&offset.to_le_bytes());
    let info = ((sym as u64) << 32) | (r_type as u64);
    b[8..16].copy_from_slice(&info.to_le_bytes());
    b
}

/// Build a minimal, valid 64-bit little-endian `ET_REL` object.
/// Sections laid out:
///   0: NULL
///   1..=user_secs.len(): caller-provided sections
///   N+1: .strtab
///   N+2: .symtab (links to .strtab)
///   N+3: .shstrtab
/// Any caller section with `link == u32::MAX` automatically links to `.symtab`.
fn build_elf64_rel(machine: u16, user_secs: Vec<SecSpec<'_>>, syms: &[SymSpec<'_>]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let add_str = |s: &str, tab: &mut Vec<u8>| -> u32 {
        if s.is_empty() {
            return 0;
        }
        let off = tab.len() as u32;
        tab.extend_from_slice(s.as_bytes());
        tab.push(0);
        off
    };

    // Symbol table starts with the mandatory null symbol (index 0).
    let mut symtab = vec![0u8; 24];
    let mut first_non_local = 1u32;
    for (idx, s) in syms.iter().enumerate() {
        let name_off = add_str(s.name, &mut strtab);
        let mut ent = [0u8; 24];
        ent[0..4].copy_from_slice(&name_off.to_le_bytes());
        ent[4] = (s.bind << 4) | (s.ty & 0xf);
        ent[5] = 0;
        ent[6..8].copy_from_slice(&s.shndx.to_le_bytes());
        ent[8..16].copy_from_slice(&s.value.to_le_bytes());
        ent[16..24].copy_from_slice(&s.size.to_le_bytes());
        symtab.extend_from_slice(&ent);
        if s.bind == 0 {
            first_non_local = (idx as u32) + 2;
        }
    }

    let strtab_idx = (user_secs.len() + 1) as u32;
    let symtab_idx = (user_secs.len() + 2) as u32;
    let shstrtab_idx = (user_secs.len() + 3) as u16;

    let mut all_secs = user_secs;
    all_secs.push(SecSpec {
        name: ".strtab",
        ty: 3,
        flags: 0,
        align: 1,
        entsize: 0,
        link: 0,
        info: 0,
        data: strtab,
    });
    all_secs.push(SecSpec {
        name: ".symtab",
        ty: 2,
        flags: 0,
        align: 8,
        entsize: 24,
        link: strtab_idx,
        info: first_non_local,
        data: symtab,
    });

    let mut shstrtab = vec![0u8];
    let mut sec_name_offs: Vec<u32> = all_secs.iter().map(|s| add_str(s.name, &mut shstrtab)).collect();
    let shstr_name_off = add_str(".shstrtab", &mut shstrtab);
    sec_name_offs.push(shstr_name_off);
    all_secs.push(SecSpec {
        name: ".shstrtab",
        ty: 3,
        flags: 0,
        align: 1,
        entsize: 0,
        link: 0,
        info: 0,
        data: shstrtab,
    });

    let mut out = vec![0u8; 64]; // Ehdr placeholder
    let mut offsets_sizes = Vec::with_capacity(all_secs.len());
    for s in &all_secs {
        let align = s.align.max(1).min(64) as usize;
        while !out.len().is_multiple_of(align) {
            out.push(0);
        }
        let off = out.len();
        if s.ty != 8 {
            // SHT_NOBITS occupies no bytes in the file.
            out.extend_from_slice(&s.data);
        }
        offsets_sizes.push((off as u64, s.data.len() as u64));
    }
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;
    let shnum = (all_secs.len() + 1) as u16;

    // Section 0: NULL
    out.extend_from_slice(&[0u8; 64]);
    for ((s, name_off), (off, sz)) in all_secs.iter().zip(sec_name_offs).zip(offsets_sizes) {
        let mut sh = [0u8; 64];
        let link = if s.link == u32::MAX { symtab_idx } else { s.link };
        sh[0..4].copy_from_slice(&name_off.to_le_bytes());
        sh[4..8].copy_from_slice(&s.ty.to_le_bytes());
        sh[8..16].copy_from_slice(&s.flags.to_le_bytes());
        sh[24..32].copy_from_slice(&off.to_le_bytes());
        sh[32..40].copy_from_slice(&sz.to_le_bytes());
        sh[40..44].copy_from_slice(&link.to_le_bytes());
        sh[44..48].copy_from_slice(&s.info.to_le_bytes());
        sh[48..56].copy_from_slice(&s.align.to_le_bytes());
        sh[56..64].copy_from_slice(&s.entsize.to_le_bytes());
        out.extend_from_slice(&sh);
    }

    // Fill Elf64_Ehdr
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&shnum.to_le_bytes());
    out[62..64].copy_from_slice(&shstrtab_idx.to_le_bytes());
    out
}

fn write_routine_project(
    dir: &Path,
    isa: &str,
    symbol: &str,
    args_toml: &str,
    ensures_expr: &str,
    executors: &str,
    obj_bytes: &[u8],
) -> PathBuf {
    let target = match isa {
        "x86_64" => "x86_64/elf/sysv-x86_64/none",
        "aarch64" => "aarch64/elf/aapcs64/none",
        _ => unreachable!(),
    };
    let ret_reg = if isa == "x86_64" { "rax" } else { "x0" };
    std::fs::write(dir.join("subject.o"), obj_bytes).unwrap();
    std::fs::write(
        dir.join("contract.toml"),
        format!(
            r#"schema = "mukoz.contract/1"
id = "test.rodata"
boundary = "routine"

[inputs]
a = "bv64"
idx = "bv64"

[results]
value = "bv64"

[[ensures]]
id = "exact"
expr = "{ensures_expr}"

[effects]
allow = []

[termination]
kind = "must_return"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("binding.toml"),
        format!(
            r#"schema = "mukoz.binding/1"
id = "test.rodata.{isa}"
contract = "test.rodata"
target = "{target}"

[entry]
kind = "object_symbol"
symbol = "{symbol}"

[arguments]
{args_toml}

[results]
value = "{ret_reg}"

[completion]
kind = "return_to_sentinel"
"#
        ),
    )
    .unwrap();
    let suite_path = dir.join("suite.toml");
    std::fs::write(
        &suite_path,
        format!(
            r#"schema = "mukoz.suite/1"
id = "test.rodata.{isa}.suite"
contract = "contract.toml"
binding = "binding.toml"
executors = {executors}

[artifact]
path = "subject.o"

[generate]
seed = "0x11"
boundary = "product"
random_cases = 256
"#
        ),
    )
    .unwrap();
    suite_path
}

// ---------------------------------------------------------------- x86-64 positive tests

#[test]
fn x86_64_object_resolves_rip_relative_simd_and_table_rodata_loads() {
    // 16-byte SIMD constant in `.rodata.cst16` (intentionally sh_addralign = 1 so the loader's
    // >=16-byte floor is exercised by aligned `movaps`!) + 4-entry u64 table in `.rodata`.
    let cst_lo: u64 = 0x0123_4567_89ab_cdef;
    let cst_hi: u64 = 0xfedc_ba98_7654_3210;
    let mut cst16 = Vec::new();
    cst16.extend_from_slice(&cst_lo.to_le_bytes());
    cst16.extend_from_slice(&cst_hi.to_le_bytes());

    let table: [u64; 4] = [
        0x1111_2222_3333_4444,
        0x5555_6666_7777_8888,
        0x9999_aaaa_bbbb_cccc,
        0xdddd_eeee_ffff_0001,
    ];
    let mut ro_table = vec![0xaa; 16]; // 16-byte prefix before TABLE (`st_value = 16`)
    for x in table {
        ro_table.extend_from_slice(&x.to_le_bytes());
    }

    // Sibling function at `.text + 0..8` calling an external symbol (`memcpy`), followed by our
    // target function `rodata_fn` at `.text + 16`: unrelated relocations outside `rodata_fn` must
    // not reject `rodata_fn`.
    let mut text = vec![0xe8, 0, 0, 0, 0, 0xc3]; // call external; ret
    text.resize(16, 0x90);
    let fn_start = text.len();

    // movaps xmm0, [rip + disp32]  (.LCPI0_0 - 4)
    text.extend_from_slice(&[0x0f, 0x28, 0x05]);
    let rel_cst_off = text.len() as u64;
    text.extend_from_slice(&[0, 0, 0, 0]);
    // pshufd xmm1, xmm0, 0x4e; pxor xmm0, xmm1; movq rax, xmm0; xor rax, rdi; and esi, 3
    text.extend_from_slice(&[
        0x66, 0x0f, 0x70, 0xc8, 0x4e, // pshufd xmm1, xmm0, 0x4e
        0x66, 0x0f, 0xef, 0xc1, // pxor xmm0, xmm1
        0x66, 0x48, 0x0f, 0x7e, 0xc0, // movq rax, xmm0
        0x48, 0x31, 0xf8, // xor rax, rdi
        0x83, 0xe6, 0x03, // and esi, 3
    ]);
    // lea rcx, [rip + disp32]  (TABLE - 4, where TABLE is an STT_OBJECT at st_value = 16)
    text.extend_from_slice(&[0x48, 0x8d, 0x0d]);
    let rel_tab_off = text.len() as u64;
    text.extend_from_slice(&[0, 0, 0, 0]);
    // add rax, [rcx + rsi*8]; ret
    text.extend_from_slice(&[0x48, 0x03, 0x04, 0xf1, 0xc3]);
    let fn_len = (text.len() - fn_start) as u64;

    let mut rela = Vec::new();
    // Symbol indices (1-based after null symbol 0):
    // 1: .LCPI0_0 (LOCAL, NOTYPE, sec 2, val 0)
    // 2: TABLE (LOCAL, OBJECT, sec 3, val 16, size 32)
    // 3: sibling_caller (GLOBAL, FUNC, sec 1, val 0, size 6)
    // 4: rodata_fn (GLOBAL, FUNC, sec 1, val fn_start, size fn_len)
    // 5: ext_memcpy (GLOBAL, NOTYPE, UND)
    rela.extend_from_slice(&rela_entry(1, 5, 4 /* R_X86_64_PLT32 */, -4));
    rela.extend_from_slice(&rela_entry(rel_cst_off, 1, 2 /* R_X86_64_PC32 */, -4));
    rela.extend_from_slice(&rela_entry(rel_tab_off, 2, 2 /* R_X86_64_PC32 */, -4));

    let obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: text },
            SecSpec { name: ".rodata.cst16", ty: 1, flags: 0x12 /* SHF_ALLOC|SHF_MERGE */, align: 1, entsize: 16, link: 0, info: 0, data: cst16 },
            SecSpec { name: ".rodata.table", ty: 1, flags: 0x2, align: 8, entsize: 0, link: 0, info: 0, data: ro_table },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela },
        ],
        &[
            SymSpec { name: ".LCPI0_0", bind: 0, ty: 0, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "TABLE", bind: 0, ty: 1, shndx: 3, value: 16, size: 32 },
            SymSpec { name: "sibling_caller", bind: 1, ty: 2, shndx: 1, value: 0, size: 6 },
            SymSpec { name: "rodata_fn", bind: 1, ty: 2, shndx: 1, value: fn_start as u64, size: fn_len },
            SymSpec { name: "ext_memcpy", bind: 1, ty: 0, shndx: 0, value: 0, size: 0 },
        ],
    );

    let xor_mask = cst_lo ^ cst_hi;
    let ensures = format!(
        "result.value == (input.a ^ bv64({xor_mask})) + \
         ite((input.idx & bv64(3)) == bv64(0), bv64({}), \
         ite((input.idx & bv64(3)) == bv64(1), bv64({}), \
         ite((input.idx & bv64(3)) == bv64(2), bv64({}), bv64({}))))",
        table[0], table[1], table[2], table[3]
    );

    let dir = tempdir("x64-pc32");
    let suite = write_routine_project(
        &dir,
        "x86_64",
        "rodata_fn",
        "rdi = \"input.a\"\nrsi = \"input.idx\"",
        &ensures,
        "[\"emulated\"]",
        &obj,
    );
    let v = check(&suite, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{v:#}");

    // Checking the sibling function in the same `.o` must still fail closed on `ext_memcpy`.
    let dir_sib = tempdir("x64-sib");
    let suite_sib = write_routine_project(
        &dir_sib,
        "x86_64",
        "sibling_caller",
        "rdi = \"input.a\"\nrsi = \"input.idx\"",
        "true",
        "[\"emulated\"]",
        &obj,
    );
    let v_sib = check(&suite_sib, &[]);
    assert_eq!(error_code(&v_sib), "UNRESOLVED_DEPENDENCY", "{v_sib:#}");

    // On Linux x86-64 with seccomp available, run differential emulated + native-routine too.
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        let probe = mukoz(&["platform", "probe", "--store", tempdir("probe").to_str().unwrap()]);
        if probe["data"]["executors"]["native-routine"]["available"] == Value::Bool(true)
            && probe["data"]["trial_zone_isolation_confirmed"] == Value::Bool(true)
        {
            let dir_diff = tempdir("x64-diff");
            let suite_diff = write_routine_project(
                &dir_diff,
                "x86_64",
                "rodata_fn",
                "rdi = \"input.a\"\nrsi = \"input.idx\"",
                &ensures,
                "[\"emulated\", \"native-routine\"]",
                &obj,
            );
            let pol = dir_diff.join("policy.toml");
            std::fs::write(
                &pol,
                format!(
                    "[[native_trial_zones]]\nid = \"ro\"\nartifact_dir = \"{}\"\nexecutors = [\"native-routine\"]\n\
                     targets = [\"x86_64/elf/sysv-x86_64/none\"]\n\
                     require_isolation = [\"network_restriction\", \"filesystem_restriction\", \"resource_limits\", \"descendant_process_control\", \"credential_isolation\"]\n\
                     max_wall_ms_per_case = 1000\n",
                    dir_diff.display()
                ),
            )
            .unwrap();
            let v_diff = check(&suite_diff, &["--policy", pol.to_str().unwrap()]);
            assert_eq!(admission(&v_diff), "ACCEPT_WITHIN_SCOPE", "{v_diff:#}");
            let diff_claim = v_diff["data"]["claims"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["property"] == "differential.emulated_vs_native-routine")
                .unwrap();
            assert_eq!(diff_claim["evaluation"], "SATISFIED_IN_SCOPE", "{diff_claim:#}");
        }
    }
}

#[test]
fn x86_64_object_resolves_static_32s_32_and_64_rodata_relocations() {
    // `.rodata` holds 4 u64 words: [K0, K1, K2, K3] (32 bytes).
    // Routine computes: (a ^ TABLE[idx & 3]) + K2 + K3 using:
    //   - R_X86_64_32S (11): `mov rax, [rdi*8 + disp32]` (STT_SECTION `.rodata + 0`)
    //   - R_X86_64_32  (10): `mov ecx, imm32` (`.rodata + 16`) -> `add rax, [rcx]`
    //   - R_X86_64_64   (1): `movabs rdx, imm64` (`.rodata + 24`) -> `add rax, [rdx]`
    let words: [u64; 4] = [0x1020_3040_5060_7080, 0x0a0b_0c0d_0e0f_1011, 0x2222_3333_4444_5555, 0x0001_0002_0003_0004];
    let mut rodata = Vec::new();
    for w in words {
        rodata.extend_from_slice(&w.to_le_bytes());
    }

    let mut text = Vec::new();
    // mov r8, rdi; mov edi, esi; and edi, 3
    text.extend_from_slice(&[0x49, 0x89, 0xf8, 0x89, 0xf7, 0x83, 0xe7, 0x03]);
    // mov rax, [rdi*8 + disp32]
    text.extend_from_slice(&[0x48, 0x8b, 0x04, 0xfd]);
    let off_32s = text.len() as u64;
    text.extend_from_slice(&[0, 0, 0, 0]);
    // xor rax, r8
    text.extend_from_slice(&[0x4c, 0x31, 0xc0]);
    // mov ecx, imm32; add rax, [rcx]
    text.push(0xb9);
    let off_32 = text.len() as u64;
    text.extend_from_slice(&[0, 0, 0, 0]);
    text.extend_from_slice(&[0x48, 0x03, 0x01]);
    // movabs rdx, imm64; add rax, [rdx]; ret
    text.extend_from_slice(&[0x48, 0xba]);
    let off_64 = text.len() as u64;
    text.extend_from_slice(&[0; 8]);
    text.extend_from_slice(&[0x48, 0x03, 0x02, 0xc3]);

    let mut rela = Vec::new();
    // Symbol 1: STT_SECTION (ty = 3) for section 2 (`.rodata`), unnamed!
    rela.extend_from_slice(&rela_entry(off_32s, 1, 11 /* R_X86_64_32S */, 0));
    rela.extend_from_slice(&rela_entry(off_32, 1, 10 /* R_X86_64_32 */, 16));
    rela.extend_from_slice(&rela_entry(off_64, 1, 1 /* R_X86_64_64 */, 24));

    let obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 16, entsize: 0, link: 0, info: 0, data: rodata },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela },
        ],
        &[
            SymSpec { name: "", bind: 0, ty: 3 /* STT_SECTION */, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "static_fn", bind: 1, ty: 2, shndx: 1, value: 0, size: text.len() as u64 },
        ],
    );

    let extra_sum = words[2].wrapping_add(words[3]);
    let ensures = format!(
        "result.value == (input.a ^ \
         ite((input.idx & bv64(3)) == bv64(0), bv64({}), \
         ite((input.idx & bv64(3)) == bv64(1), bv64({}), \
         ite((input.idx & bv64(3)) == bv64(2), bv64({}), bv64({}))))) + bv64({extra_sum})",
        words[0], words[1], words[2], words[3]
    );
    let dir = tempdir("x64-static");
    let suite = write_routine_project(
        &dir,
        "x86_64",
        "static_fn",
        "rdi = \"input.a\"\nrsi = \"input.idx\"",
        &ensures,
        "[\"emulated\"]",
        &obj,
    );
    let v = check(&suite, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{v:#}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn x86_64_real_rustc_opt3_simd_and_table_object_verifies() {
    let Ok(ver) = Command::new("rustc").arg("--version").output() else {
        return;
    };
    if !ver.status.success() {
        return;
    }
    let dir = tempdir("rustc-o3");
    let rs = dir.join("kern.rs");
    let obj = dir.join("subject.o");
    std::fs::write(
        &rs,
        r#"#![no_std]
use core::arch::x86_64::*;

static WEIGHTS: [u64; 4] = [0x1111_0000_2222_0001, 0x3333_0000_4444_0002, 0x5555_0000_6666_0003, 0x7777_0000_8888_0004];

#[unsafe(no_mangle)]
pub extern "C" fn rustc_rodata_kernel(a: u64, idx: u64) -> u64 {
    unsafe {
        let mask = _mm_set_epi64x(0x0102_0304_0506_0708, 0x1122_3344_5566_7788);
        let v = _mm_set1_epi64x(a as i64);
        let x = _mm_xor_si128(v, mask);
        let lo = _mm_cvtsi128_si64(x) as u64;
        let hi = _mm_cvtsi128_si64(_mm_srli_si128(x, 8)) as u64;
        (lo ^ hi).wrapping_add(WEIGHTS[(idx as usize) & 3])
    }
}
"#,
    )
    .unwrap();
    let st = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "--crate-type=lib",
            "--emit=obj",
            "-C",
            "opt-level=3",
            "-C",
            "panic=abort",
            "-o",
            obj.to_str().unwrap(),
            rs.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "rustc --emit=obj failed");
    let obj_bytes = std::fs::read(&obj).unwrap();
    let combined_mask: u64 = 0x0102_0304_0506_0708 ^ 0x1122_3344_5566_7788;
    // (a ^ m_lo) ^ (a ^ m_hi) == m_lo ^ m_hi
    let ensures = format!(
        "result.value == bv64({combined_mask}) + \
         ite((input.idx & bv64(3)) == bv64(0), bv64(0x1111000022220001), \
         ite((input.idx & bv64(3)) == bv64(1), bv64(0x3333000044440002), \
         ite((input.idx & bv64(3)) == bv64(2), bv64(0x5555000066660003), bv64(0x7777000088880004))))"
    );
    let suite = write_routine_project(
        &dir,
        "x86_64",
        "rustc_rodata_kernel",
        "rdi = \"input.a\"\nrsi = \"input.idx\"",
        &ensures,
        "[\"emulated\"]",
        &obj_bytes,
    );
    let v = check(&suite, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{v:#}");
}

// ---------------------------------------------------------------- AArch64 positive tests

#[test]
fn aarch64_object_resolves_adrp_adr_add_and_all_ldst_lo12_rodata_relocations() {
    // `.rodata` layout (64 bytes, 16-byte aligned):
    //   0x00..0x10: 128-bit SIMD constant (C_LO, C_HI) -> loaded via ADRP (275) + LDR Q0 (299)
    //   0x10..0x30: TABLE: [u64; 4]                    -> addressed via ADRP (275) + ADD (277)
    //   0x30..0x38: K64: u64                           -> loaded via LDR X12 (286)
    //   0x38..0x3c: K32: u32                           -> loaded via LDR W12 (285)
    //   0x3c..0x3e: K16: u16                           -> loaded via LDRH W12 (284)
    //   0x3e..0x3f: K8:  u8                            -> loaded via LDRB W12 (278) AND ADR (274)
    let c_lo: u64 = 0x1234_5678_9abc_def0;
    let c_hi: u64 = 0x0fed_cba9_8765_4321;
    let table: [u64; 4] = [0x1000_0000_0000_0001, 0x2000_0000_0000_0002, 0x3000_0000_0000_0003, 0x4000_0000_0000_0004];
    let k64: u64 = 0x0101_0202_0303_0404;
    let k32: u32 = 0xdead_beef;
    let k16: u16 = 0xcafe;
    let k8: u8 = 0x5a;

    let mut rodata = Vec::with_capacity(64);
    rodata.extend_from_slice(&c_lo.to_le_bytes());
    rodata.extend_from_slice(&c_hi.to_le_bytes());
    for t in table {
        rodata.extend_from_slice(&t.to_le_bytes());
    }
    rodata.extend_from_slice(&k64.to_le_bytes());
    rodata.extend_from_slice(&k32.to_le_bytes());
    rodata.extend_from_slice(&k16.to_le_bytes());
    rodata.push(k8);
    rodata.push(0);
    assert_eq!(rodata.len(), 64);

    let insns: &[u32] = &[
        0x9000_0008, //  0 (+0x00): adrp x8, .rodata             [275]
        0x3dc0_0100, //  1 (+0x04): ldr  q0, [x8, :lo12:.rodata] [299]
        0x4e08_3c09, //  2 (+0x08): umov x9, v0.d[0]
        0x4e18_3c0a, //  3 (+0x0c): umov x10, v0.d[1]
        0xca09_0000, //  4 (+0x10): eor  x0, x0, x9
        0xca0a_0000, //  5 (+0x14): eor  x0, x0, x10
        0x9000_000b, //  6 (+0x18): adrp x11, TABLE              [275]
        0x9100_016b, //  7 (+0x1c): add  x11, x11, :lo12:TABLE   [277]
        0x9240_0421, //  8 (+0x20): and  x1, x1, #3
        0xf861_796c, //  9 (+0x24): ldr  x12, [x11, x1, lsl #3]
        0x8b0c_0000, // 10 (+0x28): add  x0, x0, x12
        0xf940_010c, // 11 (+0x2c): ldr  x12, [x8, :lo12:K64]    [286]
        0x8b0c_0000, // 12 (+0x30): add  x0, x0, x12
        0xb940_010c, // 13 (+0x34): ldr  w12, [x8, :lo12:K32]    [285]
        0x8b0c_0000, // 14 (+0x38): add  x0, x0, x12
        0x7940_010c, // 15 (+0x3c): ldrh w12, [x8, :lo12:K16]    [284]
        0x8b0c_0000, // 16 (+0x40): add  x0, x0, x12
        0x1000_000d, // 17 (+0x44): adr  x13, K8                 [274]
        0x3940_010c, // 18 (+0x48): ldrb w12, [x8, :lo12:K8]     [278]
        0x3940_01ae, // 19 (+0x4c): ldrb w14, [x13]
        0x8b0e_018c, // 20 (+0x50): add  x12, x12, x14
        0x8b0c_0000, // 21 (+0x54): add  x0, x0, x12
        0xd65f_03c0, // 22 (+0x58): ret
    ];
    let text: Vec<u8> = insns.iter().flat_map(|w| w.to_le_bytes()).collect();

    // Symbol 1: STT_SECTION `.rodata` (section 2), Symbol 2: global OBJECT `TABLE` at st_value = 0x10.
    let mut rela = Vec::new();
    rela.extend_from_slice(&rela_entry(0x00, 1, 275, 0));
    rela.extend_from_slice(&rela_entry(0x04, 1, 299, 0));
    rela.extend_from_slice(&rela_entry(0x18, 2, 275, 0));
    rela.extend_from_slice(&rela_entry(0x1c, 2, 277, 0));
    rela.extend_from_slice(&rela_entry(0x2c, 1, 286, 0x30));
    rela.extend_from_slice(&rela_entry(0x34, 1, 285, 0x38));
    rela.extend_from_slice(&rela_entry(0x3c, 1, 284, 0x3c));
    rela.extend_from_slice(&rela_entry(0x44, 1, 274, 0x3e));
    rela.extend_from_slice(&rela_entry(0x48, 1, 278, 0x3e));

    let obj = build_elf64_rel(
        183,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 4, entsize: 0, link: 0, info: 0, data: text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 16, entsize: 0, link: 0, info: 0, data: rodata },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela },
        ],
        &[
            SymSpec { name: "", bind: 0, ty: 3, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "TABLE", bind: 1, ty: 1, shndx: 2, value: 0x10, size: 32 },
            SymSpec { name: "a64_rodata_fn", bind: 1, ty: 2, shndx: 1, value: 0, size: text.len() as u64 },
        ],
    );

    let xor_mask = c_lo ^ c_hi;
    let tail_sum = k64
        .wrapping_add(k32 as u64)
        .wrapping_add(k16 as u64)
        .wrapping_add((k8 as u64) * 2);
    let ensures = format!(
        "result.value == (input.a ^ bv64({xor_mask})) + \
         ite((input.idx & bv64(3)) == bv64(0), bv64({}), \
         ite((input.idx & bv64(3)) == bv64(1), bv64({}), \
         ite((input.idx & bv64(3)) == bv64(2), bv64({}), bv64({})))) + bv64({tail_sum})",
        table[0], table[1], table[2], table[3]
    );
    let dir = tempdir("a64-rodata");
    let suite = write_routine_project(
        &dir,
        "aarch64",
        "a64_rodata_fn",
        "x0 = \"input.a\"\nx1 = \"input.idx\"",
        &ensures,
        "[\"emulated\"]",
        &obj,
    );
    let v = check(&suite, &[]);
    assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{v:#}");
}

// ---------------------------------------------------------------- memory monitor & negative fail-closed tests

#[test]
fn mapped_rodata_traps_writes_and_out_of_bounds_reads_at_runtime() {
    // 1) Routine attempts to write to `.rodata`: `mov dword ptr [rip + disp32], edi; xor eax, eax; ret`
    let write_text = vec![0x89, 0x3d, 0, 0, 0, 0, 0x31, 0xc0, 0xc3];
    let write_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: write_text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 16, entsize: 0, link: 0, info: 0, data: vec![0x11; 16] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(2, 1, 2, -4).to_vec() },
        ],
        &[
            SymSpec { name: ".rodata", bind: 0, ty: 3, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "bad_write", bind: 1, ty: 2, shndx: 1, value: 0, size: write_text.len() as u64 },
        ],
    );
    let d1 = tempdir("ro-write");
    let s1 = write_routine_project(&d1, "x86_64", "bad_write", "rdi = \"input.a\"\nrsi = \"input.idx\"", "true", "[\"emulated\"]", &write_obj);
    let v1 = check(&s1, &["--fail-fast"]);
    assert_eq!(admission(&v1), "REJECT", "{v1:#}");
    let mem_claim = v1["data"]["claims"].as_array().unwrap().iter().find(|c| c["property"] == "machine.memory.access").unwrap();
    assert_eq!(mem_claim["evaluation"], "VIOLATED", "{mem_claim:#}");

    // 2) Routine loads valid base pointer `lea rcx, [rip + .rodata]` then reads 1 byte past the
    //    8-byte `.rodata` section (`movzx eax, byte ptr [rcx + 8]; ret`): byte-granular monitor traps!
    let oob_text = vec![0x48, 0x8d, 0x0d, 0, 0, 0, 0, 0x0f, 0xb6, 0x41, 0x08, 0xc3];
    let oob_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: oob_text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 16, entsize: 0, link: 0, info: 0, data: vec![0x22; 8] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2, -4).to_vec() },
        ],
        &[
            SymSpec { name: ".rodata", bind: 0, ty: 3, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "bad_oob_read", bind: 1, ty: 2, shndx: 1, value: 0, size: oob_text.len() as u64 },
        ],
    );
    let d2 = tempdir("ro-oob");
    let s2 = write_routine_project(&d2, "x86_64", "bad_oob_read", "rdi = \"input.a\"\nrsi = \"input.idx\"", "true", "[\"emulated\"]", &oob_obj);
    let v2 = check(&s2, &["--fail-fast"]);
    assert_eq!(admission(&v2), "REJECT", "{v2:#}");
    let mem_claim2 = v2["data"]["claims"].as_array().unwrap().iter().find(|c| c["property"] == "machine.memory.access").unwrap();
    assert_eq!(mem_claim2["evaluation"], "VIOLATED", "{mem_claim2:#}");
}

#[test]
fn external_calls_writable_data_and_out_of_range_relocations_fail_closed() {
    // 1. External undefined function call (`shndx == 0`) -> UNRESOLVED_DEPENDENCY
    let call_text = vec![0xe8, 0, 0, 0, 0, 0xc3];
    let ext_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: call_text.clone() },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(1, 2, 4 /* R_X86_64_PLT32 */, -4).to_vec() },
        ],
        &[
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: call_text.len() as u64 },
            SymSpec { name: "external_helper", bind: 1, ty: 0, shndx: 0, value: 0, size: 0 },
        ],
    );

    // 2. Intra-object executable section target (`.text.helper`, `SHF_EXECINSTR` set) -> UNRESOLVED_DEPENDENCY
    let intra_exec_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3] },
            SecSpec { name: ".text.helper", ty: 1, flags: 0x6 /* SHF_ALLOC|SHF_EXECINSTR */, align: 16, entsize: 0, link: 0, info: 0, data: vec![0xc3] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2 /* R_X86_64_PC32 */, -4).to_vec() },
        ],
        &[
            SymSpec { name: "helper", bind: 0, ty: 2, shndx: 2, value: 0, size: 1 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: 8 },
        ],
    );

    // 3. Writable `.data` relocation (`SHF_ALLOC | SHF_WRITE = 0x3`) -> UNRESOLVED_DEPENDENCY
    let mov_rip_text = vec![0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xc3];
    let writable_data_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: mov_rip_text.clone() },
            SecSpec { name: ".data", ty: 1, flags: 0x3 /* SHF_WRITE|SHF_ALLOC */, align: 8, entsize: 0, link: 0, info: 0, data: vec![0; 8] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2, -4).to_vec() },
        ],
        &[
            SymSpec { name: "MUT_GLOBAL", bind: 0, ty: 1, shndx: 2, value: 0, size: 8 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: mov_rip_text.len() as u64 },
        ],
    );

    // 4. `.bss` (`SHT_NOBITS`, even if `SHF_WRITE` omitted) -> UNRESOLVED_DEPENDENCY
    let bss_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: mov_rip_text.clone() },
            SecSpec { name: ".bss", ty: 8 /* SHT_NOBITS */, flags: 0x2, align: 8, entsize: 0, link: 0, info: 0, data: vec![0; 8] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2, -4).to_vec() },
        ],
        &[
            SymSpec { name: "BSS_SYM", bind: 0, ty: 1, shndx: 2, value: 0, size: 8 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: mov_rip_text.len() as u64 },
        ],
    );

    // 5. `.rodata` containing nested `.rela.rodata` pointer relocations -> UNRESOLVED_DEPENDENCY
    let nested_reloc_rodata_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: mov_rip_text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 8, entsize: 0, link: 0, info: 0, data: vec![0; 8] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2, -4).to_vec() },
            SecSpec { name: ".rela.rodata", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 2, data: rela_entry(0, 2, 1, 0).to_vec() },
        ],
        &[
            SymSpec { name: "PTR_SLOT", bind: 0, ty: 1, shndx: 2, value: 0, size: 8 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: mov_rip_text.len() as u64 },
        ],
    );

    // 6. `SHT_REL` (without explicit addend) -> UNRESOLVED_DEPENDENCY
    let sht_rel_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: mov_rip_text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 8, entsize: 0, link: 0, info: 0, data: vec![0; 8] },
            SecSpec { name: ".rel.text", ty: 9 /* SHT_REL */, flags: 0x40, align: 8, entsize: 16, link: u32::MAX, info: 1, data: rel_entry(3, 1, 2).to_vec() },
        ],
        &[
            SymSpec { name: "RO", bind: 0, ty: 1, shndx: 2, value: 0, size: 8 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: mov_rip_text.len() as u64 },
        ],
    );

    // 7. Out-of-range x86-64 addend past `.rodata` end (`addend = 12` -> effective offset `16 >= 16`)
    let oor_past_end_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: mov_rip_text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 16, entsize: 0, link: 0, info: 0, data: vec![0x33; 16] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2, 12).to_vec() },
        ],
        &[
            SymSpec { name: ".rodata", bind: 0, ty: 3, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: mov_rip_text.len() as u64 },
        ],
    );

    // 8. Out-of-range x86-64 negative addend before `.rodata` start (`addend = -16`)
    let oor_before_start_obj = build_elf64_rel(
        62,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 16, entsize: 0, link: 0, info: 0, data: mov_rip_text.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 16, entsize: 0, link: 0, info: 0, data: vec![0x33; 16] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(3, 1, 2, -16).to_vec() },
        ],
        &[
            SymSpec { name: ".rodata", bind: 0, ty: 3, shndx: 2, value: 0, size: 0 },
            SymSpec { name: "caller", bind: 1, ty: 2, shndx: 1, value: 0, size: mov_rip_text.len() as u64 },
        ],
    );

    for (label, obj) in [
        ("external_call", ext_obj),
        ("intra_exec_section", intra_exec_obj),
        ("writable_data", writable_data_obj),
        ("bss_nobits", bss_obj),
        ("nested_rela_rodata", nested_reloc_rodata_obj),
        ("sht_rel", sht_rel_obj),
        ("out_of_range_past_end", oor_past_end_obj),
        ("out_of_range_before_start", oor_before_start_obj),
    ] {
        let dir = tempdir(label);
        let suite = write_routine_project(
            &dir,
            "x86_64",
            "caller",
            "rdi = \"input.a\"\nrsi = \"input.idx\"",
            "true",
            "[\"emulated\"]",
            &obj,
        );
        let v = check(&suite, &[]);
        assert_eq!(error_code(&v), "UNRESOLVED_DEPENDENCY", "{label}: {v:#}");
    }

    // 9. Out-of-range AArch64 `R_AARCH64_ADR_PREL_LO21` (274): `.rodata` aligned to 4 MiB
    //    (`sh_addralign = 0x40_0000`) sits 3 MiB past `code_base`, exceeding ADR's +-1 MiB range!
    let a64_adr_insns: Vec<u8> = [0x1000_0000u32, 0xd65f_03c0u32]
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let a64_adr_overflow_obj = build_elf64_rel(
        183,
        vec![
            SecSpec { name: ".text", ty: 1, flags: 0x6, align: 4, entsize: 0, link: 0, info: 0, data: a64_adr_insns.clone() },
            SecSpec { name: ".rodata", ty: 1, flags: 0x2, align: 0x40_0000, entsize: 0, link: 0, info: 0, data: vec![0x42; 16] },
            SecSpec { name: ".rela.text", ty: 4, flags: 0x40, align: 8, entsize: 24, link: u32::MAX, info: 1, data: rela_entry(0, 1, 274, 0).to_vec() },
        ],
        &[
            SymSpec { name: "FAR_RO", bind: 0, ty: 1, shndx: 2, value: 0, size: 16 },
            SymSpec { name: "a64_caller", bind: 1, ty: 2, shndx: 1, value: 0, size: a64_adr_insns.len() as u64 },
        ],
    );
    let dir_a64 = tempdir("a64-adr-overflow");
    let suite_a64 = write_routine_project(
        &dir_a64,
        "aarch64",
        "a64_caller",
        "x0 = \"input.a\"\nx1 = \"input.idx\"",
        "true",
        "[\"emulated\"]",
        &a64_adr_overflow_obj,
    );
    let v_a64 = check(&suite_a64, &[]);
    assert_eq!(error_code(&v_a64), "UNRESOLVED_DEPENDENCY", "{v_a64:#}");
}
