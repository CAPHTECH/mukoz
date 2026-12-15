// SPDX-License-Identifier: MIT OR Apache-2.0
//! Mukoz Enterprise x86-64 Server SIMD & CRC-32C SLEIGH overlay tests (`emu-icicle/enterprise/`).
//!
//! - Under `--features enterprise`: verifies pure SLEIGH semantics for SSSE3 `PSHUFB` (register,
//!   memory `m128` + extended XMM9, self-aliasing `pshufb xmm0, xmm0`, 16-byte SIMD nibble-LUT
//!   popcount in both raw `.bin` and ELF64 `.o` with `.rodata.cst16` `R_X86_64_PC32` relocations,
//!   and a 16-byte SIMD UTF-8 structural byte classifier), SSE2 `PSADBW`, `PADDUSB`/`PSUBUSB`,
//!   `PADDSB`/`PSUBSB`, SSSE3 `PABSB` and `PALIGNR`, SSE4.1 `PBLENDVB` and `PTEST`, and SSE4.2
//!   `CRC32` against exact contracts over boundary (`0x00`, `0x7f`, `0x80`, `0xff`) and random
//!   inputs, plus independent Rust / hardware reference vector checks and negative mutation checks.
//! - Without `--features enterprise`: verifies that Community `mukoz-emu-icicle` fails closed with
//!   `HOLD` (`UNSUPPORTED_DURING_RUN`), never falsely `ACCEPT_WITHIN_SCOPE`.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

// movdqu xmm0, [rsi]; movdqu xmm1, [rdx]; pshufb xmm0, xmm1; movdqu [rdi], xmm0; ret
const PSHUFB_REG: &[u8] = &[
    0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0x66, 0x0f, 0x38, 0x00, 0xc1, 0xf3, 0x0f,
    0x7f, 0x07, 0xc3,
];

// movdqu xmm9, [rsi]; pshufb xmm9, [rdx]; movdqu [rdi], xmm9; ret
const PSHUFB_MEM: &[u8] = &[
    0xf3, 0x44, 0x0f, 0x6f, 0x0e, 0x66, 0x44, 0x0f, 0x38, 0x00, 0x0a, 0xf3, 0x44, 0x0f, 0x7f,
    0x0f, 0xc3,
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        "mukoz-ent-x86-simd-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn run_check(suite: &Path, store: &Path) -> Value {
    // Pin the sibling `mukoz-emu-icicle` binary even if `MUKOZ_EMU` points to Unicorn in CI:
    // this suite specifically verifies the icicle SLEIGH overlay (Community fail-closed vs
    // Enterprise pure SLEIGH).
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .env_remove("MUKOZ_EMU")
        .args([
            "check",
            suite.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ])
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

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"]
        .as_str()
        .unwrap_or_else(|| panic!("no admission: {v:#}"))
}

fn engine_str(v: &Value) -> &str {
    v["data"]["assessment"]["scope"]["platform"]["emulated"]["engine"]
        .as_str()
        .unwrap_or("")
}

fn write_pshufb_project(dir: &Path, code: &[u8]) -> PathBuf {
    let bin = dir.join("pshufb.bin");
    std::fs::write(&bin, code).unwrap();
    let contract = dir.join("contract.toml");
    std::fs::write(
        &contract,
        r#"schema = "mukoz.contract/1"
id = "x86.ssse3.pshufb"
boundary = "routine"
modifies = ["dst"]

[inputs]
tbl = { type = "bytes", max_len = 16 }
ctl = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 16 }

[[requires]]
id = "sizes"
expr = "len(input.tbl) == bv64(16) and len(input.ctl) == bv64(16) and len(before.dst) == bv64(16)"

[[ensures]]
id = "shuffled"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite((input.ctl[i] & bv8(0x80)) != bv8(0), bv8(0), input.tbl[zext(input.ctl[i] & bv8(0x0f), 64)]))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
    )
    .unwrap();
    let binding = dir.join("binding.toml");
    std::fs::write(
        &binding,
        r#"schema = "mukoz.binding/1"
id = "x86.ssse3.pshufb@sysv"
contract = "x86.ssse3.pshufb"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(tbl)"
rdx = "addr(ctl)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.tbl]
size = "len(input.tbl)"
init = "input.tbl"
access = "r"

[regions.ctl]
size = "len(input.ctl)"
init = "input.ctl"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
    )
    .unwrap();
    let suite = dir.join("suite.toml");
    std::fs::write(
        &suite,
        r#"schema = "mukoz.suite/1"
id = "x86.ssse3.pshufb.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "pshufb.bin"

[generate]
seed = "20261215-pshufb"
random_cases = 64

[generate.vars.tbl]
len = "bv64(16)"
values = [
    "000102030405060708090a0b0c0d0e0f",
    "007f80ff01fe7e811020304050607080",
]

[generate.vars.ctl]
len = "bv64(16)"
values = [
    "0f0e0d0c0b0a09080706050403020100",
    "80ff7f00707f81fe08071f2e3d4c5b6a",
    "8080808080808080ffffffffffffffff",
]

[generate.vars.dst]
len = "bv64(16)"
values = ["ffffffffffffffffffffffffffffffff"]

[limits]
instructions_per_case = 1000
"#,
    )
    .unwrap();
    suite
}

#[cfg(not(feature = "enterprise"))]
mod community {
    use super::*;

    #[test]
    fn pshufb_fails_closed_with_hold_in_community_edition() {
        for (label, code) in [("pshufb_reg", PSHUFB_REG), ("pshufb_mem", PSHUFB_MEM)] {
            let dir = tempdir(label);
            let suite = write_pshufb_project(&dir, code);
            let v = run_check(&suite, &tempdir("store"));
            assert!(
                engine_str(&v).contains("community edition"),
                "{label}: expected community edition mukoz-emu-icicle (rebuild both `-p mukoz -p mukoz-emu-icicle` without `--features enterprise`), got engine {:?}",
                engine_str(&v)
            );
            assert_eq!(
                admission(&v),
                "HOLD",
                "{label}: Community build must fail closed with HOLD, never ACCEPT_WITHIN_SCOPE: {:#}",
                v["data"]["assessment"]
            );
            assert_eq!(
                v["data"]["assessment"]["release_authorized"],
                false,
                "{label}: Community HOLD must never authorize release"
            );
            let claim = v["data"]["claims"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["property"] == "machine.returned")
                .expect("machine.returned claim");
            let inc = &claim["inconclusive_reasons"];
            let fail_closed_count = inc["ENGINE_ERROR"].as_u64().unwrap_or(0)
                + inc["UNSUPPORTED_DURING_RUN"].as_u64().unwrap_or(0);
            let completed = v["data"]["assessment"]["scope"]["cases_completed"]
                .as_u64()
                .unwrap();
            assert!(completed > 0);
            assert_eq!(
                fail_closed_count, completed,
                "{label}: every case must fail closed as ENGINE_ERROR or UNSUPPORTED_DURING_RUN: {:#}",
                v["data"]["assessment"]
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(feature = "enterprise")]
mod enterprise {
    use super::*;

    // movdqu xmm0, [rsi]; pshufb xmm0, xmm0; movdqu [rdi], xmm0; ret
    const PSHUFB_ALIAS: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0x66, 0x0f, 0x38, 0x00, 0xc0, 0xf3, 0x0f, 0x7f, 0x07, 0xc3,
    ];

    // Wrong PSHUFB mutation (ignores bit-7 zeroing by masking control with 0x7f before pshufb):
    // movdqu xmm0, [rsi]; movdqu xmm1, [rdx]; mov rax, 0x7f...7f; movq xmm2, rax; punpcklqdq xmm2, xmm2;
    // pand xmm1, xmm2; pshufb xmm0, xmm1; movdqu [rdi], xmm0; ret
    const PSHUFB_MUT_NO_ZERO: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0x48, 0xb8, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
        0x7f, 0x7f, 0x7f, 0x66, 0x48, 0x0f, 0x6e, 0xd0, 0x66, 0x0f, 0x6c, 0xd2, 0x66, 0x0f, 0xdb,
        0xca, 0x66, 0x0f, 0x38, 0x00, 0xc1, 0xf3, 0x0f, 0x7f, 0x07, 0xc3,
    ];

    // 16-byte SIMD nibble-LUT popcount (PSHUFB + PSADBW + PSRLDQ + PADDQ): rdi = src(16) -> rax
    const SIMD_POPCNT16: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x07, 0x66, 0x0f, 0x6f, 0xc8, 0x66, 0x0f, 0x71, 0xd1, 0x04, 0x48, 0xb8,
        0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x66, 0x48, 0x0f, 0x6e, 0xe0, 0x66, 0x0f,
        0x6c, 0xe4, 0x66, 0x0f, 0xdb, 0xc4, 0x66, 0x0f, 0xdb, 0xcc, 0x48, 0xb8, 0x00, 0x01, 0x01,
        0x02, 0x01, 0x02, 0x02, 0x03, 0x66, 0x48, 0x0f, 0x6e, 0xd0, 0x48, 0xb8, 0x01, 0x02, 0x02,
        0x03, 0x02, 0x03, 0x03, 0x04, 0x66, 0x48, 0x0f, 0x6e, 0xd8, 0x66, 0x0f, 0x6c, 0xd3, 0x66,
        0x0f, 0x6f, 0xda, 0x66, 0x0f, 0x38, 0x00, 0xd0, 0x66, 0x0f, 0x38, 0x00, 0xd9, 0x66, 0x0f,
        0xfc, 0xd3, 0x66, 0x0f, 0xef, 0xe4, 0x66, 0x0f, 0xf6, 0xd4, 0x66, 0x0f, 0x6f, 0xda, 0x66,
        0x0f, 0x73, 0xdb, 0x08, 0x66, 0x0f, 0xd4, 0xd3, 0x66, 0x48, 0x0f, 0x7e, 0xd0, 0xc3,
    ];

    // Builds a minimal ELF64 ET_REL (.o) object for `popcnt16_rodata` that loads its 16-byte
    // `0x0f` mask and 16-byte nibble popcount lookup table from `.rodata.cst16` via `R_X86_64_PC32`
    // RIP-relative `movdqa` relocations and runs `pshufb` + `psadbw`.
    fn build_popcnt16_rodata_elf_obj() -> Vec<u8> {
        // 0x00: movdqu xmm0, [rdi]
        // 0x04: movdqa xmm1, xmm0
        // 0x08: psrlw  xmm1, 4
        // 0x0d: movdqa xmm4, [rip + disp32]  (patch @ 0x11 -> .rodata.cst16 + 0, addend -4)
        // 0x15: pand   xmm0, xmm4
        // 0x19: pand   xmm1, xmm4
        // 0x1d: movdqa xmm2, [rip + disp32]  (patch @ 0x21 -> .rodata.cst16 + 16, addend 12)
        // 0x25: movdqa xmm3, xmm2
        // 0x29: pshufb xmm2, xmm0
        // 0x2e: pshufb xmm3, xmm1
        // 0x33: paddb  xmm2, xmm3
        // 0x37: pxor   xmm4, xmm4
        // 0x3b: psadbw xmm2, xmm4
        // 0x3f: movhlps xmm3, xmm2
        // 0x42: paddq  xmm2, xmm3
        // 0x46: movq   rax, xmm2
        // 0x4b: ret
        let text: &[u8] = &[
            0xf3, 0x0f, 0x6f, 0x07, 0x66, 0x0f, 0x6f, 0xc8, 0x66, 0x0f, 0x71, 0xd1, 0x04, 0x66,
            0x0f, 0x6f, 0x25, 0x00, 0x00, 0x00, 0x00, 0x66, 0x0f, 0xdb, 0xc4, 0x66, 0x0f, 0xdb,
            0xcc, 0x66, 0x0f, 0x6f, 0x15, 0x00, 0x00, 0x00, 0x00, 0x66, 0x0f, 0x6f, 0xda, 0x66,
            0x0f, 0x38, 0x00, 0xd0, 0x66, 0x0f, 0x38, 0x00, 0xd9, 0x66, 0x0f, 0xfc, 0xd3, 0x66,
            0x0f, 0xef, 0xe4, 0x66, 0x0f, 0xf6, 0xd4, 0x0f, 0x12, 0xda, 0x66, 0x0f, 0xd4, 0xd3,
            0x66, 0x48, 0x0f, 0x7e, 0xd0, 0xc3,
        ];
        let mut rodata = Vec::with_capacity(32);
        rodata.extend_from_slice(&[0x0fu8; 16]);
        rodata.extend_from_slice(&[0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4]);

        let strtab = b"\0popcnt16_rodata\0";
        // Symbols: [0] NULL, [1] STT_SECTION for .rodata.cst16 (shndx = 2), [2] GLOBAL FUNC popcnt16_rodata (shndx = 1)
        let mut symtab = vec![0u8; 24 * 3];
        // Sym 1: local STT_SECTION (info = 0x03), shndx = 2
        symtab[24 + 4] = 0x03;
        symtab[24 + 6..24 + 8].copy_from_slice(&2u16.to_le_bytes());
        // Sym 2: name = 1, STB_GLOBAL | STT_FUNC (0x12), shndx = 1, value = 0, size = text.len()
        symtab[48..52].copy_from_slice(&1u32.to_le_bytes());
        symtab[48 + 4] = 0x12;
        symtab[48 + 6..48 + 8].copy_from_slice(&1u16.to_le_bytes());
        symtab[48 + 16..48 + 24].copy_from_slice(&(text.len() as u64).to_le_bytes());

        // .rela.text: 2 R_X86_64_PC32 (type 2) entries against sym 1 (.rodata.cst16)
        let mut rela = Vec::with_capacity(48);
        for (r_off, addend) in [(0x11u64, -4i64), (0x21u64, 16i64 - 4i64)] {
            rela.extend_from_slice(&r_off.to_le_bytes());
            rela.extend_from_slice(&((1u64 << 32) | 2u64).to_le_bytes());
            rela.extend_from_slice(&addend.to_le_bytes());
        }

        let shstrtab = b"\0.text\0.rodata.cst16\0.symtab\0.strtab\0.rela.text\0.shstrtab\0";
        // Sections: 0=NULL, 1=.text, 2=.rodata.cst16, 3=.symtab, 4=.strtab, 5=.rela.text, 6=.shstrtab
        let secs: [(&[u8], u32, u32, u64, u32, u32, u64, u64); 6] = [
            (text, 1, 1, 0x6, 0, 0, 16, 0),
            (&rodata, 7, 1, 0x12, 0, 0, 16, 16),
            (&symtab, 21, 2, 0, 4, 2, 8, 24),
            (strtab, 29, 3, 0, 0, 0, 1, 0),
            (&rela, 37, 4, 0x40, 3, 1, 8, 24),
            (shstrtab, 48, 3, 0, 0, 0, 1, 0),
        ];

        let mut out = vec![0u8; 64];
        let mut offs = Vec::new();
        for (data, _, _, _, _, _, align, _) in secs {
            let a = align as usize;
            while !out.len().is_multiple_of(a) {
                out.push(0);
            }
            let o = out.len();
            out.extend_from_slice(data);
            offs.push((o as u64, data.len() as u64));
        }
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let shoff = out.len() as u64;
        out.extend_from_slice(&[0u8; 64]); // shdr[0]
        for ((_, name_off, ty, flags, link, info, align, entsz), (off, sz)) in
            secs.into_iter().zip(offs)
        {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name_off.to_le_bytes());
            sh[4..8].copy_from_slice(&ty.to_le_bytes());
            sh[8..16].copy_from_slice(&flags.to_le_bytes());
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&sz.to_le_bytes());
            sh[40..44].copy_from_slice(&link.to_le_bytes());
            sh[44..48].copy_from_slice(&info.to_le_bytes());
            sh[48..56].copy_from_slice(&align.to_le_bytes());
            sh[56..64].copy_from_slice(&entsz.to_le_bytes());
            out.extend_from_slice(&sh);
        }
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[52..54].copy_from_slice(&64u16.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&7u16.to_le_bytes());
        out[62..64].copy_from_slice(&6u16.to_le_bytes());
        out
    }

    // 16-byte SIMD UTF-8 structural byte classifier (PSHUFB + PSUBUSB + PCMPEQB + PANDN + PMOVMSKB)
    const SIMD_UTF8_CLASSIFY16: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0x66, 0x0f, 0x6f, 0xc8, 0x66, 0x0f, 0x71, 0xd1, 0x04, 0x48, 0xb8,
        0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x66, 0x48, 0x0f, 0x6e, 0xd0, 0x66, 0x0f,
        0x6c, 0xd2, 0x66, 0x0f, 0xdb, 0xca, 0x48, 0xb8, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x66, 0x48, 0x0f, 0x6e, 0xd8, 0x48, 0xb8, 0x02, 0x02, 0x02, 0x02, 0x03, 0x03, 0x04,
        0x05, 0x66, 0x48, 0x0f, 0x6e, 0xe0, 0x66, 0x0f, 0x6c, 0xdc, 0x66, 0x0f, 0x38, 0x00, 0xd9,
        0x66, 0x0f, 0xef, 0xed, 0x48, 0xb8, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0x66,
        0x48, 0x0f, 0x6e, 0xf0, 0x66, 0x0f, 0x6c, 0xf6, 0x66, 0x0f, 0x6f, 0xf8, 0x66, 0x0f, 0xef,
        0xfe, 0x48, 0xb8, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x66, 0x48, 0x0f, 0x6e,
        0xf0, 0x66, 0x0f, 0x6c, 0xf6, 0x66, 0x0f, 0xd8, 0xfe, 0x66, 0x0f, 0x74, 0xfd, 0x66, 0x0f,
        0xdf, 0xfb, 0x48, 0xb8, 0xf4, 0xf4, 0xf4, 0xf4, 0xf4, 0xf4, 0xf4, 0xf4, 0x66, 0x48, 0x0f,
        0x6e, 0xf0, 0x66, 0x0f, 0x6c, 0xf6, 0x66, 0x0f, 0x6f, 0xd0, 0x66, 0x0f, 0xd8, 0xd6, 0x66,
        0x0f, 0x74, 0xd5, 0x66, 0x0f, 0xdb, 0xfa, 0xf3, 0x0f, 0x7f, 0x3f, 0x66, 0x0f, 0xd7, 0xc0,
        0xc3,
    ];

    // PSADBW reg-reg, reg-mem, and self-aliasing
    const PSADBW_ALL: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0x66, 0x0f, 0xf6, 0xc1, 0xf3, 0x0f, 0x7f,
        0x07, 0xf3, 0x0f, 0x6f, 0x16, 0x66, 0x0f, 0xf6, 0x12, 0xf3, 0x0f, 0x7f, 0x57, 0x10, 0xf3,
        0x0f, 0x6f, 0x1e, 0x66, 0x0f, 0xf6, 0xdb, 0xf3, 0x0f, 0x7f, 0x5f, 0x20, 0xc3,
    ];

    // PADDUSB & PSUBUSB (reg-reg and reg-mem)
    const PADDUSB_PSUBUSB: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0x66, 0x0f, 0xdc, 0xc1, 0xf3, 0x0f, 0x7f,
        0x07, 0xf3, 0x0f, 0x6f, 0x16, 0x66, 0x0f, 0xdc, 0x12, 0xf3, 0x0f, 0x7f, 0x57, 0x10, 0xf3,
        0x0f, 0x6f, 0x1e, 0x66, 0x0f, 0xd8, 0xd9, 0xf3, 0x0f, 0x7f, 0x5f, 0x20, 0xf3, 0x0f, 0x6f,
        0x26, 0x66, 0x0f, 0xd8, 0x22, 0xf3, 0x0f, 0x7f, 0x67, 0x30, 0xc3,
    ];

    // PADDSB & PSUBSB (reg-reg and reg-mem)
    const PADDSB_PSUBSB: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0x66, 0x0f, 0xec, 0xc1, 0xf3, 0x0f, 0x7f,
        0x07, 0xf3, 0x0f, 0x6f, 0x16, 0x66, 0x0f, 0xec, 0x12, 0xf3, 0x0f, 0x7f, 0x57, 0x10, 0xf3,
        0x0f, 0x6f, 0x1e, 0x66, 0x0f, 0xe8, 0xd9, 0xf3, 0x0f, 0x7f, 0x5f, 0x20, 0xf3, 0x0f, 0x6f,
        0x26, 0x66, 0x0f, 0xe8, 0x22, 0xf3, 0x0f, 0x7f, 0x67, 0x30, 0xc3,
    ];

    // PABSB (reg-reg, reg-mem, and self-aliasing)
    const PABSB_ALL: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x0e, 0x66, 0x0f, 0x74, 0xc0, 0x66, 0x0f, 0x38, 0x1c, 0xc1, 0xf3, 0x0f,
        0x7f, 0x07, 0x66, 0x0f, 0x74, 0xd2, 0x66, 0x0f, 0x38, 0x1c, 0x16, 0xf3, 0x0f, 0x7f, 0x57,
        0x10, 0xf3, 0x0f, 0x6f, 0x1e, 0x66, 0x0f, 0x38, 0x1c, 0xdb, 0xf3, 0x0f, 0x7f, 0x5f, 0x20,
        0xc3,
    ];

    // PALIGNR (reg-reg & reg-mem across imm8 = 0, 5, 8, 13, 21, 33)
    const PALIGNR_ALL: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x00, 0xf3,
        0x0f, 0x7f, 0x07, 0xf3, 0x0f, 0x6f, 0x16, 0x66, 0x0f, 0x3a, 0x0f, 0x12, 0x05, 0xf3, 0x0f,
        0x7f, 0x57, 0x10, 0xf3, 0x0f, 0x6f, 0x1e, 0x66, 0x0f, 0x3a, 0x0f, 0xd9, 0x08, 0xf3, 0x0f,
        0x7f, 0x5f, 0x20, 0xf3, 0x0f, 0x6f, 0x26, 0x66, 0x0f, 0x3a, 0x0f, 0x22, 0x0d, 0xf3, 0x0f,
        0x7f, 0x67, 0x30, 0xf3, 0x0f, 0x6f, 0x2e, 0x66, 0x0f, 0x3a, 0x0f, 0xe9, 0x15, 0xf3, 0x0f,
        0x7f, 0x6f, 0x40, 0xf3, 0x0f, 0x6f, 0x36, 0x66, 0x0f, 0x3a, 0x0f, 0x32, 0x21, 0xf3, 0x0f,
        0x7f, 0x77, 0x50, 0xc3,
    ];

    // PBLENDVB (reg-reg, reg-mem, and XMM0 destination aliasing)
    const PBLENDVB_ALL: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x01, 0xf3, 0x0f, 0x6f, 0x0e, 0xf3, 0x0f, 0x6f, 0x12, 0x66, 0x0f, 0x38,
        0x10, 0xca, 0xf3, 0x0f, 0x7f, 0x0f, 0xf3, 0x0f, 0x6f, 0x1e, 0x66, 0x0f, 0x38, 0x10, 0x1a,
        0xf3, 0x0f, 0x7f, 0x5f, 0x10, 0x66, 0x0f, 0x38, 0x10, 0xc2, 0xf3, 0x0f, 0x7f, 0x47, 0x20,
        0xc3,
    ];

    // PTEST (reg-reg and reg-mem after dirtying OF=1, SF=1, AF=1, PF=1)
    const PTEST_ALL: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x07, 0xf3, 0x0f, 0x6f, 0x0e, 0xb8, 0xff, 0xff, 0xff, 0x7f, 0x83, 0xc0,
        0x01, 0x66, 0x0f, 0x38, 0x17, 0xc1, 0x9c, 0x59, 0x48, 0x81, 0xe1, 0xd5, 0x08, 0x00, 0x00,
        0xb8, 0xff, 0xff, 0xff, 0x7f, 0x83, 0xc0, 0x01, 0x66, 0x0f, 0x38, 0x17, 0x06, 0x9c, 0x58,
        0x48, 0x25, 0xd5, 0x08, 0x00, 0x00, 0x48, 0xc1, 0xe1, 0x10, 0x48, 0x09, 0xc8, 0xc3,
    ];

    // CRC32 (rm8, rm16, rm32, Reg64+rm8 upper32 zero-extension, Reg64+rm64 dirty upper32)
    const CRC32_ALL: &[u8] = &[
        0xb8, 0xff, 0xff, 0xff, 0xff, 0xf2, 0x0f, 0x38, 0xf0, 0x06, 0x89, 0x07, 0xb8, 0xff, 0xff,
        0xff, 0xff, 0x0f, 0xb7, 0x0e, 0x66, 0xf2, 0x0f, 0x38, 0xf1, 0xc1, 0x89, 0x47, 0x04, 0xb8,
        0xff, 0xff, 0xff, 0xff, 0xf2, 0x0f, 0x38, 0xf1, 0x06, 0x89, 0x47, 0x08, 0x48, 0xb8, 0x78,
        0x56, 0x34, 0x12, 0xef, 0xbe, 0xad, 0xde, 0x0f, 0xb6, 0x0e, 0xf2, 0x48, 0x0f, 0x38, 0xf0,
        0xc1, 0x48, 0xc1, 0xe8, 0x20, 0x89, 0x47, 0x0c, 0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xbe,
        0xba, 0xfe, 0xca, 0xf2, 0x48, 0x0f, 0x38, 0xf1, 0x06, 0x48, 0x89, 0x47, 0x10, 0xf2, 0x48,
        0x0f, 0x38, 0xf1, 0x46, 0x08, 0x83, 0xf0, 0xff, 0xc3,
    ];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn assert_enterprise_accepted(label: &str, suite: &Path) -> Value {
        let v = run_check(suite, &tempdir("store"));
        assert_eq!(v["ok"], true, "{label}: check returned error: {v:#}");
        assert!(
            engine_str(&v).contains("enterprise edition"),
            "{label}: expected enterprise edition mukoz-emu-icicle (build both `-p mukoz -p mukoz-emu-icicle --features enterprise`), got {:?}",
            engine_str(&v)
        );
        assert_eq!(
            admission(&v),
            "ACCEPT_WITHIN_SCOPE",
            "{label}: {:#}",
            v["data"]["assessment"]
        );
        v
    }

    fn write_project(
        dir: &Path,
        artifact_name: &str,
        artifact_bytes: &[u8],
        contract_toml: &str,
        binding_toml: &str,
        suite_toml: &str,
    ) -> PathBuf {
        std::fs::write(dir.join(artifact_name), artifact_bytes).unwrap();
        std::fs::write(dir.join("contract.toml"), contract_toml).unwrap();
        std::fs::write(dir.join("binding.toml"), binding_toml).unwrap();
        let suite = dir.join("suite.toml");
        std::fs::write(&suite, suite_toml).unwrap();
        suite
    }

    #[test]
    fn pshufb_reg_mem_aliasing_and_negative_mutation() {
        for (label, code) in [("pshufb_reg", PSHUFB_REG), ("pshufb_mem", PSHUFB_MEM)] {
            let dir = tempdir(label);
            let suite = write_pshufb_project(&dir, code);
            assert_enterprise_accepted(label, &suite);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Negative mutation: forgetting bit-7 zeroing is rejected with VIOLATED on `shuffled`.
        let mut_dir = tempdir("pshufb_mut");
        let mut_suite = write_pshufb_project(&mut_dir, PSHUFB_MUT_NO_ZERO);
        let mv = run_check(&mut_suite, &tempdir("store"));
        assert_eq!(admission(&mv), "REJECT", "{:#}", mv["data"]["assessment"]);
        let _ = std::fs::remove_dir_all(&mut_dir);

        // Self-aliasing `pshufb xmm0, xmm0` including bit-7 zeroing + backward index 0 lookup from lane 15!
        let alias_dir = tempdir("pshufb_alias");
        let alias_suite = write_project(
            &alias_dir,
            "alias.bin",
            PSHUFB_ALIAS,
            r#"schema = "mukoz.contract/1"
id = "x86.ssse3.pshufb.alias"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 16 }

[[requires]]
id = "sizes"
expr = "len(input.src) == bv64(16) and len(before.dst) == bv64(16)"

[[ensures]]
id = "self_shuffled"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite((input.src[i] & bv8(0x80)) != bv8(0), bv8(0), input.src[zext(input.src[i] & bv8(0x0f), 64)]))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.ssse3.pshufb.alias@sysv"
contract = "x86.ssse3.pshufb.alias"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(src)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.ssse3.pshufb.alias.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "alias.bin"

[generate]
seed = "20261215-pshufb-alias"
random_cases = 128

[generate.vars.src]
len = "bv64(16)"
values = [
    "800102030405060708090a0b0c0d0e00",
    "0f0e0d0c0b0a09080706050403020100",
    "ff7f8000707f81fe08071f2e3d4c5b00",
]

[generate.vars.dst]
len = "bv64(16)"

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("pshufb_alias", &alias_suite);
        let _ = std::fs::remove_dir_all(&alias_dir);
    }

    #[test]
    fn simd_nibble_lut_popcount_raw_and_elf_rodata_object_and_utf8_classifier() {
        let popcnt_contract = r#"schema = "mukoz.contract/1"
id = "x86.simd.popcnt16"
boundary = "routine"

[inputs]
src = { type = "bytes", max_len = 16 }

[results]
bits = "bv64"

[[requires]]
id = "size"
expr = "len(input.src) == bv64(16)"

[[ensures]]
id = "exact_popcnt"
expr = "result.bits == (count k in bv64(0)..bv64(128): (lshr(zext(input.src[lshr(k, bv64(3))], 64), k & bv64(7)) & bv64(1)) == bv64(1))"

[effects]
allow = []

[termination]
kind = "must_return"
"#;

        // 1. Raw `.bin` 16-byte SIMD nibble-LUT popcount (`PSHUFB` + `PSADBW` + `PSRLDQ` + `PADDQ`)
        let raw_dir = tempdir("popcnt_raw");
        let raw_suite = write_project(
            &raw_dir,
            "popcnt16.bin",
            SIMD_POPCNT16,
            popcnt_contract,
            r#"schema = "mukoz.binding/1"
id = "x86.simd.popcnt16@raw"
contract = "x86.simd.popcnt16"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(src)"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[results]
bits = "rax"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.simd.popcnt16.raw.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "popcnt16.bin"

[generate]
seed = "20261215-popcnt-raw"
random_cases = 128

[generate.vars.src]
len = "bv64(16)"
values = [
    "00000000000000000000000000000000",
    "ffffffffffffffffffffffffffffffff",
    "7f7f7f7f7f7f7f7f8080808080808080",
    "0001020408102040807ffe55aa33cc0f",
]

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("simd_popcnt16_raw", &raw_suite);
        let _ = std::fs::remove_dir_all(&raw_dir);

        // 2. ELF64 relocatable `.o` (`ET_REL`) loading `.rodata.cst16` LUTs via `R_X86_64_PC32`
        let obj_dir = tempdir("popcnt_obj");
        let obj_bytes = build_popcnt16_rodata_elf_obj();
        let obj_suite = write_project(
            &obj_dir,
            "popcnt16.o",
            &obj_bytes,
            popcnt_contract,
            r#"schema = "mukoz.binding/1"
id = "x86.simd.popcnt16@elf"
contract = "x86.simd.popcnt16"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "popcnt16_rodata"

[arguments]
rdi = "addr(src)"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[results]
bits = "rax"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.simd.popcnt16.elf.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "popcnt16.o"

[generate]
seed = "20261215-popcnt-elf"
random_cases = 128

[generate.vars.src]
len = "bv64(16)"
values = [
    "00000000000000000000000000000000",
    "ffffffffffffffffffffffffffffffff",
    "7f8000ff01fe55aa0f0e0d0c0b0a0908",
]

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("simd_popcnt16_elf_rodata", &obj_suite);
        let _ = std::fs::remove_dir_all(&obj_dir);

        // 3. 16-byte SIMD UTF-8 structural byte classifier (`PSHUFB` + `PSUBUSB` + `PCMPEQB` + `PMOVMSKB`)
        let utf8_dir = tempdir("utf8_classify");
        let utf8_suite = write_project(
            &utf8_dir,
            "utf8_classify.bin",
            SIMD_UTF8_CLASSIFY16,
            r#"schema = "mukoz.contract/1"
id = "x86.simd.utf8_classify16"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 16 }

[results]
high_mask = "bv64"

[[requires]]
id = "sizes"
expr = "len(input.src) == bv64(16) and len(before.dst) == bv64(16)"

[[ensures]]
id = "classes"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite(ule(input.src[i], bv8(0x7f)), bv8(1), ite(ule(input.src[i], bv8(0xbf)), bv8(2), ite(ule(input.src[i], bv8(0xc1)), bv8(0), ite(ule(input.src[i], bv8(0xdf)), bv8(3), ite(ule(input.src[i], bv8(0xef)), bv8(4), ite(ule(input.src[i], bv8(0xf4)), bv8(5), bv8(0))))))))"

[[ensures]]
id = "msb_mask"
expr = "(forall i in bv64(0)..bv64(16): ((lshr(result.high_mask, i) & bv64(1)) == bv64(1)) == ((input.src[i] & bv8(0x80)) != bv8(0))) and ult(result.high_mask, bv64(65536))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.simd.utf8_classify16@sysv"
contract = "x86.simd.utf8_classify16"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(src)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[results]
high_mask = "rax"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.simd.utf8_classify16.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "utf8_classify.bin"

[generate]
seed = "20261215-utf8-classify"
random_cases = 128

[generate.vars.src]
len = "bv64(16)"
values = [
    "007f80bfc0c1c2dfe0eff0f4f5f6feff",
    "48656c6c6f2c20e4b896e7958cf09f98",
]

[generate.vars.dst]
len = "bv64(16)"

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("simd_utf8_classify16", &utf8_suite);
        let _ = std::fs::remove_dir_all(&utf8_dir);
    }

    #[test]
    fn psadbw_saturating_byte_arith_and_pabsb() {
        // 1. PSADBW (reg-reg, reg-mem, and self-aliasing, verifying upper bits [63:16] & [127:80] zeroed)
        let sad_dir = tempdir("psadbw");
        let sad_suite = write_project(
            &sad_dir,
            "psadbw.bin",
            PSADBW_ALL,
            r#"schema = "mukoz.contract/1"
id = "x86.sse2.psadbw"
boundary = "routine"
modifies = ["dst"]

[inputs]
a = { type = "bytes", max_len = 16 }
b = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 48 }

[[requires]]
id = "sizes"
expr = "len(input.a) == bv64(16) and len(input.b) == bv64(16) and len(before.dst) == bv64(48)"

[[ensures]]
id = "reg_reg"
expr = "u64le(after.dst, bv64(0)) == (fold s = bv64(0) for i in bv64(0)..bv64(8): s + ite(ugt(input.a[i], input.b[i]), zext(input.a[i] - input.b[i], 64), zext(input.b[i] - input.a[i], 64))) and u64le(after.dst, bv64(8)) == (fold s = bv64(0) for i in bv64(8)..bv64(16): s + ite(ugt(input.a[i], input.b[i]), zext(input.a[i] - input.b[i], 64), zext(input.b[i] - input.a[i], 64)))"

[[ensures]]
id = "reg_mem"
expr = "u64le(after.dst, bv64(16)) == u64le(after.dst, bv64(0)) and u64le(after.dst, bv64(24)) == u64le(after.dst, bv64(8))"

[[ensures]]
id = "self_alias_zero"
expr = "u64le(after.dst, bv64(32)) == bv64(0) and u64le(after.dst, bv64(40)) == bv64(0)"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.sse2.psadbw@sysv"
contract = "x86.sse2.psadbw"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(a)"
rdx = "addr(b)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.sse2.psadbw.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "psadbw.bin"

[generate]
seed = "20261215-psadbw"
random_cases = 128

[generate.vars.a]
len = "bv64(16)"
values = [
    "0000000000000000ffffffffffffffff",
    "007f80ff007f80ff807fff00807fff00",
    "ffffffffffffffffffffffffffffffff",
]

[generate.vars.b]
len = "bv64(16)"
values = [
    "ffffffffffffffff0000000000000000",
    "ff807f00ff807f0000ff7f8000ff7f80",
    "00000000000000000000000000000000",
]

[generate.vars.dst]
len = "bv64(48)"
values = ["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("psadbw", &sad_suite);
        let _ = std::fs::remove_dir_all(&sad_dir);

        // 2. PADDUSB & PSUBUSB (reg-reg and reg-mem)
        let us_dir = tempdir("paddusb_psubusb");
        let us_suite = write_project(
            &us_dir,
            "usat.bin",
            PADDUSB_PSUBUSB,
            r#"schema = "mukoz.contract/1"
id = "x86.sse2.usat8"
boundary = "routine"
modifies = ["dst"]

[inputs]
a = { type = "bytes", max_len = 16 }
b = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 64 }

[[requires]]
id = "sizes"
expr = "len(input.a) == bv64(16) and len(input.b) == bv64(16) and len(before.dst) == bv64(64)"

[[ensures]]
id = "paddusb_reg_and_mem"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite(ugt(zext(input.a[i], 16) + zext(input.b[i], 16), bv16(255)), bv8(255), input.a[i] + input.b[i]) and after.dst[bv64(16) + i] == after.dst[i])"

[[ensures]]
id = "psubusb_reg_and_mem"
expr = "(forall i in bv64(0)..bv64(16): after.dst[bv64(32) + i] == ite(ugt(input.a[i], input.b[i]), input.a[i] - input.b[i], bv8(0)) and after.dst[bv64(48) + i] == after.dst[bv64(32) + i])"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.sse2.usat8@sysv"
contract = "x86.sse2.usat8"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(a)"
rdx = "addr(b)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.sse2.usat8.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "usat.bin"

[generate]
seed = "20261215-usat8"
random_cases = 128

[generate.vars.a]
len = "bv64(16)"
values = [
    "00017f80feff007f80ff01fe7e8100ff",
    "ffffffffffffffff0000000000000000",
]

[generate.vars.b]
len = "bv64(16)"
values = [
    "000180800102ff807fff0202817fff00",
    "0101010101010101ffffffffffffffff",
]

[generate.vars.dst]
len = "bv64(64)"

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("paddusb_psubusb", &us_suite);
        let _ = std::fs::remove_dir_all(&us_dir);

        // 3. PADDSB & PSUBSB (reg-reg and reg-mem)
        let ss_dir = tempdir("paddsb_psubsb");
        let ss_suite = write_project(
            &ss_dir,
            "ssat.bin",
            PADDSB_PSUBSB,
            r#"schema = "mukoz.contract/1"
id = "x86.sse2.ssat8"
boundary = "routine"
modifies = ["dst"]

[inputs]
a = { type = "bytes", max_len = 16 }
b = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 64 }

[[requires]]
id = "sizes"
expr = "len(input.a) == bv64(16) and len(input.b) == bv64(16) and len(before.dst) == bv64(64)"

[[ensures]]
id = "paddsb_reg_and_mem"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite(slt(sext(input.a[i], 16) + sext(input.b[i], 16), bv16(-128)), bv8(0x80), ite(sgt(sext(input.a[i], 16) + sext(input.b[i], 16), bv16(127)), bv8(0x7f), input.a[i] + input.b[i])) and after.dst[bv64(16) + i] == after.dst[i])"

[[ensures]]
id = "psubsb_reg_and_mem"
expr = "(forall i in bv64(0)..bv64(16): after.dst[bv64(32) + i] == ite(slt(sext(input.a[i], 16) - sext(input.b[i], 16), bv16(-128)), bv8(0x80), ite(sgt(sext(input.a[i], 16) - sext(input.b[i], 16), bv16(127)), bv8(0x7f), input.a[i] - input.b[i])) and after.dst[bv64(48) + i] == after.dst[bv64(32) + i])"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.sse2.ssat8@sysv"
contract = "x86.sse2.ssat8"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(a)"
rdx = "addr(b)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.sse2.ssat8.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "ssat.bin"

[generate]
seed = "20261215-ssat8"
random_cases = 128

[generate.vars.a]
len = "bv64(16)"
values = [
    "007f80ff017e81fe007f80ff7f800001",
    "80808080808080807f7f7f7f7f7f7f7f",
]

[generate.vars.b]
len = "bv64(16)"
values = [
    "8001ff017f02ff8000807f017f8080ff",
    "017fff80017fff80017fff80017fff80",
]

[generate.vars.dst]
len = "bv64(64)"

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("paddsb_psubsb", &ss_suite);
        let _ = std::fs::remove_dir_all(&ss_dir);

        // 4. PABSB (reg-reg, reg-mem, and self-aliasing, including 0x80 -> 0x80)
        let abs_dir = tempdir("pabsb");
        let abs_suite = write_project(
            &abs_dir,
            "pabsb.bin",
            PABSB_ALL,
            r#"schema = "mukoz.contract/1"
id = "x86.ssse3.pabsb"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 48 }

[[requires]]
id = "sizes"
expr = "len(input.src) == bv64(16) and len(before.dst) == bv64(48)"

[[ensures]]
id = "abs_all_forms"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite(slt(input.src[i], bv8(0)), bv8(0) - input.src[i], input.src[i]) and after.dst[bv64(16) + i] == after.dst[i] and after.dst[bv64(32) + i] == after.dst[i])"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.ssse3.pabsb@sysv"
contract = "x86.ssse3.pabsb"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(src)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.ssse3.pabsb.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "pabsb.bin"

[generate]
seed = "20261215-pabsb"
random_cases = 128

[generate.vars.src]
len = "bv64(16)"
values = [
    "00017e7f8081feff007f80ff817e02fd",
    "8080808080808080ffffffffffffffff",
]

[generate.vars.dst]
len = "bv64(48)"

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("pabsb", &abs_suite);
        let _ = std::fs::remove_dir_all(&abs_dir);
    }

    #[test]
    fn palignr_pblendvb_ptest_and_crc32() {
        // 1. PALIGNR across imm8 = 0, 5, 8, 13, 21, 33 (reg-reg and reg-mem)
        let align_dir = tempdir("palignr");
        let align_suite = write_project(
            &align_dir,
            "palignr.bin",
            PALIGNR_ALL,
            r#"schema = "mukoz.contract/1"
id = "x86.ssse3.palignr"
boundary = "routine"
modifies = ["dst"]

[inputs]
a = { type = "bytes", max_len = 16 }
b = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 96 }

[[requires]]
id = "sizes"
expr = "len(input.a) == bv64(16) and len(input.b) == bv64(16) and len(before.dst) == bv64(96)"

[[ensures]]
id = "shifts"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == concat(input.b, input.a)[i] and after.dst[bv64(16) + i] == concat(input.b, input.a)[i + bv64(5)] and after.dst[bv64(32) + i] == concat(input.b, input.a)[i + bv64(8)] and after.dst[bv64(48) + i] == concat(input.b, input.a)[i + bv64(13)] and after.dst[bv64(64) + i] == ite(ult(i + bv64(21), bv64(32)), concat(input.b, input.a)[i + bv64(21)], bv8(0)) and after.dst[bv64(80) + i] == bv8(0))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.ssse3.palignr@sysv"
contract = "x86.ssse3.palignr"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(a)"
rdx = "addr(b)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.ssse3.palignr.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "palignr.bin"

[generate]
seed = "20261215-palignr"
random_cases = 64

[generate.vars.a]
len = "bv64(16)"
values = ["101112131415161718191a1b1c1d1e1f"]

[generate.vars.b]
len = "bv64(16)"
values = ["000102030405060708090a0b0c0d0e0f"]

[generate.vars.dst]
len = "bv64(96)"
values = ["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("palignr", &align_suite);
        let _ = std::fs::remove_dir_all(&align_dir);

        // 2. PBLENDVB (reg-reg, reg-mem, and XMM0 destination aliasing)
        let blend_dir = tempdir("pblendvb");
        let blend_suite = write_project(
            &blend_dir,
            "pblendvb.bin",
            PBLENDVB_ALL,
            r#"schema = "mukoz.contract/1"
id = "x86.sse41.pblendvb"
boundary = "routine"
modifies = ["dst"]

[inputs]
d = { type = "bytes", max_len = 16 }
s = { type = "bytes", max_len = 16 }
m = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 48 }

[[requires]]
id = "sizes"
expr = "len(input.d) == bv64(16) and len(input.s) == bv64(16) and len(input.m) == bv64(16) and len(before.dst) == bv64(48)"

[[ensures]]
id = "blended"
expr = "(forall i in bv64(0)..bv64(16): after.dst[i] == ite((input.m[i] & bv8(0x80)) != bv8(0), input.s[i], input.d[i]) and after.dst[bv64(16) + i] == after.dst[i] and after.dst[bv64(32) + i] == ite((input.m[i] & bv8(0x80)) != bv8(0), input.s[i], input.m[i]))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.sse41.pblendvb@sysv"
contract = "x86.sse41.pblendvb"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(d)"
rdx = "addr(s)"
rcx = "addr(m)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.d]
size = "len(input.d)"
init = "input.d"
access = "r"

[regions.s]
size = "len(input.s)"
init = "input.s"
access = "r"

[regions.m]
size = "len(input.m)"
init = "input.m"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.sse41.pblendvb.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "pblendvb.bin"

[generate]
seed = "20261215-pblendvb"
random_cases = 64

[generate.vars.d]
len = "bv64(16)"
values = ["00112233445566778899aabbccddeeff"]

[generate.vars.s]
len = "bv64(16)"
values = ["ffeeddccbbaa99887766554433221100"]

[generate.vars.m]
len = "bv64(16)"
values = [
    "00017f8081feff40c07e8200ff7f8001",
    "0000000000000000ffffffffffffffff",
]

[generate.vars.dst]
len = "bv64(48)"

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("pblendvb", &blend_suite);
        let _ = std::fs::remove_dir_all(&blend_dir);

        // 3. PTEST (reg-reg and reg-mem, verifying ZF, CF, and clearing of OF/SF/AF/PF)
        let ptest_dir = tempdir("ptest");
        let ptest_suite = write_project(
            &ptest_dir,
            "ptest.bin",
            PTEST_ALL,
            r#"schema = "mukoz.contract/1"
id = "x86.sse41.ptest"
boundary = "routine"

[inputs]
a = { type = "bytes", max_len = 16 }
b = { type = "bytes", max_len = 16 }

[results]
flags_pair = "bv64"

[[requires]]
id = "sizes"
expr = "len(input.a) == bv64(16) and len(input.b) == bv64(16)"

[[ensures]]
id = "zf_cf_and_cleared_of_sf_af_pf"
expr = "result.flags_pair == ((shl(ite(((u64le(input.b, bv64(0)) & u64le(input.a, bv64(0))) | (u64le(input.b, bv64(8)) & u64le(input.a, bv64(8)))) == bv64(0), bv64(0x40), bv64(0)) | ite(((u64le(input.b, bv64(0)) & (~u64le(input.a, bv64(0)))) | (u64le(input.b, bv64(8)) & (~u64le(input.a, bv64(8))))) == bv64(0), bv64(0x01), bv64(0)), bv64(16))) | (ite(((u64le(input.b, bv64(0)) & u64le(input.a, bv64(0))) | (u64le(input.b, bv64(8)) & u64le(input.a, bv64(8)))) == bv64(0), bv64(0x40), bv64(0)) | ite(((u64le(input.b, bv64(0)) & (~u64le(input.a, bv64(0)))) | (u64le(input.b, bv64(8)) & (~u64le(input.a, bv64(8))))) == bv64(0), bv64(0x01), bv64(0))))"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.sse41.ptest@sysv"
contract = "x86.sse41.ptest"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(a)"
rsi = "addr(b)"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[results]
flags_pair = "rax"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.sse41.ptest.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "ptest.bin"

[generate]
seed = "20261215-ptest"
random_cases = 128

[generate.vars.a]
len = "bv64(16)"
values = [
    "00000000000000000000000000000000",
    "ffffffffffffffffffffffffffffffff",
    "00000000000000000000000000000080",
    "0f0f0f0f0f0f0f0ff0f0f0f0f0f0f0f0",
]

[generate.vars.b]
len = "bv64(16)"
values = [
    "00000000000000000000000000000000",
    "ffffffffffffffffffffffffffffffff",
    "00000000000000000000000000000080",
    "01010101010101011010101010101010",
    "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f",
]

[limits]
instructions_per_case = 1000
"#,
        );
        assert_enterprise_accepted("ptest", &ptest_suite);
        let _ = std::fs::remove_dir_all(&ptest_dir);

        // 4. CRC32 (rm8, rm16, rm32, Reg64+rm8 upper32 zeroing, Reg64+rm64 dirty upper32)
        let crc_dir = tempdir("crc32");
        let crc_suite = write_project(
            &crc_dir,
            "crc32.bin",
            CRC32_ALL,
            r#"schema = "mukoz.contract/1"
id = "x86.sse42.crc32"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 24 }

[results]
crc16b = "bv64"

[[requires]]
id = "sizes"
expr = "len(input.src) == bv64(16) and len(before.dst) == bv64(24)"

[[ensures]]
id = "crc_u8"
expr = "u32le(after.dst, bv64(0)) == (fold c = bv32(0xffffffff) for b in bv64(0)..bv64(8): lshr(c, bv32(1)) ^ ite(((c ^ extract(lshr(zext(input.src[bv64(0)], 64), b), 31, 0)) & bv32(1)) != bv32(0), bv32(0x82f63b78), bv32(0)))"

[[ensures]]
id = "crc_u16"
expr = "u32le(after.dst, bv64(4)) == (fold c = bv32(0xffffffff) for b in bv64(0)..bv64(16): lshr(c, bv32(1)) ^ ite(((c ^ extract(lshr(zext(u16le(input.src, bv64(0)), 64), b), 31, 0)) & bv32(1)) != bv32(0), bv32(0x82f63b78), bv32(0)))"

[[ensures]]
id = "crc_u32"
expr = "u32le(after.dst, bv64(8)) == (fold c = bv32(0xffffffff) for b in bv64(0)..bv64(32): lshr(c, bv32(1)) ^ ite(((c ^ extract(lshr(zext(u32le(input.src, bv64(0)), 64), b), 31, 0)) & bv32(1)) != bv32(0), bv32(0x82f63b78), bv32(0)))"

[[ensures]]
id = "crc_r64_u8_upper_zero"
expr = "u32le(after.dst, bv64(12)) == bv32(0)"

[[ensures]]
id = "crc_r64_u64_and_full16"
expr = "u64le(after.dst, bv64(16)) == zext((fold c = bv32(0xffffffff) for b in bv64(0)..bv64(64): lshr(c, bv32(1)) ^ ite(((c ^ extract(lshr(u64le(input.src, bv64(0)), b), 31, 0)) & bv32(1)) != bv32(0), bv32(0x82f63b78), bv32(0))), 64) and result.crc16b == zext((fold c = bv32(0xffffffff) for k in bv64(0)..bv64(128): lshr(c, bv32(1)) ^ ite(((c ^ extract(lshr(zext(input.src[lshr(k, bv64(3))], 64), k & bv64(7)), 31, 0)) & bv32(1)) != bv32(0), bv32(0x82f63b78), bv32(0))) ^ bv32(0xffffffff), 64)"

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            r#"schema = "mukoz.binding/1"
id = "x86.sse42.crc32@sysv"
contract = "x86.sse42.crc32"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(dst)"
rsi = "addr(src)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[results]
crc16b = "rax"

[completion]
kind = "return_to_sentinel"
"#,
            r#"schema = "mukoz.suite/1"
id = "x86.sse42.crc32.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "crc32.bin"

[generate]
seed = "20261215-crc32"
random_cases = 128

[generate.vars.src]
len = "bv64(16)"
values = [
    "31323334353637383900000000000000",
    "00000000000000000000000000000000",
    "ffffffffffffffffffffffffffffffff",
    "007f80ff01fe7e81123456789abcdef0",
]

[generate.vars.dst]
len = "bv64(24)"
values = ["ffffffffffffffffffffffffffffffffffffffffffffffff"]

[limits]
instructions_per_case = 2000
"#,
        );
        assert_enterprise_accepted("crc32", &crc_suite);
        let _ = std::fs::remove_dir_all(&crc_dir);
    }

    #[test]
    fn corner_case_reference_vectors_match_rust_and_hardware() {
        // Independently compute expected outputs in Rust (and cross-check against x86_64 hardware
        // intrinsics when running on an x86_64 host) for every corner byte {0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff}.
        let a: [u8; 16] = [
            0x00, 0x7f, 0x80, 0xff, 0x01, 0x7e, 0x81, 0xfe, 0x00, 0x7f, 0x80, 0xff, 0x7f, 0x80,
            0x00, 0xff,
        ];
        let b: [u8; 16] = [
            0x00, 0x01, 0x80, 0x01, 0xff, 0x7f, 0xff, 0x80, 0xff, 0x80, 0x7f, 0xff, 0x7f, 0x01,
            0x80, 0x7f,
        ];
        let ctl: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x80, 0xff, 0x7f, 0x72, 0x0f, 0x0e, 0x81, 0x13, 0x22, 0x31,
            0x40, 0xfe,
        ];

        let mut exp_pshufb = [0u8; 16];
        let mut exp_paddusb = [0u8; 16];
        let mut exp_psubusb = [0u8; 16];
        let mut exp_paddsb = [0u8; 16];
        let mut exp_psubsb = [0u8; 16];
        let mut exp_pabsb = [0u8; 16];
        for i in 0..16 {
            exp_pshufb[i] = if ctl[i] & 0x80 != 0 {
                0
            } else {
                a[(ctl[i] & 0x0f) as usize]
            };
            exp_paddusb[i] = a[i].saturating_add(b[i]);
            exp_psubusb[i] = a[i].saturating_sub(b[i]);
            exp_paddsb[i] = (a[i] as i8).saturating_add(b[i] as i8) as u8;
            exp_psubsb[i] = (a[i] as i8).saturating_sub(b[i] as i8) as u8;
            exp_pabsb[i] = (a[i] as i8).wrapping_abs() as u8;
        }
        let sad_lo: u64 = (0..8).map(|i| a[i].abs_diff(b[i]) as u64).sum();
        let sad_hi: u64 = (8..16).map(|i| a[i].abs_diff(b[i]) as u64).sum();
        let mut exp_psadbw = [0u8; 16];
        exp_psadbw[0..8].copy_from_slice(&sad_lo.to_le_bytes());
        exp_psadbw[8..16].copy_from_slice(&sad_hi.to_le_bytes());

        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("ssse3") {
            use std::arch::x86_64::*;
            unsafe {
                let va = _mm_loadu_si128(a.as_ptr() as *const __m128i);
                let vb = _mm_loadu_si128(b.as_ptr() as *const __m128i);
                let vc = _mm_loadu_si128(ctl.as_ptr() as *const __m128i);
                let store = |v: __m128i| -> [u8; 16] {
                    let mut out = [0u8; 16];
                    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, v);
                    out
                };
                assert_eq!(store(_mm_shuffle_epi8(va, vc)), exp_pshufb);
                assert_eq!(store(_mm_adds_epu8(va, vb)), exp_paddusb);
                assert_eq!(store(_mm_subs_epu8(va, vb)), exp_psubusb);
                assert_eq!(store(_mm_adds_epi8(va, vb)), exp_paddsb);
                assert_eq!(store(_mm_subs_epi8(va, vb)), exp_psubsb);
                assert_eq!(store(_mm_abs_epi8(va)), exp_pabsb);
                assert_eq!(store(_mm_sad_epu8(va, vb)), exp_psadbw);
            }
        }

        // Combined single-routine vector check pinning exact concrete hex outputs against Mukoz's emulator:
        // rdi = out(96), rsi = a(16), rdx = b(16), rcx = ctl(16)
        // out[0..16]  = pshufb(a, ctl)
        // out[16..32] = paddusb(a, b)
        // out[32..48] = psubusb(a, b)
        // out[48..64] = paddsb(a, b)
        // out[64..80] = psubsb(a, b)
        // out[80..96] = pabsb(a) ^ psadbw(a, b)
        let mut exp_xor_abs_sad = [0u8; 16];
        for i in 0..16 {
            exp_xor_abs_sad[i] = exp_pabsb[i] ^ exp_psadbw[i];
        }
        let mut expected_96 = Vec::with_capacity(96);
        expected_96.extend_from_slice(&exp_pshufb);
        expected_96.extend_from_slice(&exp_paddusb);
        expected_96.extend_from_slice(&exp_psubusb);
        expected_96.extend_from_slice(&exp_paddsb);
        expected_96.extend_from_slice(&exp_psubsb);
        expected_96.extend_from_slice(&exp_xor_abs_sad);

        // Routine executing all 7 ops and writing 96 bytes to [rdi]:
        // movdqu xmm0, [rsi]; movdqu xmm1, [rdx]; movdqu xmm2, [rcx];
        // movdqa xmm3, xmm0; pshufb xmm3, xmm2; movdqu [rdi], xmm3;
        // movdqa xmm3, xmm0; paddusb xmm3, xmm1; movdqu [rdi+16], xmm3;
        // movdqa xmm3, xmm0; psubusb xmm3, xmm1; movdqu [rdi+32], xmm3;
        // movdqa xmm3, xmm0; paddsb xmm3, xmm1; movdqu [rdi+48], xmm3;
        // movdqa xmm3, xmm0; psubsb xmm3, xmm1; movdqu [rdi+64], xmm3;
        // pabsb xmm4, xmm0; movdqa xmm3, xmm0; psadbw xmm3, xmm1; pxor xmm3, xmm4; movdqu [rdi+80], xmm3; ret
        const COMBINED_VECTORS: &[u8] = &[
            0xf3, 0x0f, 0x6f, 0x06, 0xf3, 0x0f, 0x6f, 0x0a, 0xf3, 0x0f, 0x6f, 0x11, 0x66, 0x0f,
            0x6f, 0xd8, 0x66, 0x0f, 0x38, 0x00, 0xda, 0xf3, 0x0f, 0x7f, 0x1f, 0x66, 0x0f, 0x6f,
            0xd8, 0x66, 0x0f, 0xdc, 0xd9, 0xf3, 0x0f, 0x7f, 0x5f, 0x10, 0x66, 0x0f, 0x6f, 0xd8,
            0x66, 0x0f, 0xd8, 0xd9, 0xf3, 0x0f, 0x7f, 0x5f, 0x20, 0x66, 0x0f, 0x6f, 0xd8, 0x66,
            0x0f, 0xec, 0xd9, 0xf3, 0x0f, 0x7f, 0x5f, 0x30, 0x66, 0x0f, 0x6f, 0xd8, 0x66, 0x0f,
            0xe8, 0xd9, 0xf3, 0x0f, 0x7f, 0x5f, 0x40, 0x66, 0x0f, 0x38, 0x1c, 0xe0, 0x66, 0x0f,
            0x6f, 0xd8, 0x66, 0x0f, 0xf6, 0xd9, 0x66, 0x0f, 0xef, 0xdc, 0xf3, 0x0f, 0x7f, 0x5f,
            0x50, 0xc3,
        ];

        let dir = tempdir("vectors");
        let contract = format!(
            r#"schema = "mukoz.contract/1"
id = "x86.simd.corner_vectors"
boundary = "routine"
modifies = ["out"]

[inputs]
a = {{ type = "bytes", max_len = 16 }}
b = {{ type = "bytes", max_len = 16 }}
ctl = {{ type = "bytes", max_len = 16 }}

[state]
out = {{ type = "bytes", max_len = 96 }}

[[requires]]
id = "pinned_inputs"
expr = "input.a == hex\"{}\" and input.b == hex\"{}\" and input.ctl == hex\"{}\" and len(before.out) == bv64(96)"

[[ensures]]
id = "exact_bytes"
expr = "after.out == hex\"{}\""

[effects]
allow = []

[termination]
kind = "must_return"
"#,
            hex(&a),
            hex(&b),
            hex(&ctl),
            hex(&expected_96),
        );
        let suite = write_project(
            &dir,
            "combined.bin",
            COMBINED_VECTORS,
            &contract,
            r#"schema = "mukoz.binding/1"
id = "x86.simd.corner_vectors@sysv"
contract = "x86.simd.corner_vectors"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "addr(out)"
rsi = "addr(a)"
rdx = "addr(b)"
rcx = "addr(ctl)"

[regions.out]
size = "len(before.out)"
init = "before.out"
access = "rw"
observe_as = "after.out"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[regions.ctl]
size = "len(input.ctl)"
init = "input.ctl"
access = "r"

[completion]
kind = "return_to_sentinel"
"#,
            &format!(
                r#"schema = "mukoz.suite/1"
id = "x86.simd.corner_vectors.suite"
contract = "contract.toml"
binding = "binding.toml"

[artifact]
path = "combined.bin"

[generate]
random_cases = 0

[generate.vars.a]
len = "bv64(16)"
values = ["{}"]

[generate.vars.b]
len = "bv64(16)"
values = ["{}"]

[generate.vars.ctl]
len = "bv64(16)"
values = ["{}"]

[generate.vars.out]
len = "bv64(96)"
values = ["{}"]

[limits]
instructions_per_case = 1000
min_admitted_cases = 1
"#,
                hex(&a),
                hex(&b),
                hex(&ctl),
                "00".repeat(96),
            ),
        );
        assert_enterprise_accepted("corner_vectors", &suite);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
