//! ⑨ AArch64 instruction-subset / closed-control-flow policy (docs/13-design-review.md B4). Owned by WS3.
//! It gives no memory isolation: loads and stores may address any memory the executor maps.
//!
//! The policy is a fail-closed allowlist. Every 4-byte word must match exactly one row of the profile's
//! table (a word that matches no row is denied). A row names the 5-bit fields that write a general-purpose
//! register, and none of them may name x18 (platform register) or x30 (link register). Since no row writes
//! x30 (BL, BLR and the PAC hints are not in the table), `RET` always returns to the caller: the code is a
//! leaf routine. Direct branch targets must lie inside the code, and the last word must be `B` or `RET`,
//! so control never leaves the code except through `RET`.

use anyhow::{Result, bail};
use serde_json::json;
use std::path::Path;

/// The profile used when `--profile` is not given.
pub const DEFAULT_PROFILE: &str = "aarch64-leaf-v1";
/// `aarch64-leaf-v1` without NOP and BTI (② NOP-free code).
const NOPAD_PROFILE: &str = "aarch64-leaf-nopad-v1";
/// `aarch64-leaf-nopad-v1` plus the Apple AMX words that `mukoz-emu-icicle` models (exp6/PHASE6_DESIGN.md §6.3).
const AMX_PROFILE: &str = "aarch64-apple-amx-leaf-v1";
const SCOPE: &str = "instruction-subset and closed-control-flow policy; it gives no memory isolation, and faults (memory accesses, undefined instructions) are not prevented";

#[derive(Clone, Copy, PartialEq)]
enum Branch {
    None,
    /// B: imm26 at [25:0].
    Imm26,
    /// B.cond, CBZ, CBNZ: imm19 at [23:5].
    Imm19,
    /// TBZ, TBNZ: imm14 at [18:5].
    Imm14,
    /// RET (x30).
    Ret,
}

impl Branch {
    fn name(self) -> Option<&'static str> {
        match self {
            Branch::None => None,
            Branch::Imm26 => Some("imm26"),
            Branch::Imm19 => Some("imm19"),
            Branch::Imm14 => Some("imm14"),
            Branch::Ret => Some("ret"),
        }
    }
    /// Byte displacement of a direct branch.
    fn displacement(self, w: u32) -> Option<i64> {
        let field = |lo: u32, bits: u32| (((w >> lo) & ((1 << bits) - 1)) as i64) << (64 - bits) >> (64 - bits) << 2;
        match self {
            Branch::Imm26 => Some(field(0, 26)),
            Branch::Imm19 => Some(field(5, 19)),
            Branch::Imm14 => Some(field(5, 14)),
            Branch::None | Branch::Ret => None,
        }
    }
}

/// One allowlist row: `word & mask == value`. `gpr_dst` holds the low bit of every 5-bit field that names a
/// general-purpose register the instruction writes (writeback bases included). `pad` rows (NOP, BTI) are
/// left out of the nopad profile.
struct Row {
    class: &'static str,
    mask: u32,
    value: u32,
    gpr_dst: &'static [u32],
    branch: Branch,
    pad: bool,
}

const fn r(class: &'static str, mask: u32, value: u32, gpr_dst: &'static [u32]) -> Row {
    Row { class, mask, value, gpr_dst, branch: Branch::None, pad: false }
}

const fn br(class: &'static str, mask: u32, value: u32, branch: Branch) -> Row {
    Row { class, mask, value, gpr_dst: &[], branch, pad: false }
}

const fn pad(class: &'static str, mask: u32, value: u32) -> Row {
    Row { class, mask, value, gpr_dst: &[], branch: Branch::None, pad: true }
}

const D: &[u32] = &[0];
const NONE: &[u32] = &[];

/// The aarch64-leaf-v1 table. Rows do not overlap. SVC/HVC/SMC/BRK/HLT/DCPS, ERET/DRPS, BR/BLR/BL and every
/// PAC branch, MSR, SYS/SYSL, MRS other than CNTVCT_EL0 and CTR_EL0, the hint space other than NOP and BTI,
/// SVE/SME and implementation-defined encodings match no row. Rows follow the A64 encoding classes; a row
/// may admit encodings its class leaves unallocated (mostly Advanced SIMD and floating point), which raise
/// an undefined-instruction exception when executed. Where a class mixes loads with prefetches (PRFM) or
/// GPR with V-register results, the field is treated as a GPR destination (over-denial, never under-denial).
const TABLE: &[Row] = &[
    // Data processing (immediate).
    r("adr_adrp", 0x1F00_0000, 0x1000_0000, D),
    r("add_sub_imm", 0x1F80_0000, 0x1100_0000, D),
    r("logical_imm.w", 0x9FC0_0000, 0x1200_0000, D),
    r("logical_imm.x", 0x9F80_0000, 0x9200_0000, D),
    r("movn.w", 0xFFC0_0000, 0x1280_0000, D),
    r("movn.x", 0xFF80_0000, 0x9280_0000, D),
    r("movz_movk.w", 0xDFC0_0000, 0x5280_0000, D),
    r("movz_movk.x", 0xDF80_0000, 0xD280_0000, D),
    r("sbfm_bfm.w", 0xDFE0_8000, 0x1300_0000, D),
    r("ubfm.w", 0xFFE0_8000, 0x5300_0000, D),
    r("sbfm_bfm.x", 0xDFC0_0000, 0x9340_0000, D),
    r("ubfm.x", 0xFFC0_0000, 0xD340_0000, D),
    r("extr.w", 0xFFE0_8000, 0x1380_0000, D),
    r("extr.x", 0xFFE0_0000, 0x93C0_0000, D),
    // Branches and system.
    br("b", 0xFC00_0000, 0x1400_0000, Branch::Imm26),
    br("b.cond", 0xFF00_0010, 0x5400_0000, Branch::Imm19),
    br("cbz_cbnz", 0x7E00_0000, 0x3400_0000, Branch::Imm19),
    br("tbz_tbnz", 0x7E00_0000, 0x3600_0000, Branch::Imm14),
    br("ret", 0xFFFF_FFFF, 0xD65F_03C0, Branch::Ret),
    pad("nop", 0xFFFF_FFFF, 0xD503_201F),
    pad("bti", 0xFFFF_FF3F, 0xD503_241F),
    r("clrex", 0xFFFF_F0FF, 0xD503_305F, NONE),
    r("dsb", 0xFFFF_F0FF, 0xD503_309F, NONE),
    r("dmb", 0xFFFF_F0FF, 0xD503_30BF, NONE),
    r("isb", 0xFFFF_F0FF, 0xD503_30DF, NONE),
    r("mrs.cntvct_el0", 0xFFFF_FFE0, 0xD53B_E040, D),
    r("mrs.ctr_el0", 0xFFFF_FFE0, 0xD53B_0020, D),
    // Loads and stores. Rt of a load and every writeback base are destinations.
    r("store_exclusive", 0x3FE0_0000, 0x0800_0000, &[16]),
    r("load_exclusive", 0x3FE0_0000, 0x0840_0000, D),
    r("store_exclusive_pair", 0xBFE0_0000, 0x8820_0000, &[16]),
    r("load_exclusive_pair", 0xBFE0_0000, 0x8860_0000, &[0, 10]),
    r("store_release", 0x3FE0_0000, 0x0880_0000, NONE),
    r("load_acquire", 0x3FE0_0000, 0x08C0_0000, D),
    r("cas", 0x3FA0_7C00, 0x08A0_7C00, &[16]),
    r("load_literal", 0x3F00_0000, 0x1800_0000, D),
    r("load_literal.simd", 0xBF00_0000, 0x1C00_0000, NONE),
    r("load_literal.simd_q", 0xFF00_0000, 0x9C00_0000, NONE),
    r("store_pair", 0x7EC0_0000, 0x2800_0000, NONE),
    r("load_pair", 0x7EC0_0000, 0x2840_0000, &[0, 10]),
    r("store_pair.writeback", 0x7EC0_0000, 0x2880_0000, &[5]),
    r("load_pair.writeback", 0x7EC0_0000, 0x28C0_0000, &[0, 10, 5]),
    r("ldst_pair.simd", 0xBE80_0000, 0x2C00_0000, NONE),
    r("ldst_pair.simd.writeback", 0xBE80_0000, 0x2C80_0000, &[5]),
    r("ldst_pair.simd_q", 0xFE80_0000, 0xAC00_0000, NONE),
    r("ldst_pair.simd_q.writeback", 0xFE80_0000, 0xAC80_0000, &[5]),
    r("store_uimm", 0x3FC0_0000, 0x3900_0000, NONE),
    r("load_uimm", 0x3FC0_0000, 0x3940_0000, D),
    r("load_signed_x_or_prfm_uimm", 0x3FC0_0000, 0x3980_0000, D),
    r("load_signed_w_uimm", 0xBFC0_0000, 0x39C0_0000, D),
    r("store_imm9", 0x3FE0_0400, 0x3800_0000, NONE),
    r("load_imm9", 0x3FE0_0400, 0x3840_0000, D),
    r("load_signed_x_or_prfum_imm9", 0x3FE0_0400, 0x3880_0000, D),
    r("load_signed_w_imm9", 0xBFE0_0400, 0x38C0_0000, D),
    r("store_imm9.writeback", 0x3FE0_0400, 0x3800_0400, &[5]),
    r("load_imm9.writeback", 0x3FE0_0400, 0x3840_0400, &[0, 5]),
    r("load_signed_x_imm9.writeback", 0x3FE0_0400, 0x3880_0400, &[0, 5]),
    r("load_signed_w_imm9.writeback", 0xBFE0_0400, 0x38C0_0400, &[0, 5]),
    r("store_regoff", 0x3FE0_4C00, 0x3820_4800, NONE),
    r("load_regoff", 0x3FE0_4C00, 0x3860_4800, D),
    r("load_signed_x_or_prfm_regoff", 0x3FE0_4C00, 0x38A0_4800, D),
    r("load_signed_w_regoff", 0xBFE0_4C00, 0x38E0_4800, D),
    r("atomic_ld_op", 0x3F20_8C00, 0x3820_0000, D),
    r("swp", 0x3F20_FC00, 0x3820_8000, D),
    r("ldapr", 0x3FFF_FC00, 0x38BF_C000, D),
    r("ldst_uimm.simd", 0x3F00_0000, 0x3D00_0000, NONE),
    r("ldst_imm9.simd", 0x3F20_0C00, 0x3C00_0000, NONE),
    r("ldst_imm9.simd.writeback", 0x3F20_0400, 0x3C00_0400, &[5]),
    r("ldst_regoff.simd", 0x3F20_4C00, 0x3C20_4800, NONE),
    r("ldst_multiple.simd", 0xBFBF_0000, 0x0C00_0000, NONE),
    r("ldst_multiple.simd.post", 0xBFA0_0000, 0x0C80_0000, &[5]),
    r("ldst_single.simd", 0xBF9F_0000, 0x0D00_0000, NONE),
    r("ldst_single.simd.post", 0xBF80_0000, 0x0D80_0000, &[5]),
    // Data processing (register).
    r("logical_shifted.w", 0x9F00_8000, 0x0A00_0000, D),
    r("logical_shifted.x", 0x9F00_0000, 0x8A00_0000, D),
    r("add_sub_shifted.w", 0x9FA0_8000, 0x0B00_0000, D),
    r("add_sub_shifted_asr.w", 0x9FE0_8000, 0x0B80_0000, D),
    r("add_sub_shifted.x", 0x9FA0_0000, 0x8B00_0000, D),
    r("add_sub_shifted_asr.x", 0x9FE0_0000, 0x8B80_0000, D),
    r("add_sub_extended", 0x1FE0_1000, 0x0B20_0000, D),
    r("add_sub_extended_shift4", 0x1FE0_1C00, 0x0B20_1000, D),
    r("adc_sbc", 0x1FE0_FC00, 0x1A00_0000, D),
    r("ccmp_ccmn", 0x3FE0_0410, 0x3A40_0000, NONE),
    r("csel", 0x3FE0_0800, 0x1A80_0000, D),
    r("udiv_sdiv", 0x7FE0_F800, 0x1AC0_0800, D),
    r("variable_shift", 0x7FE0_F000, 0x1AC0_2000, D),
    r("crc32_bh", 0xFFE0_E800, 0x1AC0_4000, D),
    r("crc32_w", 0xFFE0_EC00, 0x1AC0_4800, D),
    r("crc32_x", 0xFFE0_EC00, 0x9AC0_4C00, D),
    r("rbit_rev_clz_cls", 0x7FFF_E000, 0x5AC0_0000, D),
    r("madd_msub", 0x7FE0_0000, 0x1B00_0000, D),
    r("smaddl_umaddl", 0xFF60_0000, 0x9B20_0000, D),
    r("smulh_umulh", 0xFF60_8000, 0x9B40_0000, D),
    // Advanced SIMD and floating point. V-register destinations are not general-purpose registers.
    r("simd.vector_imm_shift_indexed", 0x9F00_0000, 0x0F00_0000, NONE),
    r("simd.vector_three_misc_across", 0x9F20_0000, 0x0E20_0000, NONE),
    r("simd.vector_fp16_permute", 0x9F60_0000, 0x0E40_0000, NONE),
    r("simd.vector_permute_extract", 0x9FE0_0000, 0x0E80_0000, NONE),
    r("simd.vector_permute_extract_table", 0x9FE0_0400, 0x0E00_0000, NONE),
    r("simd.dup_ins_general", 0xBFE0_E400, 0x0E00_0400, NONE),
    r("simd.umov_smov", 0xBFE0_EC00, 0x0E00_2C00, D),
    r("simd.ins_element", 0xFFE0_8400, 0x6E00_0400, NONE),
    r("simd.scalar", 0xDE00_0000, 0x5E00_0000, NONE),
    r("fp.three_source", 0xFF00_0000, 0x1F00_0000, NONE),
    r("fp.fcvtz_fixed_to_gpr", 0x7F3E_0000, 0x1E18_0000, D),
    r("fp.cvtf_fixed_from_gpr", 0x7F3E_0000, 0x1E02_0000, NONE),
    r("fp.fcvt_npmz_to_gpr", 0x7F26_FC00, 0x1E20_0000, D),
    r("fp.cvtf_from_gpr", 0x7F26_FC00, 0x1E22_0000, NONE),
    r("fp.fcvta_to_gpr", 0x7F26_FC00, 0x1E24_0000, D),
    r("fp.fmov_to_gpr", 0x7F27_FC00, 0x1E26_0000, D),
    r("fp.fmov_from_gpr", 0x7F27_FC00, 0x1E27_0000, NONE),
    r("fp.ccmp_csel", 0xFF20_0400, 0x1E20_0400, NONE),
    r("fp.two_source", 0xFF20_0C00, 0x1E20_0800, NONE),
    r("fp.imm", 0xFF20_1C00, 0x1E20_1000, NONE),
    r("fp.compare", 0xFF20_3C00, 0x1E20_2000, NONE),
    r("fp.one_source", 0xFF20_7C00, 0x1E20_4000, NONE),
];

/// Apple AMX words (`0x00201000 | op << 5 | Xn`) admitted by the AMX profile: `set`, `clr`, and the load,
/// store, fma32, mac16 and fma16 ops with any operand register. The operand is a value read from `Xn` (no GPR is
/// written); which operand bits a run may use is decided when it runs (the emulator holds on unmodelled ones).
const AMX_TABLE: &[Row] = &[
    r("amx.set", 0xFFFF_FFFF, 0x0020_1220, NONE),
    r("amx.clr", 0xFFFF_FFFF, 0x0020_1221, NONE),
    r("amx.ldx", 0xFFFF_FFE0, 0x0020_1000, NONE),
    r("amx.ldy", 0xFFFF_FFE0, 0x0020_1020, NONE),
    r("amx.stx", 0xFFFF_FFE0, 0x0020_1040, NONE),
    r("amx.sty", 0xFFFF_FFE0, 0x0020_1060, NONE),
    r("amx.ldz", 0xFFFF_FFE0, 0x0020_1080, NONE),
    r("amx.stz", 0xFFFF_FFE0, 0x0020_10A0, NONE),
    r("amx.fma32", 0xFFFF_FFE0, 0x0020_1180, NONE),
    r("amx.mac16", 0xFFFF_FFE0, 0x0020_11C0, NONE),
    r("amx.fma16", 0xFFFF_FFE0, 0x0020_11E0, NONE),
];

fn rows(profile: &str) -> Result<Vec<&'static Row>> {
    match profile {
        DEFAULT_PROFILE => Ok(TABLE.iter().collect()),
        NOPAD_PROFILE => Ok(TABLE.iter().filter(|r| !r.pad).collect()),
        AMX_PROFILE => Ok(TABLE.iter().filter(|r| !r.pad).chain(AMX_TABLE).collect()),
        p => bail!("UNSUPPORTED_FEATURE: SFI profile `{p}` (known: {DEFAULT_PROFILE}, {NOPAD_PROFILE}, {AMX_PROFILE})"),
    }
}

struct Violation {
    offset: usize,
    word: Option<u32>,
    reason: String,
}

/// Every violation of `profile` in `code`, in offset order.
fn violations(code: &[u8], profile: &str) -> Result<Vec<Violation>> {
    let table = rows(profile)?;
    let words: Vec<u32> = code.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let len = words.len() * 4;
    let mut out = Vec::new();
    for (i, &w) in words.iter().enumerate() {
        let offset = i * 4;
        let mut v = |reason: String| out.push(Violation { offset, word: Some(w), reason });
        let Some(row) = table.iter().find(|r| w & r.mask == r.value) else {
            v(format!("not in the {profile} allowlist"));
            continue;
        };
        for &lo in row.gpr_dst {
            match (w >> lo) & 31 {
                18 => v(format!("writes x18 (platform register) through bits [{}:{lo}] ({})", lo + 4, row.class)),
                30 => v(format!("writes x30 (link register) through bits [{}:{lo}] ({})", lo + 4, row.class)),
                _ => {}
            }
        }
        if let Some(d) = row.branch.displacement(w) {
            let target = offset as i64 + d;
            if target < 0 || target >= len as i64 {
                v(format!("{} target {}{:#x} is outside [0, {len:#x})", row.class, if target < 0 { "-" } else { "" }, target.unsigned_abs()));
            }
        }
        if i + 1 == words.len() && !matches!(row.branch, Branch::Imm26 | Branch::Ret) {
            v("the last word must be B or RET (control would run past the end)".to_string());
        }
    }
    if words.is_empty() {
        out.push(Violation { offset: 0, word: None, reason: "no instruction: the last word must be B or RET".to_string() });
    }
    if code.len() % 4 != 0 {
        out.push(Violation { offset: len, word: None, reason: format!("length {} is not a multiple of 4", code.len()) });
    }
    Ok(out)
}

/// The canonical policy object `check` interprets; `sfi export` prints it and its digest.
fn policy(profile: &str) -> Result<serde_json::Value> {
    let table = rows(profile)?;
    let mut p = json!({
        "profile": profile,
        "isa": "aarch64",
        "scope": SCOPE,
        "rows": table.iter().map(|r| json!({
            "class": r.class,
            "mask": format!("0x{:08x}", r.mask),
            "value": format!("0x{:08x}", r.value),
            "gpr_destination_fields": r.gpr_dst.iter().map(|lo| format!("[{}:{lo}]", lo + 4)).collect::<Vec<_>>(),
            "branch": r.branch.name(),
        })).collect::<Vec<_>>(),
        "rules": {
            "word": "4 bytes, little-endian; the length must be a multiple of 4",
            "match": "a word is admitted only if `word & mask == value` for a row; rows do not overlap; a word that matches no row is denied",
            "forbidden_gpr_destinations": ["x18", "x30"],
            "gpr_destination": "a 5-bit gpr_destination_fields value of 18 or 30 (as Xn or Wn) is denied",
            "direct_branch_target": "imm26 at [25:0], imm19 at [23:5], imm14 at [18:5], times 4 (so 4-aligned), added to the word's offset; the target must lie in [0, length)",
            "last_word": "the last word must match a row with branch imm26 (B) or ret (RET x30)",
        },
    });
    if profile == AMX_PROFILE {
        p["rules"]["amx"] = json!("amx.* rows read their operand from Xn and write no general-purpose register; set/clr balance and operand bits are run-time properties (mukoz check), not part of this policy");
    }
    Ok(p)
}

fn policy_digest(policy: &serde_json::Value) -> String {
    crate::spec::sha256_hex(&serde_json::to_vec(policy).expect("policy serializes"))
}

/// Fails with `SFI_VIOLATION: ...` unless every word of `code` is admitted by `profile`. Also used by the
/// Suite `[artifact] sfi_profile` load-time check (②).
pub fn check_bytes(code: &[u8], profile: &str) -> Result<()> {
    match violations(code, profile)?.first() {
        None => Ok(()),
        Some(Violation { offset, word: Some(w), reason }) => bail!("SFI_VIOLATION: offset {offset:#x}, word 0x{w:08x}: {reason}"),
        Some(Violation { offset, word: None, reason }) => bail!("SFI_VIOLATION: offset {offset:#x}: {reason}"),
    }
}

/// `mukoz sfi check` report for in-memory bytes (`path` is `None`) or a file on disk (`Some(path)`).
pub fn check_bytes_report(path: Option<&Path>, code: &[u8], profile: &str) -> Result<serde_json::Value> {
    let found = violations(code, profile)?;
    Ok(json!({
        "path": path.map(|p| p.display().to_string()),
        "allowed": found.is_empty(),
        "profile": profile,
        "policy_digest": policy_digest(&policy(profile)?),
        "sha256": crate::spec::sha256_hex(code),
        "words": code.len() / 4,
        "violations": found.iter().map(|v| json!({
            "offset": format!("{:#x}", v.offset),
            "word": v.word.map(|w| format!("0x{w:08x}")),
            "reason": v.reason,
        })).collect::<Vec<_>>(),
        "scope": SCOPE,
    }))
}

/// `mukoz sfi check`: `data.allowed` is true when every word of the file is admitted by `profile`.
pub fn check_file(path: &Path, profile: &str) -> Result<serde_json::Value> {
    let code = std::fs::read(path)?;
    check_bytes_report(Some(path), &code, profile)
}

/// `mukoz sfi export`: the profile's allowlist table as canonical JSON, with its sha256.
pub fn export(profile: &str) -> Result<serde_json::Value> {
    let p = policy(profile)?;
    Ok(json!({
        "policy_digest": policy_digest(&p),
        "digest_of": "sha256 of the compact JSON serialization of `policy` (keys sorted, no whitespace)",
        "policy": p,
    }))
}
