//! ⑥ Instruction-field patching of a raw template per case (docs/13-design-review.md §3.4). Owned by WS2.
//! A Binding `[[patch]]` binds a contract value to an instruction field the way `[arguments]` binds one to a
//! register. Every executor runs the image `image_for` returns, so all of them execute (and report) the same bytes.

use crate::expr::{self, EvalCtx, Expr, Value};
use crate::image::Image;
use crate::plan::Case;
use crate::spec::{Binding, Isa};
use anyhow::{Result, anyhow, bail};
use std::borrow::Cow;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// ADD (immediate), 32- or 64-bit: imm12, scaled by the template's `sh` bit.
    AddImm12,
    /// MOVZ Xd, hw 0 + MOVK Xd, hw 1..3 (4 consecutive words, one Rd): the whole 64-bit value.
    MovzMovk64,
    /// B: signed byte offset from the B itself.
    BImm26,
    U32Le,
    U64Le,
}

pub const ENCODINGS: &[(&str, Encoding)] = &[
    ("aarch64_add_imm12", Encoding::AddImm12),
    ("aarch64_movz_movk64", Encoding::MovzMovk64),
    ("aarch64_b_imm26", Encoding::BImm26),
    ("u32_le", Encoding::U32Le),
    ("u64_le", Encoding::U64Le),
];

impl Encoding {
    pub fn parse(s: &str) -> Option<Encoding> {
        ENCODINGS.iter().find(|(n, _)| *n == s).map(|(_, e)| *e)
    }
    fn name(self) -> &'static str {
        ENCODINGS.iter().find(|(_, e)| *e == self).map(|(n, _)| *n).unwrap_or_default()
    }
    fn len(self) -> usize {
        match self {
            Encoding::MovzMovk64 => 16,
            Encoding::U64Le => 8,
            _ => 4,
        }
    }
    fn aarch64(self) -> bool {
        !matches!(self, Encoding::U32Le | Encoding::U64Le)
    }
}

/// One `[[patch]]` entry: `offset` is a file offset into the raw artifact.
#[derive(Debug, Clone)]
pub struct Patch {
    pub offset: u64,
    pub encoding: Encoding,
    pub value: Expr,
}

fn what(p: &Patch) -> String {
    format!("patch at offset {} ({})", p.offset, p.encoding.name())
}

fn words(b: &[u8]) -> Vec<u32> {
    b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
}

/// The template's instruction class at a patch site, so that a patch changes only the bound field.
fn template_ok(enc: Encoding, span: &[u8]) -> Result<(), String> {
    let w = words(span);
    let (ok, want) = match enc {
        Encoding::AddImm12 => (w[0] & 0x7f80_0000 == 0x1100_0000, "ADD (immediate)"),
        Encoding::BImm26 => (w[0] & 0xfc00_0000 == 0x1400_0000, "B"),
        Encoding::MovzMovk64 => (
            w[0] & 0xffe0_0000 == 0xd280_0000 && (1..4).all(|i| w[i] & 0xffe0_0000 == 0xf280_0000 | (i as u32) << 21 && w[i] & 0x1f == w[0] & 0x1f),
            "MOVZ Xd, #_, lsl #0; MOVK Xd, #_, lsl #16; lsl #32; lsl #48 (one Xd)",
        ),
        Encoding::U32Le | Encoding::U64Le => (true, ""),
    };
    if ok { Ok(()) } else { Err(format!("the template is not {want}: {}", w.iter().map(|x| format!("0x{x:08x}")).collect::<Vec<_>>().join(" "))) }
}

/// The bytes of a patch site (`span`, the template's bytes there) carrying the value `v` of width `width`.
fn encode(enc: Encoding, span: &[u8], width: u8, v: u64) -> Result<Vec<u8>, String> {
    let w = words(span);
    let le = |ws: &[u32]| ws.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
    Ok(match enc {
        Encoding::AddImm12 => {
            let imm = if w[0] >> 22 & 1 == 0 {
                (v <= 0xfff).then_some(v).ok_or_else(|| format!("value 0x{v:x} is outside 0..=0xfff"))?
            } else {
                (v.is_multiple_of(0x1000) && v <= 0xfff000).then_some(v >> 12).ok_or_else(|| format!("value 0x{v:x} is not a multiple of 0x1000 in 0..=0xfff000 (the template has lsl #12)"))?
            };
            le(&[w[0] & !(0xfff << 10) | (imm as u32) << 10])
        }
        Encoding::BImm26 => {
            let off = ((v << (64 - width as u32)) as i64) >> (64 - width as u32);
            if off % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&off) {
                return Err(format!("offset {off} is not a multiple of 4 in -2^27..2^27"));
            }
            le(&[w[0] & 0xfc00_0000 | (off >> 2) as u32 & 0x03ff_ffff])
        }
        Encoding::MovzMovk64 => le(&(0..4).map(|i| w[i] & !(0xffff << 5) | ((v >> (16 * i)) as u32 & 0xffff) << 5).collect::<Vec<_>>()),
        Encoding::U32Le => u32::try_from(v).map_err(|_| format!("value 0x{v:x} does not fit 32 bits"))?.to_le_bytes().to_vec(),
        Encoding::U64Le => v.to_le_bytes().to_vec(),
    })
}

/// Load-time checks of the `[[patch]]` entries against the template (BINDING_MISMATCH). Binding::load has
/// already required a raw artifact (entry kind `raw_offset`, no link file) and typed every value.
pub fn check(binding: &Binding, executors: &[String], template: &[u8]) -> Result<()> {
    if binding.patches.is_empty() {
        return Ok(());
    }
    if executors.iter().any(|e| e == "native-process") {
        bail!("BINDING_MISMATCH: [[patch]] with native-process: the host kernel loads the file itself and cannot run the per-case patched bytes");
    }
    let mut sorted: Vec<&Patch> = binding.patches.iter().collect();
    sorted.sort_by_key(|p| p.offset);
    let mut prev_end = 0;
    for p in sorted {
        let what = what(p);
        if p.encoding.aarch64() && binding.target.isa != Isa::Aarch64 {
            bail!("BINDING_MISMATCH: {what} is an AArch64 encoding but the target is `{}`", binding.target.text);
        }
        if p.encoding.aarch64() && p.offset % 4 != 0 {
            bail!("BINDING_MISMATCH: {what} is not 4-byte aligned");
        }
        let end = p.offset.checked_add(p.encoding.len() as u64).filter(|e| *e <= template.len() as u64).ok_or_else(|| anyhow!("BINDING_MISMATCH: {what} exceeds the artifact ({} bytes)", template.len()))?;
        if p.offset < prev_end {
            bail!("BINDING_MISMATCH: {what} overlaps another patch");
        }
        prev_end = end;
        template_ok(p.encoding, &template[p.offset as usize..end as usize]).map_err(|m| anyhow!("BINDING_MISMATCH: {what}: {m}"))?;
    }
    Ok(())
}

/// The image one case runs: `image` itself without `[[patch]]`, otherwise a clone whose code carries each
/// patch's value for this case. Used by every executor; a value out of range is a setup error.
pub fn image_for<'a>(image: &'a Image, binding: &Binding, case: &Case) -> Result<Cow<'a, Image>, String> {
    if binding.patches.is_empty() {
        return Ok(Cow::Borrowed(image));
    }
    let empty = BTreeMap::new();
    let cx = EvalCtx { vars: &case.values, region_addrs: &empty };
    let mut img = image.clone();
    let code = &mut img.segments[0].data;
    for p in &binding.patches {
        let (width, v) = match expr::eval(&p.value, &cx) {
            Ok(Value::Bv(w, v)) => (w, v),
            Ok(v) => return Err(format!("{}: value is {}", what(p), v.ty())),
            Err(m) => return Err(format!("{}: {m}", what(p))),
        };
        let at = p.offset as usize..p.offset as usize + p.encoding.len();
        let new = encode(p.encoding, &code[at.clone()], width, v).map_err(|m| format!("PATCH_OUT_OF_RANGE: {}: {m}", what(p)))?;
        code[at].copy_from_slice(&new);
    }
    Ok(Cow::Owned(img))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(e: Encoding, ws: &[u32], width: u8, v: u64) -> Result<Vec<u32>, String> {
        encode(e, &ws.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>(), width, v).map(|b| words(&b))
    }
    fn tmpl(e: Encoding, ws: &[u32]) -> bool {
        template_ok(e, &ws.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>()).is_ok()
    }

    #[test]
    fn add_imm12_fields_and_bounds() {
        // add x0, x0, #0 / add x0, x0, #0, lsl #12 / add w1, w2, #0
        assert_eq!(enc(Encoding::AddImm12, &[0x9100_0000], 64, 42).unwrap(), [0x9100_a800]); // add x0, x0, #42
        assert_eq!(enc(Encoding::AddImm12, &[0x9100_0000], 64, 0xfff).unwrap(), [0x913f_fc00]);
        assert!(enc(Encoding::AddImm12, &[0x9100_0000], 64, 0x1000).is_err());
        assert_eq!(enc(Encoding::AddImm12, &[0x9140_0000], 64, 0x1000).unwrap(), [0x9140_0400]); // add x0, x0, #1, lsl #12
        assert_eq!(enc(Encoding::AddImm12, &[0x9140_0000], 64, 0xfff000).unwrap(), [0x917f_fc00]);
        assert!(enc(Encoding::AddImm12, &[0x9140_0000], 64, 0x1001).is_err());
        assert!(enc(Encoding::AddImm12, &[0x9140_0000], 64, 0x100_0000).is_err());
        assert_eq!(enc(Encoding::AddImm12, &[0x1100_0041], 32, 7).unwrap(), [0x1100_1c41]); // add w1, w2, #7
        assert!(tmpl(Encoding::AddImm12, &[0x9100_0000]) && tmpl(Encoding::AddImm12, &[0x1140_0000]));
        // adds x0, x0, #0; sub x0, x0, #0; add x0, x0, x1 (shifted register)
        assert!(!tmpl(Encoding::AddImm12, &[0xb100_0000]) && !tmpl(Encoding::AddImm12, &[0xd100_0000]) && !tmpl(Encoding::AddImm12, &[0x8b01_0000]));
    }

    #[test]
    fn movz_movk64_fields_and_template() {
        let t = [0xd280_0009, 0xf2a0_0009, 0xf2c0_0009, 0xf2e0_0009]; // movz x9, #0; movk x9, #0, lsl #16/#32/#48
        assert_eq!(enc(Encoding::MovzMovk64, &t, 64, 0x1234_5678_9abc_def0).unwrap(), [0xd29b_de09, 0xf2b3_5789, 0xf2ca_cf09, 0xf2e2_4689]);
        assert_eq!(enc(Encoding::MovzMovk64, &t, 64, u64::MAX).unwrap(), [0xd29f_ffe9, 0xf2bf_ffe9, 0xf2df_ffe9, 0xf2ff_ffe9]);
        assert!(tmpl(Encoding::MovzMovk64, &t));
        assert!(!tmpl(Encoding::MovzMovk64, &[0xd280_0009, 0xf2a0_000a, 0xf2c0_0009, 0xf2e0_0009])); // a second Rd
        assert!(!tmpl(Encoding::MovzMovk64, &[0xd280_0009, 0xf2c0_0009, 0xf2a0_0009, 0xf2e0_0009])); // hw out of order
        assert!(!tmpl(Encoding::MovzMovk64, &[0x5280_0009, 0xf2a0_0009, 0xf2c0_0009, 0xf2e0_0009])); // movz w9 (32-bit)
        assert!(!tmpl(Encoding::MovzMovk64, &[0xd2a0_0009, 0xf2a0_0009, 0xf2c0_0009, 0xf2e0_0009])); // movz with hw 1
    }

    #[test]
    fn b_imm26_offsets_and_bounds() {
        assert_eq!(enc(Encoding::BImm26, &[0x1400_0000], 64, 8).unwrap(), [0x1400_0002]);
        assert_eq!(enc(Encoding::BImm26, &[0x1400_0000], 64, (-4i64) as u64).unwrap(), [0x17ff_ffff]);
        assert_eq!(enc(Encoding::BImm26, &[0x1400_0000], 32, (-8i32) as u32 as u64).unwrap(), [0x17ff_fffe]); // sign from the value's width
        assert_eq!(enc(Encoding::BImm26, &[0x1400_0000], 64, (1 << 27) - 4).unwrap(), [0x15ff_ffff]);
        assert_eq!(enc(Encoding::BImm26, &[0x1400_0000], 64, (-(1i64 << 27)) as u64).unwrap(), [0x1600_0000]);
        assert!(enc(Encoding::BImm26, &[0x1400_0000], 64, 1 << 27).is_err());
        assert!(enc(Encoding::BImm26, &[0x1400_0000], 64, (-(1i64 << 27) - 4) as u64).is_err());
        assert!(enc(Encoding::BImm26, &[0x1400_0000], 64, 6).is_err());
        assert!(tmpl(Encoding::BImm26, &[0x1400_0000]) && !tmpl(Encoding::BImm26, &[0x9400_0000])); // B yes, BL no
    }

    #[test]
    fn little_endian_data() {
        assert_eq!(encode(Encoding::U32Le, &[0; 4], 64, 0x1234_5678).unwrap(), [0x78, 0x56, 0x34, 0x12]);
        assert!(encode(Encoding::U32Le, &[0; 4], 64, 1 << 32).is_err());
        assert_eq!(encode(Encoding::U64Le, &[0; 8], 64, 0x0102_0304_0506_0708).unwrap(), [8, 7, 6, 5, 4, 3, 2, 1]);
        assert!(tmpl(Encoding::U32Le, &[0xffff_ffff]));
    }
}
