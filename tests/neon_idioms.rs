//! NEON idioms, one routine each (examples/neon_idioms): the 34 idioms of the Phase 8 Stage 0 probe
//! (exp8/probes/neon_idioms), SLI, CMHI .8B, TBL / TBX with 2-4 table registers, RSHRN, and every
//! form of the across-lane min / max and CMEQ ops icicle runs through helpers (the scalar result
//! zeroes the rest of the vector register). The emulator must run each one and, on Apple silicon,
//! agree byte for byte with the hardware. Also: an instruction the emulator cannot run is named
//! (offset and word) in the reasons.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// (name, AArch64 words); x0 = dst (64 bytes, rw), x1 = src (64 bytes).
const IDIOMS: &[(&str, &[u32])] = &[
    // ldr q0, [x1]; ldr q1, [x1, #16]; cmeq v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg", &[0x3dc00020, 0x3dc00421, 0x6e218c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; cmeq v0.16b, v0.16b, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero", &[0x3dc00020, 0x4e209800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; cmhi v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("cmhi_reg", &[0x3dc00020, 0x3dc00421, 0x6e213400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; cmhs v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("cmhs_reg", &[0x3dc00020, 0x3dc00421, 0x6e213c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; cmgt v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("cmgt_reg", &[0x3dc00020, 0x3dc00421, 0x4e213400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; cmgt v0.16b, v0.16b, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmgt_zero", &[0x3dc00020, 0x4e208800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; umaxp v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("umaxp_16b", &[0x3dc00020, 0x3dc00421, 0x6e21a400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; uminp v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("uminp_16b", &[0x3dc00020, 0x3dc00421, 0x6e21ac00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; uminv b0, v0.16b; str q0, [x0]; fmov x0, d0; ret
    ("uminv_16b", &[0x3dc00020, 0x6e31a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; umaxv b0, v0.16b; str q0, [x0]; fmov x0, d0; ret
    ("umaxv_16b", &[0x3dc00020, 0x6e30a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; addv b0, v0.16b; str q0, [x0]; fmov x0, d0; ret
    ("addv_16b", &[0x3dc00020, 0x4e31b800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; shrn v0.8b, v0.8h, #4; str q0, [x0]; fmov x0, d0; ret
    ("shrn_8b", &[0x3dc00020, 0x0f0c8400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; shrn2 v0.16b, v1.8h, #4; str q0, [x0]; fmov x0, d0; ret
    ("shrn2_16b", &[0x3dc00020, 0x3dc00421, 0x4f0c8420, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; rshrn v0.8b, v0.8h, #4; str q0, [x0]; fmov x0, d0; ret
    ("rshrn_8b", &[0x3dc00020, 0x0f0c8c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; tbl v2.16b, {v0.16b}, v1.16b; str q2, [x0]; fmov x0, d2; ret
    ("tbl_1reg", &[0x3dc00020, 0x3dc00421, 0x4e010002, 0x3d800002, 0x9e660040, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; tbl v3.16b, {v0.16b, v1.16b}, v2.16b; str q3, [x0]; fmov x0, d3; ret
    ("tbl_2reg", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x4e022003, 0x3d800003, 0x9e660060, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; ldr q3, [x1, #48]; tbl v4.16b, {v0.16b, v1.16b, v2.16b}, v3.16b; str q4, [x0]; fmov x0, d4; ret
    ("tbl_3reg", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x3dc00c23, 0x4e034004, 0x3d800004, 0x9e660080, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; ldr q3, [x1, #48]; ldr q4, [x1]; tbl v5.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v4.16b; str q5, [x0]; fmov x0, d5; ret
    ("tbl_4reg", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x3dc00c23, 0x3dc00024, 0x4e046005, 0x3d800005, 0x9e6600a0, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ext v0.16b, v0.16b, v1.16b, #1; str q0, [x0]; fmov x0, d0; ret
    ("ext_16b", &[0x3dc00020, 0x3dc00421, 0x6e010800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ld1 {v0.16b}, [x1]; str q0, [x0]; fmov x0, d0; ret
    ("ld1_1reg", &[0x4c407020, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ld1 {v0.16b, v1.16b}, [x1]; add v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("ld1_2reg", &[0x4c40a020, 0x4e218400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x1]; add v0.16b, v0.16b, v3.16b; str q0, [x0]; fmov x0, d0; ret
    ("ld1_4reg", &[0x4c402020, 0x4e238400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ld3 {v0.16b, v1.16b, v2.16b}, [x1]; add v0.16b, v0.16b, v2.16b; str q0, [x0]; fmov x0, d0; ret
    ("ld3_16b", &[0x4c404020, 0x4e228400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x1]; add v0.16b, v0.16b, v3.16b; str q0, [x0]; fmov x0, d0; ret
    ("ld4_16b", &[0x4c400020, 0x4e238400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x1]; st4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0]; mov x0, #0; ret
    ("st4_16b", &[0x4c400020, 0x4c000000, 0xd2800000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; addp v0.16b, v0.16b, v1.16b; str q0, [x0]; fmov x0, d0; ret
    ("addp_16b", &[0x3dc00020, 0x3dc00421, 0x4e21bc00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; addp v0.2d, v0.2d, v1.2d; str q0, [x0]; fmov x0, d0; ret
    ("addp_2d", &[0x3dc00020, 0x3dc00421, 0x4ee1bc00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; cnt v0.16b, v0.16b; str q0, [x0]; fmov x0, d0; ret
    ("cnt_16b", &[0x3dc00020, 0x4e205800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ushr v0.16b, v0.16b, #4; str q0, [x0]; fmov x0, d0; ret
    ("ushr_16b", &[0x3dc00020, 0x6f0c0400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; shl v0.16b, v0.16b, #4; str q0, [x0]; fmov x0, d0; ret
    ("shl_16b", &[0x3dc00020, 0x4f0c5400, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; bsl v0.16b, v1.16b, v2.16b; str q0, [x0]; fmov x0, d0; ret
    ("bsl_16b", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x6e621c20, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; bit v0.16b, v1.16b, v2.16b; str q0, [x0]; fmov x0, d0; ret
    ("bit_16b", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x6ea21c20, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr x2, [x1]; rbit x0, x2; ret
    ("rbit_x", &[0xf9400022, 0xdac00040, 0xd65f03c0]),
    // ldr x2, [x1]; clz x0, x2; ret
    ("clz_x", &[0xf9400022, 0xdac01040, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; mov v2.16b, v0.16b; mov v3.16b, v0.16b; mov v4.16b, v0.16b; sli v0.16b, v1.16b, #0; sli v2.16b, v1.16b, #1; sli v3.16b, v1.16b, #4; sli v4.16b, v1.16b, #7; stp q0, q2, [x0]; stp q3, q4, [x0, #32]; fmov x0, d3; ret
    ("sli_16b", &[0x3dc00020, 0x3dc00421, 0x4ea01c02, 0x4ea01c03, 0x4ea01c04, 0x6f085420, 0x6f095422, 0x6f0c5423, 0x6f0f5424, 0xad000800, 0xad011003, 0x9e660060, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; ldr q3, [x1, #48]; ldr q4, [x1, #16]; sli v0.8b, v1.8b, #0; sli v2.8b, v1.8b, #1; sli v3.8b, v1.8b, #4; sli v4.8b, v1.8b, #7; stp q0, q2, [x0]; stp q3, q4, [x0, #32]; fmov x0, d4; ret
    ("sli_8b", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x3dc00c23, 0x3dc00424, 0x2f085420, 0x2f095422, 0x2f0c5423, 0x2f0f5424, 0xad000800, 0xad011003, 0x9e660080, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; ldr q3, [x1, #48]; tbx v3.16b, {v0.16b, v1.16b}, v2.16b; str q3, [x0]; fmov x0, d3; ret
    ("tbx_2reg", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x3dc00c23, 0x4e023003, 0x3d800003, 0x9e660060, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; ldr q2, [x1, #32]; ldr q3, [x1, #48]; ldr q4, [x1, #16]; tbx v4.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v2.16b; str q4, [x0]; fmov x0, d4; ret
    ("tbx_4reg", &[0x3dc00020, 0x3dc00421, 0x3dc00822, 0x3dc00c23, 0x3dc00424, 0x4e027004, 0x3d800004, 0x9e660080, 0xd65f03c0]),
    // ldr q30, [x1]; ldr q31, [x1, #16]; ldr q0, [x1, #32]; ldr q1, [x1, #48]; movi v6.16b, #63; ldr q5, [x1, #8]; and v5.16b, v5.16b, v6.16b; tbl v5.16b, {v30.16b, v31.16b, v0.16b, v1.16b}, v5.16b; str q5, [x0]; fmov x0, d5; ret
    ("tbl_4reg_wrap", &[0x3dc0003e, 0x3dc0043f, 0x3dc00820, 0x3dc00c21, 0x4f01e7e6, 0x3cc08025, 0x4e261ca5, 0x4e0563c5, 0x3d800005, 0x9e6600a0, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; cmhi v2.8b, v0.8b, v1.8b; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmhi v0.8b, v0.8b, v1.8b; stp q0, q2, [x0]; fmov x0, d0; ret
    ("cmhi_reg_8b", &[0x3dc00020, 0x3dc00421, 0x2e213402, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x2e213400, 0xad000800, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q2, [x1, #16]; rshrn v1.8b, v0.8h, #1; rshrn v2.8b, v0.8h, #8; stp q1, q2, [x0]; fmov x0, d1; ret
    ("rshrn_8b_1_8", &[0x3dc00020, 0x3dc00422, 0x0f0f8c01, 0x0f088c02, 0xad000801, 0x9e660020, 0xd65f03c0]),
    // ldr q0, [x1]; uminv b0, v0.8b; str q0, [x0]; fmov x0, d0; ret
    ("uminv_8b", &[0x3dc00020, 0x2e31a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; uminv h0, v0.4h; str q0, [x0]; fmov x0, d0; ret
    ("uminv_4h", &[0x3dc00020, 0x2e71a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; uminv h0, v0.8h; str q0, [x0]; fmov x0, d0; ret
    ("uminv_8h", &[0x3dc00020, 0x6e71a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; uminv s0, v0.4s; str q0, [x0]; fmov x0, d0; ret
    ("uminv_4s", &[0x3dc00020, 0x6eb1a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; sminv b0, v0.16b; str q0, [x0]; fmov x0, d0; ret
    ("sminv_16b", &[0x3dc00020, 0x4e31a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; sminv b0, v0.8b; str q0, [x0]; fmov x0, d0; ret
    ("sminv_8b", &[0x3dc00020, 0x0e31a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; sminv h0, v0.4h; str q0, [x0]; fmov x0, d0; ret
    ("sminv_4h", &[0x3dc00020, 0x0e71a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; sminv h0, v0.8h; str q0, [x0]; fmov x0, d0; ret
    ("sminv_8h", &[0x3dc00020, 0x4e71a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; sminv s0, v0.4s; str q0, [x0]; fmov x0, d0; ret
    ("sminv_4s", &[0x3dc00020, 0x4eb1a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; smaxv b0, v0.16b; str q0, [x0]; fmov x0, d0; ret
    ("smaxv_16b", &[0x3dc00020, 0x4e30a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; smaxv b0, v0.8b; str q0, [x0]; fmov x0, d0; ret
    ("smaxv_8b", &[0x3dc00020, 0x0e30a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; smaxv h0, v0.4h; str q0, [x0]; fmov x0, d0; ret
    ("smaxv_4h", &[0x3dc00020, 0x0e70a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; smaxv h0, v0.8h; str q0, [x0]; fmov x0, d0; ret
    ("smaxv_8h", &[0x3dc00020, 0x4e70a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; smaxv s0, v0.4s; str q0, [x0]; fmov x0, d0; ret
    ("smaxv_4s", &[0x3dc00020, 0x4eb0a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; umaxv b0, v0.8b; str q0, [x0]; fmov x0, d0; ret
    ("umaxv_8b", &[0x3dc00020, 0x2e30a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; umaxv h0, v0.4h; str q0, [x0]; fmov x0, d0; ret
    ("umaxv_4h", &[0x3dc00020, 0x2e70a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; umaxv h0, v0.8h; str q0, [x0]; fmov x0, d0; ret
    ("umaxv_8h", &[0x3dc00020, 0x6e70a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; umaxv s0, v0.4s; str q0, [x0]; fmov x0, d0; ret
    ("umaxv_4s", &[0x3dc00020, 0x6eb0a800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.8b, v0.8b, v1.8b; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg_8b", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x2e218c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.4h, v0.4h, v1.4h; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg_4h", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x2e618c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.8h, v0.8h, v1.8h; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg_8h", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x6e618c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.2s, v0.2s, v1.2s; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg_2s", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x2ea18c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.4s, v0.4s, v1.4s; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg_4s", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x6ea18c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; mov v1.d[0], v0.d[0]; cmeq v0.2d, v0.2d, v1.2d; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_reg_2d", &[0x3dc00020, 0x3dc00421, 0x6e080401, 0x6ee18c00, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.8b, v0.8b, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_8b", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x0e209800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.4h, v0.4h, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_4h", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x0e609800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.8h, v0.8h, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_8h", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x4e609800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.2s, v0.2s, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_2s", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x0ea09800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr q1, [x1, #16]; movi v7.16b, #1; and v0.16b, v0.16b, v7.16b; and v1.16b, v1.16b, v7.16b; cmeq v0.4s, v0.4s, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_4s", &[0x3dc00020, 0x3dc00421, 0x4f00e427, 0x4e271c00, 0x4e271c21, 0x4ea09800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; mov v0.d[1], xzr; cmeq v0.2d, v0.2d, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_2d", &[0x3dc00020, 0x4e181fe0, 0x4ee09800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
    // ldr q0, [x1]; ldr x2, [x1, #16]; tst x2, #1; csel x2, x2, xzr, ne; mov v0.d[0], x2; cmeq d0, d0, #0; str q0, [x0]; fmov x0, d0; ret
    ("cmeq_zero_d", &[0x3dc00020, 0xf9400822, 0xf240005f, 0x9a9f1042, 0x4e081c40, 0x5ee09800, 0x3d800000, 0x9e660000, 0xd65f03c0]),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tempdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-neon-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Every idiom as a raw artifact in one directory (a native trial zone).
fn artifacts() -> PathBuf {
    let dir = tempdir("zone");
    for (name, words) in IDIOMS {
        std::fs::write(dir.join(format!("{name}.bin")), words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>()).unwrap();
    }
    dir
}

fn check(suite: &str, artifact: &Path, store: &Path, policy: Option<&Path>) -> Value {
    let mut a = vec!["check", suite, "--artifact", artifact.to_str().unwrap(), "--store", store.to_str().unwrap()];
    if let Some(p) = policy {
        a.extend(["--policy", p.to_str().unwrap()]);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(&a).current_dir(root()).output().expect("run mukoz");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn claim<'a>(v: &'a Value, p: &str) -> &'a Value {
    v["data"]["claims"].as_array().unwrap().iter().find(|c| c["property"] == p).unwrap_or_else(|| panic!("no claim {p}: {v:#}"))
}

fn admission(v: &Value) -> &str {
    v["data"]["assessment"]["admission"].as_str().unwrap_or_else(|| panic!("no admission: {v:#}"))
}

/// Whether the emulator carries the Enterprise SLEIGH pack (which lifts every idiom here).
fn enterprise_engine(v: &Value) -> bool {
    v["data"]["assessment"]["scope"]["platform"]["emulated"]["engine"].as_str().unwrap_or("").contains("enterprise edition")
}

/// Cases that stopped on an instruction the emulator cannot run.
fn unsupported(v: &Value) -> u64 {
    claim(v, "machine.returned")["inconclusive_reasons"]["UNSUPPORTED_DURING_RUN"].as_u64().unwrap_or(0)
}

/// With the Enterprise pack every idiom is accepted. Otherwise (Community SLEIGH, or Unicorn) an
/// idiom is accepted or held only because an instruction is unsupported, never rejected.
#[test]
fn every_idiom_runs_in_the_emulator() {
    let (dir, store) = (artifacts(), tempdir("store"));
    for (name, _) in IDIOMS {
        let v = check("examples/neon_idioms/suite.aarch64_apple.toml", &dir.join(format!("{name}.bin")), &store, None);
        if enterprise_engine(&v) || admission(&v) == "ACCEPT_WITHIN_SCOPE" {
            assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{name}: {:#}", v["data"]["assessment"]);
            continue;
        }
        assert_eq!(admission(&v), "HOLD", "{name}: {:#}", v["data"]["assessment"]);
        assert_eq!(unsupported(&v), v["data"]["assessment"]["scope"]["cases_completed"].as_u64().unwrap(), "{name}: {:#}", v["data"]["assessment"]);
    }
}

/// Apple silicon: every idiom agrees byte for byte with the hardware (registers, flags, dst). In
/// particular UMINV and its siblings zero the rest of the vector register as the hardware does
/// (Phase 8 Stage 0 measured BACKEND_DIVERGENCE for uminv_16b). Without the Enterprise pack, the only
/// divergences are the cases that stopped on an unsupported instruction.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn every_idiom_agrees_with_the_hardware() {
    let (dir, store) = (artifacts(), tempdir("store"));
    let policy = tempdir("policy").join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "[[native_trial_zones]]\nid = \"neon\"\nartifact_dir = \"{}\"\nexecutors = [\"native-routine\"]\ntargets = [\"aarch64/raw/apple-arm64/none\"]\nrequire_isolation = [\"network_restriction\", \"filesystem_restriction\", \"resource_limits\", \"descendant_process_control\", \"credential_isolation\"]\nmax_wall_ms_per_case = 1000\n",
            dir.display()
        ),
    )
    .unwrap();
    for (name, _) in IDIOMS {
        let v = check("examples/neon_idioms/suite.diff.aarch64_apple.toml", &dir.join(format!("{name}.bin")), &store, Some(&policy));
        let diff = claim(&v, "differential.emulated_vs_native-routine");
        if enterprise_engine(&v) {
            assert_eq!(admission(&v), "ACCEPT_WITHIN_SCOPE", "{name}: {:#}", v["data"]["assessment"]);
            assert_eq!(diff["evaluation"], "SATISFIED_IN_SCOPE", "{name}");
            continue;
        }
        assert_eq!(diff["cases_inconclusive"].as_u64().unwrap(), unsupported(&v), "{name}: {:#}", v["data"]["assessment"]);
        assert_ne!(admission(&v), "REJECT", "{name}: {:#}", v["data"]["assessment"]);
    }
}

/// A HOLD for an unsupported instruction names where it stopped and the instruction word, with the
/// number of cases, the first of them and their input ranges (no bisecting with further checks).
#[test]
fn an_unsupported_instruction_is_named_in_the_reasons() {
    let dir = tempdir("udf");
    let bin = dir.join("udf.bin");
    // ldrb w2, [x1]; tbz w2, #0, +8; udf #0x1234; ret
    std::fs::write(&bin, [0x3940_0022u32, 0x3600_0042, 0x0000_1234, 0xd65f_03c0].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>()).unwrap();
    let v = check("examples/neon_idioms/suite.aarch64_apple.toml", &bin, &tempdir("store"), None);
    assert_eq!(admission(&v), "HOLD", "{:#}", v["data"]["assessment"]);
    let n = unsupported(&v);
    assert!(n > 0 && n < v["data"]["assessment"]["scope"]["cases_completed"].as_u64().unwrap(), "only the cases with an odd src[0] stop: {n}");
    let reasons: Vec<&str> = v["data"]["assessment"]["reasons"].as_array().unwrap().iter().filter_map(|r| r.as_str()).filter(|r| r.starts_with("UNSUPPORTED_INSTRUCTION")).collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    let prefix = format!("UNSUPPORTED_INSTRUCTION at 0x8, word 0x00001234: stopped {n} cases (first ");
    assert!(reasons[0].starts_with(&prefix), "{}", reasons[0]);
    assert!(reasons[0].ends_with("; before.dst len 64..64, input.src len 64..64)"), "{}", reasons[0]);
}
