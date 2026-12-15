// SPDX-License-Identifier: MIT OR Apache-2.0
//! Naive SWAR mutant demonstrating the classic Mycroft `haszero` cross-byte
//! borrow-propagation bug caught by Mukoz:
//!   `((x - 0x01..01) & !x & 0x80..80) >> 7`
//! When byte `j` is `0x0A` (`x[j] == 0x00`), subtracting `0x01` borrows from
//! byte `j + 1`. If byte `j + 1` is `0x0B` (`'\v'`, so `x[j + 1] == 0x01`),
//! the borrow turns `x[j + 1]` into `0x00` with `!x[j + 1]` bit 7 = 1, falsely
//! counting byte `j + 1` as a second newline and shifting `utf16_column`!

mod buggy_impl {
    #![forbid(unsafe_code)]

    #[inline(always)]
    const fn buggy_newline_ones_u64(w: u64) -> u64 {
        let x = w ^ 0x0A0A_0A0A_0A0A_0A0A;
        ((x.wrapping_sub(0x0101_0101_0101_0101)) & (!x) & 0x8080_8080_8080_8080) >> 7
    }

    #[inline(always)]
    const fn sum_bytes_u64(v: u64) -> u32 {
        (v.wrapping_mul(0x0101_0101_0101_0101) >> 56) as u32
    }

    #[inline(always)]
    const fn utf16_units_u64(w: u64) -> u32 {
        let cont = ((w & !(w << 1)) & 0x8080_8080_8080_8080) >> 7;
        let w2 = w & (w << 1);
        let ge_f0 = ((w2 & (w2 << 2)) & 0x8080_8080_8080_8080) >> 7;
        8u32.wrapping_add(sum_bytes_u64(ge_f0))
            .wrapping_sub(sum_bytes_u64(cont))
    }

    #[inline(always)]
    pub fn utf16_line_col_buggy(bytes: &[u8]) -> (u32, u32) {
        let mut col = 0_u32;
        let mut rchunks = bytes.rchunks_exact(8);
        let mut consumed = 0_usize;
        for c in &mut rchunks {
            consumed = consumed.wrapping_add(8);
            let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            let nl = buggy_newline_ones_u64(w);
            if nl != 0 {
                let after = nl.leading_zeros() & !7;
                if after != 0 {
                    let shift = 64 - after;
                    let pad = 0x8080_8080_8080_8080_u64 << after;
                    col = col.wrapping_add(utf16_units_u64((w >> shift) | pad));
                }
                let rest = bytes
                    .get(..bytes.len().wrapping_sub(consumed))
                    .unwrap_or(&[]);
                let mut line = sum_bytes_u64(nl);
                for &b in rest {
                    line = line.wrapping_add(u32::from(b == b'\n'));
                }
                return (line, col);
            }
            col = col.wrapping_add(utf16_units_u64(w));
        }
        let mut line = 0_u32;
        let mut seen = false;
        let head = rchunks.remainder();
        let mut i = head.len();
        while i > 0 {
            i -= 1;
            let b = head[i];
            if seen {
                line = line.wrapping_add(u32::from(b == b'\n'));
            } else if b == b'\n' {
                seen = true;
                line = 1;
            } else {
                col += u32::from((b & 0xC0) != 0x80) + u32::from(b >= 0xF0);
            }
        }
        (line, col)
    }
}

/// # Safety
/// `ptr..ptr+len` must point to `len` valid UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn utf16_line_col(ptr: *const u8, len: usize) -> u64 {
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    let (line, character) = buggy_impl::utf16_line_col_buggy(slice);
    (line as u64) | ((character as u64) << 32)
}
