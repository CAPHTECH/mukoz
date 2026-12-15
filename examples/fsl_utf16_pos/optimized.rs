// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hyper-accelerated `#![forbid(unsafe_code)]` 2-phase borrow-free SWAR
//! implementation fed back into `fsl/rust/fsl-lsp/src/index.rs`.

mod safe_impl {
    #![forbid(unsafe_code)]

    /// Exact borrow-free per-byte `b == 0x0A` indicator (`0x01` where `b == 0x0A`, `0x00` elsewhere).
    /// Isolating the low 7 bits (`(x & 0x7F..7F) + 0x7F..7F`) prevents carries/borrows across byte
    /// lanes (max per-lane sum is `0xFE`), avoiding the Mycroft `haszero` `0x0A`/`0x0B` borrow bug.
    #[inline(always)]
    const fn newline_ones_u64(w: u64) -> u64 {
        let x = w ^ 0x0A0A_0A0A_0A0A_0A0A;
        let lo7 = (x & 0x7F7F_7F7F_7F7F_7F7F).wrapping_add(0x7F7F_7F7F_7F7F_7F7F);
        (!(lo7 | x) & 0x8080_8080_8080_8080) >> 7
    }

    #[inline(always)]
    fn sum_bytes_u64(v: u64) -> u32 {
        u32::from(v.wrapping_mul(0x0101_0101_0101_0101).to_le_bytes()[7])
    }

    /// Exact 16-bit lane horizontal sum of all 8 bytes in `v` (max `8 * 255 = 2040 <= 65535`).
    /// Prevents `u8` overflow when a 252-word SWAR block holds `>= 256` newlines.
    #[inline(always)]
    fn sum_bytes_wide_u64(v: u64) -> u32 {
        let pairs = (v & 0x00FF_00FF_00FF_00FF).wrapping_add((v >> 8) & 0x00FF_00FF_00FF_00FF);
        let bytes = pairs.wrapping_mul(0x0001_0001_0001_0001).to_le_bytes();
        u32::from(u16::from_le_bytes([bytes[6], bytes[7]]))
    }

    /// UTF-16 code units in 8 valid UTF-8 bytes containing no `\n`:
    /// Each non-continuation byte (`(b & 0xC0) != 0x80`) contributes +1, and each
    /// 4-byte supplementary lead (`b >= 0xF0`) contributes +1 extra surrogate unit.
    #[inline(always)]
    fn utf16_units_u64(w: u64) -> u32 {
        let cont = ((w & !(w << 1)) & 0x8080_8080_8080_8080) >> 7;
        let w2 = w & (w << 1);
        let ge_f0 = ((w2 & (w2 << 2)) & 0x8080_8080_8080_8080) >> 7;
        8_u32
            .wrapping_add(sum_bytes_u64(ge_f0))
            .wrapping_sub(sum_bytes_u64(cont))
    }

    #[inline(always)]
    fn utf16_byte_units(b: u8) -> u32 {
        u32::from((b & 0xC0) != 0x80) + u32::from(b >= 0xF0)
    }

    #[inline]
    fn count_newlines_chunks8(words: &[[u8; 8]], head: &[u8]) -> u32 {
        let mut total = 0_u32;
        // 63 iterations * 4 words = 252 <= 255 max per-lane count before horizontal multiply-sum.
        for block in words.chunks(63 * 4) {
            let mut acc = 0_u64;
            let (quads, rem) = block.as_chunks::<4>();
            for &[c0, c1, c2, c3] in quads {
                acc = acc
                    .wrapping_add(newline_ones_u64(u64::from_le_bytes(c0)))
                    .wrapping_add(newline_ones_u64(u64::from_le_bytes(c1)))
                    .wrapping_add(newline_ones_u64(u64::from_le_bytes(c2)))
                    .wrapping_add(newline_ones_u64(u64::from_le_bytes(c3)));
            }
            for &chunk in rem {
                acc = acc.wrapping_add(newline_ones_u64(u64::from_le_bytes(chunk)));
            }
            total = total.wrapping_add(sum_bytes_wide_u64(acc));
        }
        for &byte in head {
            total = total.wrapping_add(u32::from(byte == b'\n'));
        }
        total
    }

    #[inline]
    pub fn utf16_line_col_swar(bytes: &[u8]) -> (u32, u32) {
        let mut col = 0_u32;
        let (head, tail_words) = bytes.as_rchunks::<8>();
        for (idx, &chunk) in tail_words.iter().enumerate().rev() {
            let word = u64::from_le_bytes(chunk);
            let nl = newline_ones_u64(word);
            if nl != 0 {
                let after_bits = nl.leading_zeros() & !7;
                if after_bits != 0 {
                    let shift = 64 - after_bits;
                    let pad = 0x8080_8080_8080_8080_u64 << after_bits;
                    col = col.wrapping_add(utf16_units_u64((word >> shift) | pad));
                }
                let prefix_words = tail_words.get(..idx).unwrap_or(&[]);
                let line =
                    sum_bytes_u64(nl).wrapping_add(count_newlines_chunks8(prefix_words, head));
                return (line, col);
            }
            col = col.wrapping_add(utf16_units_u64(word));
        }
        let mut idx = head.len();
        let mut line = 0_u32;
        let mut seen_nl = false;
        while idx > 0 {
            idx -= 1;
            let byte = head[idx];
            if seen_nl {
                line = line.wrapping_add(u32::from(byte == b'\n'));
            } else if byte == b'\n' {
                seen_nl = true;
                line = 1;
            } else {
                col = col.wrapping_add(utf16_byte_units(byte));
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
    let (line, character) = safe_impl::utf16_line_col_swar(slice);
    (line as u64) | ((character as u64) << 32)
}
