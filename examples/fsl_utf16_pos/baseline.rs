// SPDX-License-Identifier: MIT OR Apache-2.0
//! Baseline `fsl_lsp::index::position_at_offset` implementation from
//! `fsl/rust/fsl-lsp/src/index.rs:2036-2048`, exposed over the SysV C ABI for
//! Mukoz ELF `.o` verification and `mukoz compare`.

mod baseline_impl {
    #![forbid(unsafe_code)]

    #[inline(always)]
    pub fn position_at_offset(source: &str) -> (u32, u32) {
        let mut line = 0_u32;
        let mut character = 0_u32;
        for ch in source.chars() {
            if ch == '\n' {
                line += 1;
                character = 0;
            } else {
                character += ch.len_utf16() as u32;
            }
        }
        (line, character)
    }
}

/// # Safety
/// `ptr..ptr+len` must point to `len` valid UTF-8 bytes (enforced by the
/// contract's `valid_utf8` precondition and Mukoz's region binding).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn utf16_line_col(ptr: *const u8, len: usize) -> u64 {
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    let source = unsafe { core::str::from_utf8_unchecked(slice) };
    let (line, character) = baseline_impl::position_at_offset(source);
    (line as u64) | ((character as u64) << 32)
}
