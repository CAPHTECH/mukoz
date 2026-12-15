# Mukoz Enterprise Module (`enterprise/`)

This directory contains the **Mukoz Enterprise** modules compiled only when `--features enterprise`
is enabled on the `mukoz` crate:

- `expr_ext.rs` — Sequential `fold` accumulator expressions and IEEE-754 floating-point contract
  builtins (`f16_to_f32`, `f32_to_f16`, `i32_to_f32`, `f32_add`, `f32_mul`, `f32_close`) with deterministic
  AArch64 `FPProcessNaNs` semantics.
- `coverage.rs` — Instruction-exact `(address, size)` byte coverage aggregation, unexecuted byte
  range localization, comparative reference/candidate fallback-path audit warnings
  (`UNEXERCISED_CODE_PATH`, `REFERENCE_UNEXERCISED_CODE_PATH`, `CANDIDATE_UNEXERCISED_CODE_PATH`),
  and `mukoz compare --min-cand-coverage <pct>` CI gating (`audit.candidate_coverage`).

*(Companion SLEIGH processor extensions for AArch64 SIMD/DotProd/Crypto/FP and x86-64 128-bit XMM /
64-bit MMX SIMD & scalar CRC-32C — newly enabling `PSHUFB`, `PSADBW`, saturating arithmetic
`PADDUSB`/`PSUBUSB`/`PADDSB`/`PSUBSB`, `PABSB`, `PBLENDVB`, and `CRC32`, plus 64-bit p-code
lowerings of existing upstream `PALIGNR`/`PSRLDQ`/`PTEST` definitions; no 256-bit AVX/YMM — live
under `../emu-icicle/enterprise/` and are enabled when `mukoz-emu-icicle` is built with
`--features enterprise`.)*

## Licensing

- Files in this directory (`enterprise/`) and `emu-icicle/enterprise/` are governed by
  [../LICENSE-ENTERPRISE.md](../LICENSE-ENTERPRISE.md) (`PolyForm-Noncommercial-1.0.0` OR
  `LicenseRef-PolyForm-Free-Trial-1.0.0` OR CAPH TECH Small-Business / Commercial Enterprise License).
- Default builds (`cargo build --release` without `--features enterprise`) do **not** compile or
  include this directory: Mukoz's own code there is `MIT OR Apache-2.0`, and third-party
  components keep their licenses ([../THIRD_PARTY_NOTICES.txt](../THIRD_PARTY_NOTICES.txt)).
