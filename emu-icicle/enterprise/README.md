# `mukoz-emu-icicle` Enterprise SLEIGH Pack

This directory contains the **Mukoz Enterprise** AArch64 (SIMD, Crypto, DotProd, I8MM, and
IEEE-754 FP16/FP32) and x86-64 (128-bit XMM / 64-bit MMX SSE2, SSSE3, SSE4.1 SIMD and scalar
SSE4.2 CRC-32C; no 256-bit AVX/YMM) SLEIGH semantics overlay for `mukoz-emu-icicle`.

- **Newly enabled x86-64 instructions** (replacing unimplemented upstream `pcodeop` stubs):
  `PSHUFB`, `PSADBW`, `PADDUSB`/`PSUBUSB`, `PADDSB`/`PSUBSB`, `PABSB`, `PBLENDVB`, and scalar
  `CRC32`.
- **Refined upstream x86-64 definitions** (already defined in Community `mukoz-emu-icicle`,
  lowered to explicit 64-bit p-code operations in `ia.sinc`): `PALIGNR`, `PSRLDQ`, and `PTEST`.
- **Build flag:** Enabled when `mukoz-emu-icicle` is built with `--features enterprise`.
- **Default build (`cargo build --release`):** Does **not** include any file from this directory;
  it embeds only the `MIT OR Apache-2.0` / `Apache-2.0` specifications under `../sleigh/`.
- **License:** Governed by [../../LICENSE-ENTERPRISE.md](../../LICENSE-ENTERPRISE.md) and
  [NOTICE](NOTICE).
