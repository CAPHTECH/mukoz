# `mukoz-emu-icicle` Enterprise SLEIGH Pack

This directory contains the **Mukoz Enterprise** AArch64 (SIMD, Crypto, DotProd, I8MM, and
IEEE-754 FP16/FP32) and x86-64 (SSE2, SSSE3, SSE4.1, and SSE4.2 Server SIMD & CRC-32C) SLEIGH
semantics overlay for `mukoz-emu-icicle`.

- **Build flag:** Enabled when `mukoz-emu-icicle` is built with `--features enterprise`.
- **Default build (`cargo build --release`):** Does **not** include any file from this directory;
  it embeds only the `MIT OR Apache-2.0` / `Apache-2.0` specifications under `../sleigh/`.
- **License:** Governed by [../../LICENSE-ENTERPRISE.md](../../LICENSE-ENTERPRISE.md) and
  [NOTICE](NOTICE).
