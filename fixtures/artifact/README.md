Artifact-level fixtures (docs/13-design-review.md §3.4): ③ overlap/polyglot, ⑥ data in instructions and
`[[patch]]` templates, ⑦ slot surgery, ② encoding checks. They are written byte by byte (no assembler);
rebuild one with `xxd -r -p <<< '<hex>' > <file>`. The tests are `tests/polyglot.rs`, `tests/artifact_checks.rs`
and `tests/patch.rs`.

| File | Bytes (hex) | Decoding |
|---|---|---|
| `poly_add64.bin` | `eb0e0091 0000018b c0035fd6 00000000 488d0437 c3` | AArch64: `add x11, x23, #3; add x0, x0, x1; ret; udf #0` (the last 5 bytes are never reached). x86-64: `jmp +0x0e` → 0x10: `lea rax, [rdi+rsi]; ret` (bytes 2..0x10 are never reached). One file, ACCEPT under both `examples/add64/suite.{x86_64,aarch64}.toml` |
| `overlap_add32.bin` | `8d4437ff ebff c0 c3` | x86-64: `lea eax, [rdi+rsi-1]; jmp -1` → 5, inside the `jmp`: `ff c0` = `inc eax; ret`. The 0xff byte is both the jmp displacement and an opcode |
| `dii_lookup.bin` | `1f0400f1 c0000054 00de9bd2 8057b3f2 00cfcaf2 8046e2f2 c0035fd6 400580d2 c0035fd6` | `cmp x0, #1; b.eq 0x1c; movz x0, #0xdef0; movk x0, #0x9abc, lsl #16; movk x0, #0x5678, lsl #32; movk x0, #0x1234, lsl #48; ret` / 0x1c: `movz x0, #42; ret`. The table lives in the MOVZ/MOVK immediates; there is no data segment |
| `add64_nop.bin` | `0000018b 1f2003d5 c0035fd6` | `add x0, x0, x1; nop; ret`: `fixtures/aarch64/add64.bin` padded with a NOP |
| `slot_host.bin` | `090080d2 00000000 c0035fd6` | Prebuilt host: `movz x9, #0; udf #0; ret`. The slot is offset 4, len 4 (the `udf` placeholder) |
| `slot_add64.bin` | `090080d2 0000018b c0035fd6` | The host with the slot filled: `add x0, x0, x1` |
| `add_k.bin` | `00000091 00004091 c0035fd6` | `[[patch]]` template: `add x0, x0, #0; add x0, x0, #0, lsl #12; ret` |
| `add_k_w.bin` | `00000011 00004011 c0035fd6` | Mutant of `add_k.bin` with 32-bit adds (`add w0, w0, ...`): wrong whenever the 64-bit sum differs from the 32-bit one |
| `add_k_movk.bin` | `090080d2 0900a0f2 0900c0f2 0900e0f2 0000098b c0035fd6` | `[[patch]]` template: `movz x9, #0; movk x9, #0, lsl #16; movk x9, #0, lsl #32; movk x9, #0, lsl #48; add x0, x0, x9; ret` |
