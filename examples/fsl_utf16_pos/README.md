# `fsl_utf16_pos`: Binary-First Super-Optimization Fed Back into Safe Rust

This example demonstrates a closed-loop workflow between raw x86-64 machine code and safe Rust
(`#![forbid(unsafe_code)]`) on a hot-path kernel from `fsl-lsp`
(`fsl_lsp::index::position_at_offset`, which converts a byte offset in a UTF-8 specification into
an LSP 0-indexed `(line, utf16_character)` pair on every diagnostic, semantic token, hover, and
symbol span):

1. **Specify once (`contract.toml`).** Model the exact RFC 3629 UTF-8 validity precondition
   (`requires: valid_utf8`) and the packed `(utf16_column << 32) | line` postconditions
   (`ensures: line_count`, `utf16_column`) without trusting any compiler or standard library.
2. **Hyper-accelerate in raw x86-64 machine code (`utf16_line_col.x86_64.bin`).** Scan backward
   from the cursor in 16-byte SSE2 chunks (`pcmpeqb`, `pcmpgtb`, `pmaxub`, `pmovmskb`, `bsr`,
   `shrx`, `popcnt`) so UTF-16 column decoding stops at the last `'\n'` and Phase 2 only counts
   `0x0a` bytes (`64 B/iter` unrolled SSE2 + `popcnt`). Verify against `contract.toml` in both
   `emulated` and `native-routine`.
3. **Feed the algorithm back into `#![forbid(unsafe_code)]` Rust (`optimized.rs` -> `optimized.o`).**
   Translate the 2-phase backward architecture into 100% safe, zero-`unsafe` borrow-free 64-bit
   SWAR over `slice::as_rchunks::<8>()` and `slice::as_chunks::<4>()` with a 16-bit lane horizontal
   reduction (`sum_bytes_wide_u64`, zero overflow up to `8 * 255 = 2,040 <= 65,535` per 252-word /
   2,016-byte block), compiled directly with `rustc --edition=2024 -C opt-level=3 --emit=obj`.
4. **Catch subtle SWAR bugs before shipping (`naive_swar_bug.o` and dense-newline boundary).**
   - The classic Mycroft zero-byte SWAR formula `((x - 0x01..01) & !x & 0x80..80)` suffers a
     cross-byte borrow when `0x0a` (`'\n'`) is immediately followed by `0x0b` (`'\v'`, because
     `0x0b ^ 0x0a == 0x01`). Mukoz loads `naive_swar_bug.o` (including its `.rodata.cst16`
     constants), rejects it with counterexample `input.src = hex"0a0b414243444546"`, and stores
     that counterexample as a permanent regression case.
   - Each suite also includes a `300`-consecutive-`0x0a` (`"0a" * 300`) dense-newline boundary
     value. An earlier revision that reduced the 252-word accumulator with an 8-bit horizontal
     multiply-sum (`sum_bytes_u64`) silently overflowed `u8` at `>= 256` newlines per block
     (`300 % 256 == 44`) and passed the original 371-case suite with `ACCEPT_WITHIN_SCOPE` until
     this adversarial boundary case was added. Replacing that reduction with `sum_bytes_wide_u64`
     eliminates the overflow for all block densities (`0..=2,016` newlines per 2,016-byte block).
5. **Prove bit-exact equivalence in scope and gate instruction reduction (`mukoz compare`).**
   - `mukoz compare` between `utf16_line_col.x86_64.bin` (raw `.bin`) and `optimized.o` (ELF `.o`
     with three `R_X86_64_PC32` `.rodata.cst16` relocations resolved automatically) verifies
     `equivalence.outputs: SATISFIED_IN_SCOPE` across all 373 cases.
   - `mukoz compare` between `baseline.o` (original `str::chars()` loop) and `optimized.o` with
     `--max-insn-ratio 0.20 --gate` verifies both bit-exact equivalence within scope and a
     **7.15x reduction** in total dynamic instructions across the 0..512-byte suite
     (`total_insn_ratio = 0.1399`, exit code `0`).

## Files

| File | Role |
|---|---|
| `contract.toml` | ISA-independent contract `fsl.lsp.utf16_line_col` (`valid_utf8` `requires`, `line_count` & `utf16_column` `ensures`) |
| `binding.raw.x86_64.toml` | SysV x86-64 binding for raw `.bin` (`rdi = addr(src)`, `rsi = len(input.src)`, `rax = result.pos`) |
| `binding.obj.x86_64.toml` | SysV x86-64 binding for ELF64 relocatable `.o` (`object_symbol = "utf16_line_col"`) |
| `utf16_line_col.x86_64.s`, `.bin` | 424-byte (116-instruction) 2-phase SSE2 + `pmovmskb` + `bsr`/`shrx`/`popcnt` routine |
| `baseline.rs`, `baseline.o` | Original `fsl-lsp` scalar `str::chars()` UTF-8 decoder (`204` code bytes, `57` instructions) |
| `optimized.rs`, `optimized.o` | `#![forbid(unsafe_code)]` 2-phase borrow-free 64-bit SWAR with 16-bit lane sum (`2,243` code bytes + `48` bytes `.rodata.cst16`) |
| `naive_swar_bug.rs`, `naive_swar_bug.o` | Buggy Mycroft `haszero` SWAR mutant (`REJECT` on `0a0b414243444546`) |
| `suite.{raw,diff.raw,baseline_obj,optimized_obj,naive_bug_obj}.x86_64.toml` | Deterministic 373-case verification suites (`len` 0..512 bytes: ASCII, 2/3/4-byte UTF-8, `0x0a`/`0x0b` edges, `300`-byte dense-`0x0a` boundary) |
| `build.sh` | Rebuilds `.bin` and `.o` artifacts with `as`, `objcopy`, and `rustc -C opt-level=3 --emit=obj` |

## Run the Pipeline

```sh
# 1. Inspect and disassemble both the raw .bin and the relocated Rust ELF .o symbol
./target/release/mukoz inspect examples/fsl_utf16_pos/utf16_line_col.x86_64.bin --isa x86_64 --disasm
./target/release/mukoz inspect examples/fsl_utf16_pos/optimized.o --symbol utf16_line_col --disasm

# 2. Check individual artifacts (including automatic .rodata.cst16 R_X86_64_PC32 relocation on .o)
./target/release/mukoz check examples/fsl_utf16_pos/suite.raw.x86_64.toml
./target/release/mukoz check examples/fsl_utf16_pos/suite.optimized_obj.x86_64.toml

# 3. Catch the Mycroft SWAR cross-byte borrow bug (0x0a followed by 0x0b)
./target/release/mukoz check examples/fsl_utf16_pos/suite.naive_bug_obj.x86_64.toml --fail-fast
# -> "admission": "REJECT", input.src = hex"0a0b414243444546"

# 4. Cross-format equivalence: raw x86-64 .bin vs safe Rust ELF .o
./target/release/mukoz compare \
  examples/fsl_utf16_pos/suite.raw.x86_64.toml \
  examples/fsl_utf16_pos/suite.optimized_obj.x86_64.toml --gate

# 5. Performance regression gate: baseline Rust .o vs optimized safe SWAR Rust .o (<= 0.20x insns)
./target/release/mukoz compare \
  examples/fsl_utf16_pos/suite.baseline_obj.x86_64.toml \
  examples/fsl_utf16_pos/suite.optimized_obj.x86_64.toml \
  --max-insn-ratio 0.20 --gate
```

## Results Summary

| Artifact | Format | Code Bytes | Suite Dynamic Insns (373 cases, 0..512 B) | Dynamic Insns at 1,024 B | 27.5 KB `fsl` Spec Latency (2,179 queries/pass) |
|---|---|---:|---:|---:|---:|
| `baseline.o` (`str::chars()`) | ELF64 `.o` | 204 B | 1,042,973 (`median 2,840`) | 12.95 insns/B (`13,265`) | 12.162 ms/pass (`1.00x`) |
| `optimized.o` (safe borrow-free SWAR) | ELF64 `.o` + `.rodata.cst16` | 2,243 B | 145,944 (`median 397`, **`0.1399x`**) | 1.08 insns/B (`1,102`, **`12.04x` fewer**) | 0.983 ms/pass (**`12.38x` faster**) |
| `utf16_line_col.x86_64.bin` (SSE2 + `popcnt`) | Raw `.bin` | 424 B | 75,291 (`median 198`, **`0.0722x`**) | 0.46 insns/B (`474`, **`27.99x` fewer**) | 0.446 ms/pass (**`27.25x` faster**) |
| `naive_swar_bug.o` (Mycroft `haszero`) | ELF64 `.o` + `.rodata.cst16` | 1,161 B | **`REJECT`** on case 4 (`0a0b414243444546`) | — | — |

### Scope & Benchmark Notes

- **Guarantee scope (`ACCEPT_WITHIN_SCOPE`):** Mukoz verifies the compiled `.o`/`.bin` artifact over
  the finite generated suite (`enumerated_cases_not_exhaustive`, `max_len = 512`), checking ABI
  preservation, 1-byte-granular memory bounds, postconditions, and dynamic instruction budgets. It
  is **not** an exhaustive all-input proof: as the dense-newline `u8` overflow regression showed,
  bugs inside executed instructions can escape a finite suite unless adversarial block-boundary
  inputs (such as `"0a" * 300`) are included or paired with algorithmic equivalence proofs /
  fuzzing over larger lengths (up to and beyond the 2,016-byte SWAR block boundary).
- **Wall-clock microbenchmark conditions:** Measured on `AMD Ryzen 9 9955HX` (`Linux 6.12.115+deb13.1-cloud-amd64`),
  artifacts compiled with `rustc 1.99.1 (58cf8f9c3 2026-10-13)` (`-C opt-level=3 -C panic=abort`),
  linking the exact `.o` symbols into a C harness (`cc -O3`), median of 11 trials across a synthetic
  27,528-byte mixed ASCII/Japanese/emoji FSL spec (`2,179` UTF-8 boundary offsets per pass,
  L1-cache-resident). Microbenchmark speedups measure this isolated position-lookup kernel, not
  end-to-end LSP request latency.
