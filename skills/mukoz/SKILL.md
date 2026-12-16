---
name: mukoz
description: "Use Mukoz to verify, compare, repair or optimize AArch64 and x86-64 artifacts against TOML contracts. Covers raw code, ELF object functions, static ELF/Mach-O binaries, instruction counts, secret-dependent traces, stack residue, SFI, patches, Apple AMX, Enterprise SIMD and native cross-checks."
---

# Mukoz Binary Verification & Binary-Native Workflows

Mukoz checks executable artifacts (raw machine-code routines, static ELF/Mach-O binaries, ELF object functions, linked modules) against written TOML contracts and returns machine-readable counterexamples and scope.

## 1. Prerequisites & Core Invariants (Mukoz 0.2.0)

1. **Build the CLI and emulator together.** Choose one build from the repository root.
   ```sh
   # Community
   cargo build --release --locked
   # Enterprise adds IEEE-754 builtins, fold, coverage, x86-64 SIMD/CRC-32C and AArch64 I8MM
   cargo build --release --locked -p mukoz -p mukoz-emu-icicle --features enterprise
   ```
   Use the matching CLI and emulator. Run the examples from the repository root with `target/release` on `PATH`. The CLI looks for `mukoz-emu-icicle` beside itself or on `PATH`. Set `MUKOZ_EMU` to select a different worker, such as the optional Unicorn backend built with `cargo build --release --locked -p mukoz-emu`. A separate emulator process provides crash isolation. Treat untrusted artifacts with care. Use `MUKOZ_PROBE_DEBUG` for host probe diagnostics. The CLI has no `MUKOZ_NO_FALLBACK` switch.
2. **For `check` and `compare`, `ok: true` means the command produced a verdict.**
   - Read `data.assessment.admission`:
     - `ACCEPT_WITHIN_SCOPE`: no property failed on the enumerated scope; still read `scope` and `limitations`.
     - `REJECT`: at least one property was falsified (`data.findings[]`).
     - `HOLD`: inconclusive or blocked (`data.assessment.reasons`); never treat as pass.
   - `release_authorized` is always `false`.
   - Without `--gate`, all three verdicts exit 0. With `--gate`, expect 0 for acceptance, 10 for HOLD and 11 for REJECT. Preserve stdout on nonzero exits. Usage and load errors exit 2, and opening the store can fail with exit 4. CLI syntax errors may print only to stderr.
3. **Keep diagnostics separate from verdicts.** Capstone disassembly in `inspect` and `show` helps locate instructions. The executor determines which instructions ran.
4. **For `consistency`, read `data.verdict`.** With `--gate`, `NO_CONTRADICTION_FOUND` exits 0, `UNDECIDED` exits 10 and `CONTRADICTION` exits 11. This checks contract claims on planned cases. Use `check` to evaluate an artifact. CaDiCaL and xiryu-kernel can be selected with `MUKOZ_SAT_SOLVER` and `MUKOZ_DRAT_CHECKER`.

## 2. Generate-and-Fix Loop

```text
1. Read contract.toml (inputs, state, results, requires, ensures, effects, termination, security)
2. Generate or repair binary bytes
3. Iterate fast:  mukoz check <suite.toml> --artifact <file> --fail-fast --store .mukoz
4. Confirm pass:  mukoz check <suite.toml> --artifact <file> --gate --store .mukoz
5. Inspect:
   - ACCEPT_WITHIN_SCOPE -> check scope & limitations
   - REJECT -> inspect detail.why_false first, recent_instructions, mukoz show <id>, mukoz replay <id> --artifact <file>
   - HOLD   -> check reasons (BUDGET_EXHAUSTED, UNSUPPORTED_DURING_RUN, VACUOUS_SCOPE, NATIVE_NOT_PERMITTED, ENGINE_NOT_QUALIFIED, LOW_ADMITTED_CASES)
     For unsupported instructions look for UNSUPPORTED_INSTRUCTION offsets in reasons. AArch64 may also report the instruction word.
```

Reuse the same `--store` directory. By default, matching regressions run first. Use `cx-...` counterexample IDs for `show`, `replay` and `shrink`. The `reg-...` IDs identify regression cases.

### Compare a candidate with a reference

Put the reference first. Both suites must have the same contract digest. The reference suite supplies the generation plan, supplemented by enabled regressions from the two targets. Use `--ref-artifact` to override the reference and `--artifact` to override the candidate.

```sh
ex=examples/fsl_utf16_pos
mukoz inspect "$ex/optimized.o" --symbol utf16_line_col --disasm
mukoz compare "$ex/suite.baseline_obj.x86_64.toml" "$ex/suite.optimized_obj.x86_64.toml" \
  --max-insn-ratio 0.20 --gate --store .mukoz
```

- Inspect `data.claims[].property` and `evaluation` for `reference/...`, `candidate/...` and `equivalence.outputs`. Equal outputs can coexist with a contract violation on either side. Use the overall admission for the gate.
- Report `data.comparison.cases_compared`, `code_bytes_delta`, `total_insn_ratio` and `max_case_insn_ratio`. The example caps total candidate instructions at 20% of the reference total. Individual cases can exceed that ratio. These are emulated instruction counts. Missing counts provide no speed estimate.
- Enterprise supports `--min-cand-coverage <pct>` in (0, 100]. Inspect `audit.candidate_coverage`, `data.coverage` and `data.warnings`. The gate uses exact byte counts. Community rejects this option.

### Check secret-dependent behavior and stack cleanup

For a routine contract, mark secret inputs or initial state in the existing declarations. Merge this fragment into the contract, keeping its functional claims. Use synthetic test values because findings and the evidence store contain both inputs.

```toml
[inputs]
cond = { type = "bv64", secret = true }

[security]
trace_oblivious = true
stack_secret_free = true
stack_zeroed = false
```

- Include `emulated` in the suite. Native-only runs leave these claims `NOT_EVALUATED`. Process contracts reject the entire `[security]` table, even when empty.
- Both paired checks require a secret. Mukoz tries to vary each secret individually while preserving public values, byte lengths, the filler seed and `requires`. `compare` uses the same pairs on both sides.
- `trace_oblivious` compares stop kind, executed PCs and memory access traces. Inspect `detail.branch_insn` for control flow or `detail.insn` and `detail.access_a` / `detail.access_b` for memory differences when available. Passing covers only the evaluated ISA traces. Hardware timing and speculation remain outside scope.
- `stack_secret_free` compares residual bytes written below entry SP, including the x86-64 red zone. Enable `stack_zeroed` separately to require zero in every written byte on return, even for public saves. This single-case check needs no secret.
- Read `security_pairs_evaluated` and `security_pairs_skipped_no_distinct_secret` under `data.assessment.scope` for `check`, or under its `reference` and `candidate` objects for `compare`. Claims count base cases. A single violating pair fails that case. Zero evaluated pairs leaves paired claims untested.

For a paired violation, take `counterexample_id` from the relevant finding and compare `inputs` with `paired_inputs`. Keep the original artifact available while shrinking.

```text
mukoz show <cx-id> --disasm --store .mukoz
mukoz shrink <cx-id> --budget 40 --store .mukoz
mukoz replay <shrunk-cx-id> --store .mukoz
mukoz replay <shrunk-cx-id> --artifact <fixed-file> --store .mukoz
```

Each paired trial costs two executions, including initial reproduction. Take the new ID from `data.counterexample_id` and check `data.property_now` on both replays. Expect `VIOLATED` on the original. A passing replay covers that recorded pair only. Repeat the full gated check or comparison on the fix. See `tests/security_hygiene.rs` for executable examples.

## 3. CLI Reference

```text
mukoz check <suite.toml> [--artifact <file>] [--module <name>=<file>]... [--fail-fast] [--gate] [--store <dir>] [--policy <policy.toml>]
mukoz compare <ref_suite.toml> <cand_suite.toml> [--ref-artifact <file>] [--artifact <file>] [--max-insn-ratio <ratio>] [--min-cand-coverage <pct>] [--fail-fast] [--gate] [--store <dir>] [--policy <policy.toml>]
mukoz consistency <suite.toml> [--gate] [--store <dir>]
mukoz show <id> [--page <n>] [--disasm] [--store <dir>]
mukoz shrink <counterexample-id> [--budget <executions>] [--store <dir>]
mukoz replay <counterexample-id> [--artifact <file>] [--store <dir>]
mukoz inspect <file> [--symbol <fn>] [--isa <x86_64|aarch64>] [--disasm]
mukoz regressions list <suite.toml> [--store <dir>]
mukoz regressions prune <suite.toml> --case <id> [--store <dir>]
mukoz platform probe | show [--store <dir>]
mukoz platform qualify --isa <x86_64|aarch64> [--store <dir>]
mukoz expr check <expression>
mukoz sfi check <file> [--profile <name>]
mukoz sfi export [--profile <name>]
mukoz optimize <suite.toml> --artifact <seed> [--budget <checks>] [--out <file>] [--store <dir>]
mukoz probe-silicon [--spec <probe.toml>] [--policy <policy.toml>] [--store <dir>]
```

## 4. Binary-Native 10 Approaches Playbook

### ① Undocumented / Vendor Instructions (Apple AMX, I8MM SMMLA & macOS Native)
- **Emulator opt-in (AMX):** AMX is enabled automatically by `mukoz-emu-icicle` only for `apple-arm64` targets (`amx: true` in `mukoz-emu/1`); `aapcs64` leaves AMX words undefined. Supported subset (`0x00201000 | op << 5 | operand`, `op` `0..=22`): `set` (`0x00201220`), `clr` (`0x00201221`), `ldx`/`ldy` (64-byte single and 128-byte pair loads; no alignment requirement, register wrap), `stx`/`sty`/`ldz`/`stz` (basic operand bits; pair stores stay undefined/`HOLD`), `fma32` (op 12, matrix mode, f32 lanes, single-rounding FMA, default NaN), `fma16` (op 15, f16 and f32 Z modes), and `mac16` (matrix mode, 16-bit integer lanes). See `examples/amx/` (`suite.fma32*.toml`, `suite.fma16*.toml`, `suite.diff.aarch64_apple.toml`).
- **AMX return check:** Returning with AMX still enabled (missing `clr`) stops and is judged as `machine.abi.reserved` **`VIOLATED`** with reason **`AMX_LEFT_ENABLED`**.
- **I8MM `SMMLA` / `USMMLA` / `UMMLA` (Enterprise SLEIGH):** Built with `-p mukoz -p mukoz-emu-icicle --features enterprise`, modeling 32-bit wrapping `2x8 x 8x2` integer matrix multiply-accumulate (`examples/smmla/`).
- **macOS `native-routine` (Seatbelt):** Requires `aarch64/raw/apple-arm64/none` and a matching `policy.toml` (`seatbelt_deny_default` + `process_isolation` + `resource_limits`). Because the Darwin kernel zeroes `x18`, native-only runs leave `machine.abi.reserved` `NOT_EVALUATED` (`HOLD`); pair `emulated` + `native-routine` in a differential suite (`examples/amx/suite.diff.aarch64_apple.toml`, `examples/smmla/suite.diff.aarch64_apple.toml`) for `ACCEPT_WITHIN_SCOPE`.

### ② Encoding Freedom (Load-Time Size & NOP-Free Constraints)
Add optional constraints in `suite.toml` under `[artifact]`:
```toml
[artifact]
path = "build/kernel.bin"
max_bytes = 64
sfi_profile = "aarch64-leaf-nopad-v1"   # or "aarch64-leaf-v1", "aarch64-apple-amx-leaf-v1"
```
- Fails at load time (`ok: false`, exit 2) with `ARTIFACT_TOO_LARGE` or `SFI_VIOLATION` (`aarch64-leaf-nopad-v1` and `aarch64-apple-amx-leaf-v1` ban NOP and BTI padding words).

### ③ Overlapping Instructions & Multi-ISA Polyglot
- Mid-instruction jumps (e.g., x86-64 jumping into immediate/displacement bytes) execute faithfully without linear-disassembly assumptions.
- Validate a single polyglot `.bin` across two existing per-ISA suites (`suite.aarch64.toml` and `suite.x86_64.toml`) with `--artifact <polyglot.bin>`.

### ④ Black-Box Silicon Probing (`probe-silicon`)
```sh
mukoz probe-silicon [--spec <probe.toml>] [--policy <policy.toml>] [--store .mukoz]
```
- Executes probe word sequences inside the isolated native child (policy-gated via `native-routine` permit on macOS arm64) and records classifications into `host/silicon-probe.json`.

### ⑤ Fast Warm Verification & Rust Library (`mukoz::api::check`)
- `mukoz::api::check(suite: &Path, artifact: Option<&Path>, store: &Path) -> anyhow::Result<serde_json::Value>` reuses the persistent `mukoz-emu-icicle` worker across calls inside one Rust process (returns the same `data` object as `mukoz check`; warm 1-case checks run sub-millisecond on M4 Max).
- Set `$MUKOZ_EMU` if the library caller's binary does not sit next to `mukoz-emu-icicle` or on `PATH`.

### ⑥ Data-in-Instruction & Parameterized Patching (`[[patch]]`)
- **Data-in-Instruction:** Hold lookup tables inside `MOVZ`/`MOVK` immediates with no `.rodata` (`examples/dii_lookup/`).
- **Parameterized template patching:** Declare `[[patch]]` entries in `binding.toml`:
  ```toml
  [[patch]]
  offset = 4
  encoding = "aarch64_add_imm12"   # or aarch64_movz_movk64, aarch64_b_imm26, u32_le, u64_le
  value = "input.k"
  ```
  - Template classes are verified fail-closed at load time (`BINDING_MISMATCH` on mismatch; out-of-range case values yield `HOLD`).
  - Incompatible with `sfi_profile` and `native-process` (`UNSUPPORTED_FEATURE` / `BINDING_MISMATCH`).

### ⑦ Fixed-Slot Binary Surgery (`base` + `slot`)
In `suite.toml` `[artifact]`:
```toml
[artifact]
path = "build/patched.bin"
base = "prebuilt/host.bin"
slot = { offset = 0x40, len = 16 }
```
- Enforces identical file length and byte-for-byte identity outside `[offset, offset + len)` at load time (`SLOT_MISMATCH` on any out-of-slot diff or length mismatch; `USAGE` if `slot` exceeds `base` or one key is omitted).

### ⑧ Binary-Space Superoptimization (`optimize`)
```sh
mukoz optimize <suite.toml> --artifact <seed.bin> [--budget 200] --out <best.bin> [--store .mukoz]
```
- Accepts AArch64 raw routines at entry offset `0` (`UNSUPPORTED_FEATURE` otherwise).
- Seed must pass `ACCEPT_WITHIN_SCOPE` (`SEED_NOT_ACCEPTED` otherwise).
- Greedily deletes 32-bit instruction words against a scratch store, then re-checks the winner against `--store`; writes `--out` only if that final check gets `ACCEPT_WITHIN_SCOPE` (`OPTIMIZE_NOT_ACCEPTED` otherwise).

### ⑨ AArch64 Instruction-Subset Policy (`sfi`)
```sh
mukoz sfi check <file.bin> [--profile aarch64-leaf-v1 | aarch64-leaf-nopad-v1 | aarch64-apple-amx-leaf-v1]
mukoz sfi export [--profile aarch64-leaf-v1 | aarch64-leaf-nopad-v1 | aarch64-apple-amx-leaf-v1]
```
- `sfi check` exits `0` when all words are admitted, `1` on `SFI_VIOLATION`, `2` on I/O or unknown profile.
- `sfi export` prints the canonical allowlist table (`rows`: `class`, `mask`, `value`, `gpr_destination_fields`, `branch`) and its SHA-256 `policy_digest`.
- `aarch64-apple-amx-leaf-v1` extends `aarch64-leaf-nopad-v1` with the 11 modelled Apple AMX words (`amx.set`, `amx.clr`, `amx.ldx`, `amx.ldy`, `amx.stx`, `amx.sty`, `amx.ldz`, `amx.stz`, `amx.fma32`, `amx.mac16`, `amx.fma16`). `amx.*` words read their operand from `Xn` and write no GPR; `set`/`clr` balance and operand bit validity remain runtime checks via `mukoz check`.
- **Scope:** Closed control flow (no `x18`/`x30` writes, direct branches within `[0, len)`, final word `B` or `RET`, leaf routines only). It is an **instruction-subset policy, not memory isolation** (ADR-28).

### ⑩ Owner Attestation (Minimal TCB via `ssh-keygen`)
1. Run `mukoz check suite.toml --artifact build/kernel.bin --gate > check.json` and proceed **only** if exit code is `0` (`ACCEPT_WITHIN_SCOPE`).
2. Outside the generating agent's key reach, sign the exact stdout bytes:
   ```sh
   ssh-keygen -Y sign -f ~/.ssh/owner_ed25519.pub -n mukoz-attestation check.json
   ```
3. Verify before loading:
   ```sh
   ssh-keygen -Y verify -f allowed_signers -I owner@example.com -n mukoz-attestation -s check.json.sig < check.json
   ```
   Then match `data.assessment.admission == "ACCEPT_WITHIN_SCOPE"`, `scope.artifact.digest` (and `scope.modules[].digest`), `scope.target`, `scope.contract_digest`, `scope.binding_digest`, `scope.suite_digest`, `scope.evaluator`, and `data.assessment.limitations`.

## 5. Guest Memory Layout & Pitfalls

| ISA | Code Base | Data Base | Page Size | Import Table (Link Modules) |
| :--- | :--- | :--- | :--- | :--- |
| `x86_64` | `0x100000` | `0x10000000` | 4 KiB | `0xf0000` |
| `aarch64` | `0x80_0010_0000` | `0x80_1000_0000` | 16 KiB | `0xf0000` (emulated only on macOS) |

- Upper bits of narrow (8/16/32-bit) inputs contain garbage; always use exact width instructions (`w`-registers / 32-bit ops).
- **AArch64 `v0..v31` nonzero initialization:** All 128 bits of `v0..v31` start at nonzero per-case values (SplitMix64 filler stream; `d<n>` is the low 64 bits and `q<n>_hi` the high 64 bits; `d8..d15` preserve callee-saved ABI checks) in both `emulated` and macOS `native-routine`. Missing full-128-bit accumulator initialization (forgetting `movi v0.2d, #0` or zeroing only the low 64 bits) causes `REJECT` (`examples/vec_acc/`). On x86-64, XMM/YMM registers are not yet pre-filled.
- Default region placement is `"varied"` per case; never hardcode buffer alignment unless the Binding guarantees it.
- Keep `Contract` ISA-independent; put artifact checks (`max_bytes`, `sfi_profile`, `base`, `slot`) in `Suite` `[artifact]` and per-case patch expressions in `Binding` `[[patch]]`.
