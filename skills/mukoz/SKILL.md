---
name: mukoz
description: "Verify raw machine-code routines, static ELF/Mach-O executables, and binary patches against TOML contracts using Mukoz. Use when generating, repairing, superoptimizing, SFI-checking, patching, probing, or attesting raw AArch64/x86-64 machine code without trusting an assembler or linker, including Apple AMX (fma32/fma16/mac16/pair loads), Enterprise I8MM (SMMLA/USMMLA/UMMLA), and macOS Seatbelt native-routine cross-checks."
---

# Mukoz Binary Verification & Binary-Native Workflows

Mukoz checks executable artifacts (raw machine-code routines, static ELF/Mach-O binaries, ELF object functions, linked modules) against written TOML contracts and returns machine-readable counterexamples and scope.

## 1. Prerequisites & Core Invariants

1. **Build both binaries together** from `mukoz/`:
   ```sh
   cargo build --release --locked
   # For Enterprise features (IEEE-754 builtins incl. f32_to_f16, fold, coverage, and I8MM SMMLA/USMMLA/UMMLA SLEIGH):
   cargo build --release --locked -p mukoz -p mukoz-emu-icicle --features enterprise
   ```
   `mukoz` runs `mukoz-emu-icicle` (resolved via `$MUKOZ_EMU`, sibling directory next to the executable, or `PATH`) as an isolated child process. `mukoz` reads `MUKOZ_EMU`, `MUKOZ_SAT_SOLVER`, `MUKOZ_DRAT_CHECKER` (programs of `consistency`) and `MUKOZ_PROBE_DEBUG` only; there is no `MUKOZ_NO_FALLBACK` (unsupported instructions and features always fail closed to `HOLD`).
2. **Never confuse `ok: true` with passing:**
   - Read `data.assessment.admission`:
     - `ACCEPT_WITHIN_SCOPE`: no property failed on the enumerated scope; still read `scope` and `limitations`.
     - `REJECT`: at least one property was falsified (`data.findings[]`).
     - `HOLD`: inconclusive or blocked (`data.assessment.reasons`); never treat as pass.
   - `release_authorized` is always `false`.
   - Exit codes: `0` = verdict produced (`--gate` overrides: `0` = `ACCEPT_WITHIN_SCOPE`, `10` = `HOLD`, `11` = `REJECT`), `2` = usage/load/contract error (`ok: false`), `4` = store error.
3. **Diagnostic vs verdict separation:** Capstone (`--disasm` in `mukoz show`) is diagnostic only and never affects verdicts.

## 2. Generate-and-Fix Loop

```text
1. Read contract.toml (inputs, state, results, requires, ensures, effects, termination)
2. Generate or repair binary bytes
3. Iterate fast:  mukoz check <suite.toml> --artifact <file> --fail-fast --store .mukoz
4. Confirm pass:  mukoz check <suite.toml> --artifact <file> --gate --store .mukoz
5. Inspect:
   - ACCEPT_WITHIN_SCOPE -> check scope & limitations
   - REJECT -> inspect detail.why_false first, recent_instructions, mukoz show <id>, mukoz replay <id> --artifact <file>
   - HOLD   -> check reasons (BUDGET_EXHAUSTED, UNSUPPORTED_DURING_RUN, VACUOUS_SCOPE, NATIVE_NOT_PERMITTED, ENGINE_NOT_QUALIFIED, LOW_ADMITTED_CASES)
     UNSUPPORTED_DURING_RUN comes with `UNSUPPORTED_INSTRUCTION at <offset>, word <word>: ...` lines naming each instruction to replace
```

Keep reusing the same `--store` directory so earlier counterexamples (`reg-...`) run first as regression cases.

## 3. CLI Reference

```text
mukoz check <suite.toml> [--artifact <file>] [--module <name>=<file>]... [--fail-fast] [--gate] [--store <dir>] [--policy <policy.toml>]
mukoz consistency <suite.toml> [--gate] [--store <dir>]
mukoz show <id> [--page <n>] [--disasm] [--store <dir>]
mukoz shrink <counterexample-id> [--budget <executions>] [--store <dir>]
mukoz replay <counterexample-id> [--artifact <file>] [--store <dir>]
mukoz inspect <file>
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
