# Changelog

## Unreleased

- `examples/xiryu_bridge`: a xiryu model drives the `checked_inc` routine through `mukoz check`, on
  x86-64 and AArch64 (`tests/xiryu_bridge.rs`; the full example needs the `xiryu` CLI).

## 0.2.0 — 2026-12-17

- `compare` checks output equivalence across artifacts and reports code size and dynamic
  instruction counts. Use `--max-insn-ratio` for a performance gate. `inspect --disasm`
  shows instructions, and ELF objects can reference local read-only data.
- Mukoz Enterprise adds comparative coverage, the `--min-cand-coverage` gate and
  x86-64 128-bit SIMD and CRC-32C support in the Icicle emulator.
- `compare` checks both artifacts against the same security pairs. Regression records preserve
  both inputs and their shared seed. `shrink` and `replay` support paired violations.
- The optional Unicorn emulator uses the Haswell CPU model on x86-64 so the UTF-16
  line and column example can run its `POPCNT` and `SHRX` instructions.

- 2026-12-17: `[security]` routine contract hygiene checks (`trace_oblivious`, `stack_secret_free`,
  `stack_zeroed`) and `secret = true` input/state declarations, backed by optional `trace`
  (`"hash"` / `"full"`) and `stack_watch` extensions in `mukoz-emu/1` (`mukoz-emu-icicle` and
  `mukoz-emu`), catching compiler-introduced secret branches/pointer selection, secret-indexed
  lookups, CWE-14 removed wipes, and stack/red-zone secret spills (`tests/security_hygiene.rs`).

- AArch64 guest layout shifted to ≥ `0x80_0000_0000` with 16 KiB pages for every executor;
  `native-routine` for AArch64 routines on macOS arm64 in a forked child under Seatbelt
  (no `MAP_JIT`); verified on a developer Mac only. Addresses in AArch64 diagnostics change.
- Mukoz is also an rlib: `mukoz::cli` and a narrow `mukoz::api`; no in-process emulator, no C ABI.
- New commands: `sfi check` / `sfi export` (AArch64 instruction-subset / closed-control-flow
  policy, profiles `aarch64-leaf-v1` and `aarch64-leaf-nopad-v1`; no memory isolation),
  `optimize` (deletion-only greedy search with `check` as the oracle), `probe-silicon`
  (`host/silicon-probe.json`).
- Suite `[artifact]` load-time checks `max_bytes`, `sfi_profile`, `base` + `slot`; Binding
  `[[patch]]` per-case instruction-field patching (`aarch64_add_imm12`, `aarch64_movz_movk64`,
  `aarch64_b_imm26`, `u32_le`, `u64_le`).
- Opt-in Apple AMX subset in `mukoz-emu-icicle` (run-request field `amx`, sent for
  `apple-arm64` only). 2026-11-30: `fma16` (op 15, f16 or, with bit 62, f32 Z), measured on an
  M4 Max and admitted by `aarch64-apple-amx-leaf-v1` (`amx.fma16`; the profile digest changes);
  Enterprise contract builtin `f32_to_f16` (AArch64 `FCVT` rules, round to nearest even).
- `check` output: `scope` gains `contract_digest`, `binding_digest`, `suite_digest` and
  `evaluator` (additive). The owner may sign the exact output with `ssh-keygen -Y sign -n
  mukoz-attestation`; Mukoz has no signing command and no loader (docs/08 §8.8).
- 2026-12-03 (Phase 8 feedback, exp8/results/PHASE8_REPORT.md):
  - Fix: `UMINV`/`SMINV`/`SMAXV` (every form), `UMAXV` and the 64-bit `CMEQ` forms left the rest of
    the vector register unchanged in the emulator (the hardware zeroes it). A routine that reads the
    whole register (`fmov w, s` after `umaxv b`) got wrong results: with the Community SLEIGH tree
    the correct Phase 8 `find_byte` reference was REJECTed, and `uminv` diverged from the hardware
    under both editions. Also `CMEQ` (zero) `.4S` compared 16-bit lanes (Community) and
    `CMEQ Dd, Dn, #0` was an engine error (HOLD); `CMEQ` (zero) handed its helper a constant
    that icicle read past its end (a debug build of the emulator panicked: ENGINE_ERROR, HOLD).
    Fixed in both SLEIGH trees.
  - Enterprise SLEIGH: `SLI` (`.16B`, `.8B`), `CMHI` (register, `.8B`), `RSHRN` (`.8B`),
    `UMAXP`/`UMINP` (`.16B`), `TBL`/`TBX` with 2–4 table registers (`.16B`). Each idiom is checked
    byte for byte against an M4 Max (`tests/neon_idioms.rs`, 72 idioms).
  - `check`: a HOLD for an unsupported instruction adds one `reasons` line per instruction:
    `UNSUPPORTED_INSTRUCTION at <offset>, word <AArch64 word>: stopped <n> cases (first <case>;
    <input ranges>)`. The `invalid_instruction` stop gains `word` (AArch64).
  - `examples/strict_bounds`: the Phase 8 `find_byte` / `utf8_validate` contracts and suites, the
    references and the page-safe over-read mutants M2, M3, M3b (REJECTed for
    `machine.memory.access`; they pass native execution, `tests/strict_bounds.rs`).
- 2026-12-12 fix: a helper program (`mukoz-emu-icicle`, `cadical`, `xiryu-kernel`) found next to mukoz or
  on PATH must be executable; a non-executable file of that name is skipped, as by `command -v`.
- 2026-12-12 fix: an `[[ensures]]` whose id starts with `frame.` is refused at load (`CONTRACT_GAP`).
  Its property name `<contract>/frame.<state>` equalled that of the frame claim of an unmodified
  state, and the frame claim was never assessed: `check` gave ACCEPT_WITHIN_SCOPE to an artifact
  that changed that state when the ensures held. A contract using such an id must rename it.
- 2026-12-12 (ADR-35, amends ADR-16): new command `consistency <suite.toml> [--gate] [--store]`
  and `mukoz::api::consistency`. Per planned case, whether the contract's ensures and frame claims
  contradict each other; `CONTRADICTION` only with an UNSAT certificate of a minimal claim set
  accepted by `xiryu-kernel`, otherwise `NO_CONTRADICTION_FOUND` or `UNDECIDED`. Needs the external
  programs `cadical` and `xiryu-kernel` (`MUKOZ_SAT_SOLVER`, `MUKOZ_DRAT_CHECKER`); without them
  the verdict is `UNDECIDED`. No other command changes.
- 2026-12-12 fix: when `consistency` is terminated (Ctrl-C, SIGTERM, SIGHUP, or SIGKILL, e.g. by a
  caller's timeout), the solver and checker it runs, with anything they started, and its private
  proof directory (up to 128 MiB) no longer outlive it. `xiryu-kernel` has no time limit of its
  own and kept running. Each call's process group is now led by a `/bin/sh` guard that kills the
  group when mukoz ends; a second guard removes the directory. mukoz still ends with the signal's
  status.
- 2026-12-12 fix: `native-routine` runs on several threads of one process (`mukoz::api` callers)
  could report into each other's result page: one got an engine error (a HOLD, or a failed
  native cross-check in the x86_64 engine qualification). Each child now reports to its own caller.
- 2026-12-12 fix (`mukoz-emu`, Unicorn): a data read that crosses a page was also reported as the
  two aligned reads Unicorn splits it into, so an in-bounds read across a page boundary near a
  region's edge could be a `machine.memory.access` violation (the Phase 8 `find_byte` reference was
  REJECTed with the Unicorn emulator). The read is now checked once, as the guest issued it.

## 0.1.0 — 2026-10-05

First public version. Linux x86-64 host (Tier 1, docs/09 §9.8).

- Contract language: typed expressions over bitvectors, bools and byte strings; `requires`,
  `ensures`, frame conditions, bounded `forall` / `count` / `join`; allowed effects; termination.
- Bindings for x86-64 SysV and AArch64 (AAPCS64, Apple arm64) routines, memory regions with access
  rights, Linux processes (argv, stdin, files, stdout / stderr, exit status), Mach-O arm64
  executables, ELF relocatable-object functions, and link files with boundary monitors that
  assign blame between caller and callee.
- Case generation: boundary-value Cartesian product, random cases, weighted byte pieces, derived
  inputs, varied region alignment; regression cases stored per contract and target.
- Executors: `emulated` (a separate emulator program over the protocol `mukoz-emu/1`: icicle-emu
  in `mukoz-emu-icicle` by default, or Unicorn 2.1.1 in the optional GPL program `mukoz-emu`)
  gated by a per-host engine qualification;
  `native-routine` and `native-process` inside a probed sandbox, only where an owner's policy
  allows (a trial zone or an explicit digest); differential tests between emulated and native
  execution.
- Evidence store, `show` (paged, optional disassembly), `replay`, `shrink`, `regressions`,
  `inspect`, `platform probe / show / qualify`, `expr check`; JSON output with a stable envelope.
- Self-check (docs/09 §9.6): Mukoz's own kernels checked as routines on both ISAs, the static
  CLI checked as a process, checker independence recorded in every assessment.
- Licenses: `mukoz` and `mukoz-emu-icicle` under MIT OR Apache-2.0 (the embedded Ghidra
  specifications under Apache-2.0); `mukoz-emu` (optional, built only
  with `-p mukoz-emu`) under GPL-2.0-or-later. A default build contains no GPL code.
