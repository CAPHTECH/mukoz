# Changelog

## Unreleased — 2026-11-29

Binary-native approaches ①–⑩ as revised by the design review (docs/13-design-review.md,
ADR-26 to ADR-33).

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
