# 13 Implementation Report: Binary-Native 10 Approaches

**Implements:** [13-design-review.md](13-design-review.md) §4. The user decided D1–D7 on 2026-11-29: D1 + D2 shifted aarch64 layout + Seatbelt, D3 rlib with a narrow API, D4 (0) ssh-keygen + `scope` digests, D5 Community, D6 max_bytes + AArch64 forbidden words, D7 no macOS CI.
**Range:** `d821f93..` the commit adding this report, on `main` (not pushed). 87 files changed, about +5,600 / −760 lines. No new crate dependencies; `Cargo.lock` and `THIRD_PARTY_NOTICES.txt` are unchanged.
**Host:** Apple M4 Max, macOS 27.2.1, `cargo +1.98.0` (the pinned 1.97.1 is not installed).

Notation: **[V]** verified by a run recorded here; **[U]** not verified.

---

## 1. Result

All ten approaches have a deliverable and dedicated tests, in one test file per workstream.

| | Approach | Deliverable | Dedicated tests | Where verified |
|---|---|---|---|---|
| ① | Apple AMX | `mukoz-emu-icicle` opt-in AMX subset: set / clr, ldx / ldy / stx / sty / ldz / stz, mac16 matrix mode. Run-request field `amx`, sent only for `apple-arm64`. The native-routine runner executes AMX on the CPU. | `tests/amx.rs` (5), `emu-icicle/tests/protocol.rs` (5 new), `tests/native_macos.rs` `amx_routine_runs_natively_inside_the_sandbox`, `amx_emulation_agrees_with_the_hardware` | Emulator tests: host-independent (Mac [V], Linux CI [U]). Hardware differential: Mac [V] |
| ② | Encoding freedom | Suite `[artifact] max_bytes` (`ARTIFACT_TOO_LARGE`) and `sfi_profile = "aarch64-leaf-nopad-v1"` (no NOP / BTI padding), both checked at load | `tests/artifact_checks.rs` (5 of 10) | Mac [V] |
| ③ | Overlap / polyglot | No `src/` change. One polyglot file passes both existing add64 suites; a jump into the middle of an instruction executes as written | `tests/polyglot.rs` (3) | Mac [V] |
| ④ | Silicon probing | `mukoz probe-silicon` (built-in set or `--spec`, policy-gated, stored as `host/silicon-probe.json`) | `tests/probe_silicon.rs` (2 macOS + 1 other hosts) | Mac [V]; the non-macOS test [U] |
| ⑤ | Toolchain-free in-process | Library target (`src/lib.rs`, `mukoz::cli`, `mukoz::api::{check, check_with_options, ...}`). No `inprocess` feature, no C ABI (D3) | `tests/api.rs` (6: CLI/option parity, error parity, loop/platform/SFI/optimize parity, non-gating bench) | Mac [V] |
| ⑥ | Data-in-instruction / patching | A MOVZ/MOVK table fixture (no code change), plus Binding `[[patch]]` (`aarch64_add_imm12`, `aarch64_movz_movk64`, `aarch64_b_imm26`, `u32_le`, `u64_le`) bound to contract inputs. A per-case patched image is shared by the emulated and native executors | `tests/patch.rs` (6), `src/patch.rs` unit tests (4) | Mac [V]; native-routine with `[[patch]]` runs on Linux x86-64 only [U] |
| ⑦ | Fixed-slot surgery | Static slot diff: Suite `[artifact] base` + `slot = { offset, len }` (`SLOT_MISMATCH`) | `tests/artifact_checks.rs` (5 of 10) | Mac [V] |
| ⑧ | Binary-space superoptimisation | `mukoz optimize`: deletion-only greedy search with a scratch store. It writes `--out` only when the final check against the user's store accepts | `tests/optimize.rs` (5) | Mac [V] |
| ⑨ | SFI / constrained decoding | `mukoz sfi check` / `sfi export`: an AArch64 fail-closed allowlist (116 rows) with closed control flow and no x18 / x30 writes, plus `policy_digest`. It is an instruction-subset policy, not memory isolation (ADR-28) | `tests/sfi.rs` (7) | Mac [V] |
| ⑩ | Attestation | `scope` gains `contract_digest`, `binding_digest`, `suite_digest` and `evaluator`. The owner signs the check stdout with `ssh-keygen -Y sign` (docs/08 §8.8). No loader (D4) | `tests/attest.rs` (3) | Mac [V]; Linux needs OpenSSH ≥ 8 on PATH [U] |

Pillar A (macOS aarch64 native-routine) is the basis for ① hardware, ④ and the macOS differential. It has 8 tests in `tests/native_macos.rs` and the macOS probe test in `tests/platform.rs`.

---

## 2. Verification

| Command (macOS arm64, this host) | Passed | Failed |
|---|---|---|
| `cargo +1.98.0 test --release --locked --no-fail-fast` | 128 | 2 (known, below) |
| `cargo +1.98.0 test -p mukoz -p mukoz-emu-icicle --features enterprise --locked --no-fail-fast` (debug, as requested) | 129 | 2 (known, below) |
| `cargo +1.98.0 test --release --locked --offline --no-fail-fast -p mukoz -p mukoz-emu-icicle --features enterprise` | 128 | 2 (known) |
| `cargo +1.98.0 test --release --locked --offline --test native_macos` (after adding the AMX differential) | 8 | 0 |
| `cargo +1.98.0 check --target x86_64-unknown-linux-gnu -p mukoz --tests --no-default-features` (and `--features enterprise`, and `-p mukoz-emu-icicle --tests`) | type-checks, no warnings | — |

- **The two failures are not regressions.** They fail on this Mac at the baseline `d821f93` as well, for environmental reasons, and pass on Linux CI:
  - `dynamic_or_pie_elf_is_refused`: "artifact /bin/true: No such file or directory"; macOS has `/usr/bin/true`, a Mach-O file.
  - `stage3_kernels_hold_only_because_the_checker_is_self`: `HOST_CANNOT_EXECUTE_TARGET×85`, because x86-64 native code cannot run on arm64.
- **Build:** release builds are warning-free.
- **Crash reports:** `~/Library/Logs/DiagnosticReports` had 39 files before and after the full runs, so no new crash report was written.
- **Linux path review:** an independent read-only review compared the Linux x86-64 path against `d821f93`. It found no change that should break CI or alter Linux results:
  - x86 layout values, native setup steps and messages, the seccomp program, and the host probe keys and values are all unchanged.
  - The Unicorn CI job has no address-width assumption (A72 PA range 44 bits; the highest new address is `0x80_7fff_0000`).

  This is from reading the code; it was not run on Linux.
- **Hardware results:**
  - `amx_emulation_agrees_with_the_hardware`: `examples/amx/suite.diff.aarch64_apple.toml` (emulated + native-routine) gets ACCEPT_WITHIN_SCOPE, with `differential.emulated_vs_native-routine` SATISFIED over 257 cases. The wrong-row mutant gets REJECT.
  - WS1-amx's scratch comparison of emulator and M4 Max output found 0 byte mismatches over about 900 sequences, 800 of them random mac16 sequences.
- **⑤ bench** (non-gating, release, 200 warm calls through `mukoz::api::check`):
  - 1 case: p50 0.34 ms, max 0.62 ms.
  - 4 cases: p50 0.55 ms, max 0.79 ms.
- **macOS native cost:** about 5 ms per case, almost all of it `sandbox_init`.

---

## 3. How it was built

- **Phase 0 (Lead, `6d15c3f`):**
  - The CLI moved to `src/cli.rs` and `src/main.rs` calls `mukoz::cli::main()`.
  - Modules stay private in `src/lib.rs`, so dead-code warnings still work (review M2).
  - Stub modules and CLI arms were added for `sfi`, `optimize`, `probe-silicon`, `api` and `patch`, so workstreams did not edit `cli.rs`.
- **Workstreams:** five parallel agents, each in its own git worktree. WS1 was split into native and AMX.

  | Workstream | Branch tip |
  |---|---|
  | WS4 | `6e1ab47` |
  | WS1-amx | `72364c4` |
  | WS2 | `b50103e` |
  | WS3 | `bc31118 … 9e2ef6b` |
  | WS1-native | `cab4746` |

- **Merges:** each branch was merged with `--no-ff`.
  - The only textual conflict was in `src/native.rs` (WS2's patched-image call site against WS1-native's rewrite). It was resolved so `native::run` passes `patch::image_for(...)` to `exec`; both executors run identical bytes.
  - One semantic conflict surfaced on merge: the sfi example-coverage test did not list the new example routines. WS3 fixed it in `5bdd4aa`.
- **Lead decisions during integration:**
  - optimize fails closed (`OPTIMIZE_NOT_ACCEPTED`, nothing written).
  - The emulator's `ENGINE` string is unchanged. It describes the underlying engine, as before; the existing SDIV workaround is not in it either.
  - No separate "print digests" command (docs/08 §8.8).
  - An AMX hardware differential test was added. The docs TODO markers from WS4 were resolved from the workers' reports.

---

## 4. Deviations from the design and the review

| Item | Planned | Implemented | Reason |
|---|---|---|---|
| aarch64 import table | shifted with the layout | stays at `0xf0000` by default; optional `import_table_addr` override (ADR-34) | `examples/link_sum3/sum3_a64.bin` and docs/12 §12.3 address `0xf0000` directly. Keeping `0xf0000` as default preserves backwards compatibility; setting `import_table_addr = 0x80000f0000` enables native macOS mapping |
| Native stub on macOS | x18-based entry/exit (review §3.1) | position-independent stub copied into the sentinel page; x18 unused | macOS zeroes x18 on interrupts: the x18 design crashed in about 1 in 500 cases |
| Native targets on macOS | apple-arm64 and possibly aapcs64 | apple-arm64 only | aapcs64 code may use x18, which macOS does not preserve |
| Native-only apple runs | — | `machine.abi.reserved` NOT_EVALUATED, so native-only suites HOLD; the differential (emulated + native) can ACCEPT | Native execution cannot observe x18; claiming it would over-claim |
| `compare` | — | new NOT_EVALUATED reason `OUTSIDE_NATIVE_ROUTINE_OBSERVATION` | Seatbelt returns EPERM, so native cannot report a forbidden effect; x18 is unobservable |
| Gate capability | Seatbelt | `seatbelt_deny_default`, confirmed when the network, filesystem and fork probes are all confirmed | Needs a network route for the control run; offline it stays unconfirmed (fail-closed) |
| AMX compute op | fma32 (review §3.2) | mac16 | Integer results can be written as a Community contract (IEEE builtins are Enterprise) |
| Binding patch | `[patch]` (review) | `[[patch]]` array | Several fields per template |
| Patch with `sfi_profile` | — | `UNSUPPORTED_FEATURE` | The profile would see the template, not each case's bytes |
| sfi hook name, digest name | `sfi::check`, `sfi_digest` (review) | `sfi::check_bytes`, `policy_digest` | Fixed by the Phase 0 stub |

---

## 5. Unverified and limitations

- **Linux CI has not run**, because pushing needs the user's approval. None of the default, enterprise or Unicorn jobs ran. Only a Linux type-check and a code review were done.
- **`tests/attest.rs`** needs `ssh-keygen -Y` (OpenSSH ≥ 8) on PATH and does not skip without it.
- **The new aarch64 tests have never run on Unicorn.**
- **native-routine with `[[patch]]`** has not been executed: it is a Linux x86-64 path.
- **A Linux aarch64 kernel with a 39-bit address space** cannot map the shifted raw layout for native-process.
- **`sandbox_init` is deprecated**, and its future availability is unknown.
- **Stored regressions in existing `.mukoz` stores** are assumed address-independent; this was not checked against old stores.
- **The sfi rows were checked against LLVM's disassembler** and compiled leaf C code (14 builds), not against the Arm ARM directly. SIMD/FP rows also admit unallocated encodings, which trap when executed. PRFM is over-denied.
- **Scratch-store cleanup after a panic in optimize** is untested.
- **The aarch64 native cross-check in `platform qualify`** is not enabled, because its harness binding is aapcs64.
- **Hardware-specific results** (AMX, Seatbelt, probe classes) come from one M4 Max.

---

## 6. Documentation vs code inconsistencies (not fixed)

1. MONETIZATION.md:101 lists "signed audit trail" as Enterprise Scale, while ⑩ is Community (D5). MONETIZATION.md §3 lists macOS host isolation in Community Core. Licensing text was left unchanged.
2. `emu/PROTOCOL.md` says a fresh engine instance is created for every run, but `mukoz-emu-icicle` reuses one engine per ISA and resets it. Its hello reply omits the `edition` field that is actually sent.
3. `docs/13-binary-native-10-design.md` is superseded by the review and this report in many points: AMX encodings, MAP_JIT, x18 check, `[[targets]]`, `inprocess`, x86 SFI, watermark, loader.
4. The pre-existing items 10–16 of [13-design-review.md](13-design-review.md) §6 are untouched:
   - docs/08 says seccomp "strict mode", but a BPF filter is used.
   - docs/05 says syscall catching is "not initially" supported.
   - docs/04 4.7 example keys are rejected by `deny_unknown_fields`.
   - The regression path layout differs.
   - docs/07 7.3 field names differ.
   - The `method` axis is not emitted.
5. Review §3.1 describes the native exit stub in terms that the x18 finding (§4) made unsound. This report supersedes it.

## 7. Left for the user

- **Push and CI:** nothing was pushed. Linux CI confirmation needs a push ("pushして").
- **Crash reports:** the 15 crash reports from the review experiments (`jit-*`, `amx2-*`, `h-*` `.ips` in `~/Library/Logs/DiagnosticReports/`) were left in place, as instructed.
- **Worktrees:** the five worker worktrees under `.claude/worktrees/` and their `worktree-agent-*` branches remain. Every commit on them is merged into `main`; `git worktree remove` and `git branch -d` would clean them up.
- **Toolchain:** the `x86_64-unknown-linux-gnu` std component was added to the 1.98.0 toolchain for the Linux type-check.
