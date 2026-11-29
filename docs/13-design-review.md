# 13 Design Review: Binary-Native 10 Approaches

**Reviews:** `docs/13-binary-native-10-design.md` (untracked draft, 2026-11-29)
**Method:** four parallel read-only reviewers (WS1–WS4 scopes) plus Lead spot checks against the code. Every
experiment ran outside the repository (session scratchpad) on an Apple M4 Max, macOS 27.2.1, `cargo +1.98.0
--offline`. No repository file was changed apart from this document.
**Status:** Phase 1 output. Phase 2 (implementation) waits for the user's decisions in §5.

Notation: **[V]** verified by running something or by reading the cited code; **[A]** assumption or estimate.

---

## 1. Verdict

The ten goals can all get a deliverable and a dedicated test, but the design as written cannot be built as
specified. Its foundations conflict with the platform and with existing decisions:

1. **The native layout cannot exist on macOS arm64.** Every fixed address is below 4 GiB, which the OS reserves.
2. **macOS has no seccomp, so the existing gate refuses every native-routine run.**
3. **⑨ "SFI" is not sound.** On AArch64, `mov x30, xN; ret` is an arbitrary jump. On x86, linear sweep contradicts ③.
4. **⑩'s loader contradicts ADR-13/15, docs/03 §3.6 and docs/08.** Placing attestation in Community contradicts MONETIZATION.md.
5. **Several mechanisms are unnecessary.** Measurement or the existing code already covers ③ `[[targets]]`, ⑤ `inprocess`, MAP_JIT and spawning a fresh child.
6. **The "zero contention" ownership table does not hold.** spec.rs, run.rs, judge.rs, main.rs, emu.rs and native.rs are each needed by two or more workstreams.

The revised plan (§4) keeps all ten approaches and removes about half of the proposed new code.

---

## 2. Critical findings (BLOCKER)

| # | Finding | Evidence | Change |
|---|---|---|---|
| B1 | All addresses the executors use are < 4 GiB: `STACK_TOP 0x7fff0000`, `REGION_BASE 0x20000000`, `SENTINEL 0x0dead000` (`src/emu.rs:21-24`), `CODE_BASE 0x100000`, `DATA_BASE 0x10000000` (`src/image.rs:11,19`), `CTX` (`src/native.rs:22`). macOS arm64 reserves that range as `__PAGEZERO`. | [V] `otool -l target/release/mukoz`: `__PAGEZERO vmsize 0x100000000`. [V] `MAP_FIXED` at those addresses fails with EINVAL/ENOMEM. A binary linked with `-pagezero_size 0x4000` is killed at exec (137). `mach_vm_allocate(FIXED)` fails below 0x80_0000_0000 and succeeds at or above it. | One shifted **aarch64** layout (≥ 0x80_0000_0000, 16 KiB pages) for **every** executor, emulated included, so the emulated/native same-address comparison (docs/06 6.8) still holds. The x86 layout stays (its trampoline uses disp32 `[0x0deaf000]`). |
| B2 | macOS has no `MAP_FIXED_NOREPLACE` (the Linux code relies on it, `src/native.rs:195`). Plain `MAP_FIXED` silently replaces existing mappings. | [V] `MAP_FIXED` at 0x300000000 succeeded inside the dyld shared-region reservation; `mach_vm_allocate(VM_FLAGS_FIXED)` refused the same address. | Map with `mach_vm_allocate(VM_FLAGS_FIXED)` + `mprotect`. |
| B3 | The native-routine gate requires `seccomp_strict` (`src/run.rs:213-215`, docs/08 8.4). macOS cannot confirm it, so every native-routine run would be `NATIVE_NOT_PERMITTED`. | [V] Code. [V] In a forked child, `sandbox_init("(version 1)(deny default)")` makes opening files, creating them, UDP connect and fork fail with EPERM; `mprotect` to RX still works. The control run without the sandbox succeeds at all of them. | Amend docs/08 8.4: on macOS require Seatbelt deny-default + closed fds + rlimits. Generalize the gate. Seatbelt returns EPERM instead of killing the process, so `compare` needs a NotEvaluated rule like the native-process one (`src/run.rs:324`). Risk: `sandbox_init` is deprecated [A: future availability]. |
| B4 | ⑨ "allow `RET x30` only" is not control-flow-closed. `mov x30, x0` (0xaa0003fe) + `ret` jumps anywhere. The rules also leave out fall-through past the end and out-of-range direct targets, and they never constrain memory accesses. It is not SFI in the NaCl sense. | [V] Encodings via clang + otool. | Rename it "instruction-subset / closed-control-flow policy" and state that it gives no memory isolation. Use a fail-closed **allowlist** (unmatched word = deny). Forbid every write to x30 (so BL too: leaf routines only), require direct targets in `[0,len)` and 4-aligned, and require the last word to be `B` or `RET`. |
| B5 | ⑨ x86: a linear-sweep decoder cannot prove that `syscall` is absent once execution can enter the middle of an instruction, which is what ③ tests. Scanning every byte offset rejects most real code and still misses `mov [rsp],rax; ret`. | [V] `overlap_add32.bin` (`8D 44 37 FF EB FF C0 C3`) gets ACCEPT: the `FF` displacement byte executes as `inc eax`. [V] emu-icicle already traps syscall/int into the effect model (`emu-icicle/src/main.rs:499-514`). | **Drop the x86 SFI profile.** The design's consumers (the aarch64 loader and constrained decoding) need aarch64 only. |
| B6 | ⑩ `load_and_execute_attested` runs code in the caller's process with no policy and no isolation. That turns ACCEPT into permission to execute. | ADR-15 / docs/06 6.6 (`release_authorized` always false), ADR-13 (receipts/HMAC later), docs/03 §3.6 ("Signing is done by the owner outside Mukoz"), docs/10 §10.3 ("calling a test report a certificate"), docs/08 8.2/8.4, ADR-05. | Remove the in-process loader. ⑩ = sign/verify the existing `check` output (§4 ⑩). If execution is kept, it happens only inside the WS1 isolated child, reuses the native.rs mapping function, and needs a new ADR. **User decision D4.** |
| B7 | Signed attestation is listed as an Enterprise Scale feature, but the design puts it in Community `src/attest.rs`. | `MONETIZATION.md:101` "署名付き監査証跡". | **User decision D5.** |
| B8 | ⑦ as designed cannot be observed. The emulator exposes only x86 GPR+rflags and a64 x0–x30, d8–d15, sp, nzcv, all as u64 values (`emu-icicle/src/main.rs:100-116`, `src/emu.rs:1123-1132`), so "SIMD preserved" cannot be checked. Execution completes only at return-to-sentinel (`src/spec.rs:474-477`). The stack allowance is below the entry sp (`src/emu.rs:931-943`). `Image::elf` drops `p_offset` (`src/image.rs:186-205`). | [V] Code. | Replace with a **static slot diff**: Suite `[artifact] base` + `slot = {offset,len}` (file offsets), with the same length and every byte outside the slot equal to base. Execution starts at the normal entry. Drop `pad_nop` (it contradicts ②) and slot-level `clobber_allowlist` (defer; breakpoints exist at `src/emu.rs:990-1018`). |
| B9 | ② contradicts itself and rests on a false premise. A HINT watermark is itself a NOP-class instruction ("NOP-free" vs "HINT watermark"). HINT is not semantics-free. `x86_redundant_rex` changes meaning. `branch_target_align` and x86 NOP detection need a decoder that is unsound on ③-style code. | [V] PACIASP: x30 unchanged in an arm64 process, changed in arm64e (`100001234 → 3213000100001234`); the emulator treats it as a NOP. [V] `88 E0` = `mov al,ah`, but `40 88 E0` = `mov al,spl`. | Keep `max_bytes` and the AArch64 forbidden words, which reuse the ⑨ table. Drop the watermark and `branch_target_align` (⑩'s artifact digest is the provenance mechanism). **User decision D6.** |

---

## 3. Major findings and simplifications

### 3.1 Pillar A (WS1)

- **MAP_JIT is not needed. [V]** RW → `mprotect` RX → `sys_icache_invalidate` executes in ad-hoc-signed cargo binaries. This is docs/05 5.5 step 1, which the Linux code already follows. `MAP_JIT|MAP_FIXED` gives EINVAL, and MAP_JIT ignores the address hint, so it is incompatible with B1 anyway. `sys_icache_invalidate` is not in libc 0.2.190 and needs an `unsafe extern "C"` declaration.
- **Fork is safe, so the spawn design is unnecessary. [V]**
  - mukoz is single-threaded at that point: there is no `thread::spawn` in `src/`, and the emulator is a separate process.
  - Fork costs 0.64 ms per case, against 3.7 ms for `posix_spawn` of mukoz.
  - Spawning would need a hidden CLI mode, which conflicts with "every command prints one envelope" (`src/main.rs:1`), plus an image-transfer protocol.
  - Instead, port `host::run`/`enter` to macOS: pipe + FD_CLOEXEC, a close loop, env clearing, no RLIMIT_AS (EINVAL [V]), and `sandbox_init`.
  - Note that a forked child can read parent memory, so for ⑩ load any key only after `check` returns.
- **"Capture x18 and verify unchanged" is unsound. [V]** The kernel zeroes x18 after `svc`, after a SIGALRM, and after about 1 s of spinning.
  - The native side neither checks nor reports x18.
  - x18 writes are caught statically (⑨) or by the emulator's frozen-register check (`src/emu.rs:954`, `src/judge.rs:49-50,159`).
  - `compare` gives NotEvaluated when emulated reports `reserved_register` and native returned.
- **Trampoline and faults. [V]**
  - The exit stub stores x0–x30, sp, d8–d15 and nzcv to the shared page, switches stack and calls a noreturn Rust `_exit` path, so no host register save/restore is needed.
  - An SA_ONSTACK handler records signo, `si_addr`, `__ss.__pc` and `__es.__far`, then `_exit`s, with no siglongjmp.
  - The handler is required: 5 unhandled SIGILL children produced 5 crash reports in `~/Library/Logs/DiagnosticReports/`.
- **Pages are 16 KiB. [V]** `mprotect` of 4 KiB inside a 16 KiB page gives EINVAL, and `PAGE = 0x1000` (`src/native.rs:19`, `src/emu.rs:25`) places guards where they cannot be protected. This is fixed together with B1.
- **host_id on macOS hashes an empty `/proc/cpuinfo` (`src/host.rs:449-454`) [V]**, so every Mac on one OS release shares an id. Derive it from `sysctl machdep.cpu.brand_string` and the `hw.optional.*` values.
- **What macOS can honestly confirm:**
  - process_isolation;
  - resource_limits (FSIZE and CPU only);
  - filesystem, network and descendant restriction (via Seatbelt with control runs);
  - credential_isolation.
  - `seccomp_strict` and `artifact_immutability` stay unconfirmed.
- **policy.rs needs no change for the target strings.** They are matched as strings (`src/policy.rs:164`), and `aarch64/raw/apple-arm64/none` is already accepted (`src/spec.rs:368`).
- **Extend `src/native.rs` rather than adding `native_macos.rs`**, so the shared-memory, setup-failure and stop-mapping code is not duplicated.

### 3.2 ① AMX and ④ probe-silicon (WS1)

- **The design's encodings are wrong. [V on M4 Max]** The word is `0x00201000 | op<<5 | operand`, with `op` 0..=22, so the range is `0x00201000..=0x002012DF`, not `..0x0020143F`.
  - `set` = `0x00201220`, `clr` = `0x00201221`. The design's `0x00201200` is op 16 (fms16).
  - Any op while AMX is off traps, and so does a second `set`.
  - AMX is **not** in the HINT space (HINT = `0xD503201F | imm7<<5`).
  - AMX still runs in user space on M4 Max: set, ldx, stx and clr were verified.
- **Emulator hook. [V]** icicle fails to decode the word. emu-icicle reports interrupt `intno 1` and resumes at pc+4 (`emu-icicle/src/main.rs:659-662`), and the word is missing from count, ring and visited. Copy the SDIV pattern (`main.rs:641-651`):
  - check the range;
  - update count, ring and visited;
  - check AMX memory operands through `allowed_ok` (`main.rs:297`), because the p-code hook never sees them;
  - reset AMX state per run.
- **AMX must be opt-in.** Add a run-request field `amx: true`, sent only for `apple-arm64`, so aapcs64 targets do not silently accept AMX. This changes `emu/PROTOCOL.md`, and Unicorn does not implement it.
- **Minimal AMX subset:** set/clr, ldx/ldy/stx/sty/ldz/stz (basic operand bits) and one compute op (fma32 basic mode). Unimplemented bit combinations take the existing "not blamed on the subject" path (`src/emu.rs:1034-1038`). A full AMX model (vecint, matint, genlut, per-generation differences) is not realistic.
- **SME is not the target for ①.** FEAT_SME/SME2 are present and smstart runs [V], but SME is documented by Arm, so it does not fit ①. Hardware tests are gated by a runtime check, not by `cfg` alone.
- **probe-silicon:**
  - Results depend on preceding state (clr traps alone but works after set), so each probe records its preamble.
  - Containment must be the sandbox, not static filtering: branch words and `mrs tpidrro_el0` lead into libc.
  - RLIMIT_CPU kills with SIGXCPU [V].
  - The 24 MHz timer makes per-word ticks noise, so drop per-word timing.
  - `Store::put_host` exists (`src/store.rs:55`).
  - policy.rs allows only `native-routine`/`native-process` as executors (`src/policy.rs:84`): reuse the native-routine permit.

### 3.3 ⑤ ⑧ ⑨ (WS3)

- **⑤ `inprocess` is unnecessary. [V]** A persistent emulator worker already exists: the static `REMOTE`, one process per mukoz process (`src/emu.rs:199-215`).
  - Calling `run::check` 200× in one process through an `rlib` (release, existing child transport) measured 0.29 ms p50 / 0.68 ms max for 1 case, 0.50 / 0.76 ms for 4 cases, and about 320 ms for 4160 cases.
  - The fixed cost of about 100 ms is the SLEIGH compile.
  - The engine runs as an interpreter (`enable_jit: false`, `emu-icicle/src/main.rs:381`).
  - Linking icicle into the root package would also contradict docs/03:54, ADR-24/25, the Cargo.toml "links neither" comment and `src/run.rs:171`, and the icicle `Vm` is `!Send` (it holds an Rc).
  - If it were kept anyway, the minimal form is `[lib]` in emu-icicle with I/O over generic BufRead/Write and a thread, with no duplication of the SLEIGH embedding.
- **Lib split. [V]**
  - `pub mod` in a lib silently disables dead_code warnings (4 warnings as a bin, 0 as a lib).
  - If a lib is wanted: `src/main.rs` = `fn main(){ std::process::exit(mukoz::cli::main()) }`, modules private, a narrow `pub` API, and `EDITION` and `#[path] mod enterprise` move with it.
  - Three crate-types on the root package produce `libmukoz.a` on every build (101 MB debug / 33 MB release).
  - Defer the C-ABI until there is a concrete C consumer. Then it lives in a separate `capi/` crate, with `#[unsafe(no_mangle)]`, `unsafe extern "C"` and `catch_unwind` in every export (edition 2024 rules verified with rustc 1.98).
- **⑨ AArch64 table. [V] (clang + otool)**
  - The exception class is mask `0xFF000000` = `0xD4000000`: SVC `D4000001`, HVC `…02`, SMC `…03`, BRK `D4200000`, HLT `D4400000`, DCPS (missing from the design).
  - Branch-register class `0xD6000000`/`0xFE000000`: BR, BLR, ERET, DRPS, BRAA/BRAB/BLRAA*, RETAA/RETAB.
  - System class `0xD5000000`/`0xFFC00000`: MRS `0xD5300000`/`0xFFF00000`, MSR(reg) `0xD5100000`, MSR(imm) `0xD500401F`/`0xFFF8F01F`, SYS/SYSL.
  - Allowed MRS: CNTVCT_EL0 `0xD53BE040|Rt`, CTR_EL0 `0xD53B0020|Rt`.
  - The design's samples: `MRS x0,TPIDR_EL0` = `0xD53BD040`, `MOV x18,#1` = `0xD2800032`.
- **A denylist for "writes to x18" is unsound. [V]** Checking `[4:0]==18` misses `stxr w18` (`[20:16]`), `ldp x0,x18` (`[14:10]`), writeback `ldr x0,[x18,#8]!` (`[9:5]`) and `cas x18`, and it falsely rejects `add v18.4s`. Each allowlist row therefore carries its GPR-destination fields and branch kind.
- **export-mask.** A "byte-level prefix DFA" is ill-defined (it depends on the tokenizer). The minimal output is the canonical JSON of the same allowlist table that `check` interprets, and its sha256 is the `sfi_digest`.
- **⑧ optimize.** The proposed operators (rename within liveness, MUL↔LSL, swap) need a decoder and a liveness analysis that do not exist.
  - Make it deletion-only greedy, with `run::check` as the oracle, shaped like `run::shrink` (`src/run.rs:826`).
  - Candidates run against a scratch Store: `check` persists counterexamples, and more than 1024 regressions make every later check fail (`src/run.rs:394`, `src/store.rs:9`).
  - The winner is then checked in the user's store.
  - Re-checking the winner with a different seed limits overfitting to the enumerated cases.

### 3.4 ② ③ ⑥ ⑦ (WS2)

- **③ needs no `src/` change. [V]**
  - One `poly_add64.bin` (`EB 0E 00 91 | 00 00 01 8B | C0 03 5F D6 | 00000000 | 48 8D 04 37 C3`) gets ACCEPT under **both** existing `examples/add64/suite.{x86_64,aarch64}.toml` (4160 cases each).
  - `overlap_add32.bin` gets ACCEPT.
  - `[[targets]]`/`check_multi` would ripple into required `Suite.binding`, single-binding `Loaded`, `scope.target`, regressions, qualification, replay/shrink and ⑩. **Delete it**; the test aggregates the two runs.
- **⑥ data-in-instruction is testable today. [V]** `dii_a64.bin` (a table held in MOVZ/MOVK) gets ACCEPT (264 cases).
- **⑥ patch sweep.** Patch parameters are invisible to contract expressions, which see only `input/before/after/result` (`src/spec.rs:176-189`).
  - Bind them like `[arguments]`: Binding `[patch] { offset, encoding, value = "input.k" }`.
  - One shared function returns a per-case patched `Image` clone, called by both the emulated and the native executor.
  - native-process with `[patch]` is rejected (BINDING_MISMATCH).
  - Fail-closed: the template word class is checked at load; an out-of-range value at run time gives SetupError → INCONCLUSIVE → HOLD.
  - Bit layouts verified: ADD imm12 (+sh), MOVZ/MOVK hw, B imm26 (−2^27 ≤ off < 2^27).
- **Where new settings go.** Put them in the Suite `[artifact]` table (`src/spec.rs:683-685`), not the Contract.
  - The Contract is ISA-independent (ADR-02), and regressions are keyed by contract digest (`src/store.rs:66,113`).
  - Every file struct is `deny_unknown_fields` and digests hash the raw TOML (`src/spec.rs:16-22`), so existing suites keep their digests and their JSON output.
- **Static (case-less) checks.** `aggregate` gives NOT_EVALUATED when no case is satisfied (`src/judge.rs:336-344`), and the "one finding per violated property" invariant (`src/run.rs:604-608`, `tests/negative.rs:344`) would break.
  - Recommendation: make `max_bytes`, the slot diff and the SFI policy **load-time error codes**. docs/06 6.1 "Artifact" checks are already load-time errors (`FORMAT_MISMATCH`, …).
  - This needs no judge or JSON change and is fail-closed.
- **"Zero .rodata" is not enforced.** The raw code segment is readable (`src/image.rs:136`), so literal-pool loads are allowed. An execute-only claim would need `read=false` [A: untested].

### 3.5 ⑩ attestation (WS4)

- **The check output does not carry every field ⑩ binds. [V]** It does carry `scope.artifact.digest`, `target`, the engine (with the fnv64 SLEIGH digest inside the engine string), host and `limitations`. The contract/binding digests and evaluator version exist only inside the `subject_context` hash (`src/run.rs:98-110`).
- **Partial-field signing over-claims.** ACCEPT is scoped: emulated only, enumerated cases, `CODE_BASE` fixed (`src/image.rs:11,133`), one target ABI.
  - Sign the `check` output bytes themselves, as a detached signature. This needs no new schema and no canonical-JSON dependency.
  - Add contract/binding digest keys to `scope` (additive; existing keys unchanged).
- **A key readable by the generating agent can sign anything** (docs/08 8.1/8.5). The key must live out of the agent's reach: CI secret, ssh-agent, FIDO `ed25519-sk`.
- **Hand-rolled Ed25519 is not recommended.** It needs field arithmetic, scalar reduction, non-canonical point rejection, the S < L check and a constant-time signer, roughly 600–900 lines [A]. The RFC vectors do not catch carry bugs.
  - **(0) No code [V]:** `ssh-keygen -Y sign/verify -n mukoz-attestation` over the check JSON works, and a 1-byte tamper gives exit 255.
  - **(1) `ed25519-dalek` [V]:** resolves `--offline` (+17 lock entries; 7 linked crates, 3 of them BSD-3-Clause; NOTICES must be regenerated online). Keygen uses `libc::getentropy` (getrandom is not a direct dependency).
- **"Minimal-TCB" is unfounded.** The engine id is self-reported, `MUKOZ_EMU` can swap the program (`src/emu.rs:110`), and the SLEIGH digest is fnv64. Either record the sha256 of the mukoz and emulator binaries, or drop the term.

### 3.6 Acceptance criteria and process

- **CI is ubuntu-24.04 only (`.github/workflows/ci.yml`).** No macOS test ever runs in CI. "100% of tests" conflicts with the two known macOS-only failures (`dynamic_or_pie_elf_is_refused`, `stage3_kernels_hold_only_because_the_checker_is_self`).
- **AC2's "< 1 ms" assertion would be flaky.** Replace it with a parity test plus non-gating bench output.
- **AC3:** the root `cargo test --features enterprise` resolves the same as CI's `-p mukoz -p mukoz-emu-icicle --features enterprise` [V: resolution only]. Use the CI form.
- **AC4's "explicit fallback reporting" contradicts ADR-05.** Use "NOT_EVALUATED / skipped with reason".
- **A single `tests/binary_native_10.rs` is a merge hotspot** and goes against the per-topic convention in `tests/`. Use one test file per workstream.

---

## 4. Revised implementation plan

### 4.1 What each approach delivers

| | Approach | Deliverable (revised) | New code |
|---|---|---|---|
| ① | AMX | emu-icicle opt-in AMX subset with corrected encodings; native cross-check on the aarch64-darwin runner | emu-icicle, emu.rs flag, PROTOCOL.md |
| ② | Encoding freedom | Suite `[artifact] max_bytes` + AArch64 forbidden-word ban via the ⑨ table; watermark and alignment dropped (D6) | small (spec.rs, run::load) |
| ③ | Overlap / polyglot | Fixtures + test running the existing per-ISA suites on one artifact; `[[targets]]` deleted | **none in src/** |
| ④ | probe-silicon | `mukoz probe-silicon` on the Pillar A runner; preamble per probe; no per-word timing; `put_host` | silicon_probe.rs |
| ⑤ | In-process | Verified warm sub-ms path via rlib + non-gating bench and parity test; `inprocess` dropped; C-ABI deferred (D3) | lib split only if D3 says so |
| ⑥ | Data-in-instruction / patch | Fixture (no code) + Binding `[patch] value = "input.k"` sweep with fail-closed encoders | image.rs/spec.rs + 2 call sites |
| ⑦ | Slot surgery | Static slot diff `[artifact] base` + `slot` | small (spec.rs, run::load) |
| ⑧ | Superoptimize | Deletion-only greedy `mukoz optimize` with a scratch store | optimize.rs |
| ⑨ | SFI | AArch64 closed-control-flow allowlist `sfi check` / `sfi export` (table JSON + digest); x86 dropped | sfi.rs |
| ⑩ | Attestation | D4/D5: recommended (0) owner signs the check output with ssh-keygen, plus documented verify steps and contract/binding digests added to `scope` | `scope` keys only (0), or attest.rs (1) |

Pillar A (needed by ①④ and by the native side of ⑧):

- macOS `host::run`/`enter` + Seatbelt;
- the shifted aarch64 layout + 16 KiB pages;
- aarch64-darwin path in native.rs: `mach_vm_allocate` FIXED, RW→RX, icache flush, exit stub, signal handler;
- gate and `compare` generalization;
- `host_id` from sysctl.

### 4.2 Phase 0 (Lead, before any workstream; one behaviour-preserving step plus one intended change)

1. **ADR / docs amendments.** Add:
   - an ADR for the shifted aarch64 layout;
   - docs/08 8.4 macOS Seatbelt;
   - an ADR scoping ⑨ as "instruction-subset policy, no memory isolation";
   - per D4/D5, an ADR for ⑩.
2. **Layout shift (intended change).** Move the aarch64 constants in emu.rs/image.rs/native.rs to ≥ 0x80_0000_0000 with 16 KiB pages, with a full test run on Mac and in CI.
   - Stored regressions keep working because they record values, not addresses [A: to verify on the existing `.mukoz` stores].
3. **`src/main.rs`.** Generalize `parse_args` (the value-taking option whitelist at `src/main.rs:55-56`) so later commands only add a match arm.
4. **Lib split, only if D3 = lib.** Mechanical move with the `cli::main` pattern, done before any workstream edits modules.

### 4.3 Workstreams (ownership after Phase 0)

| WS | Approaches | Owns | Must not edit |
|---|---|---|---|
| WS1 Native & Silicon | Pillar A, ①, ④ | `src/host.rs`, `src/native.rs`, `src/policy.rs`, `src/qualify.rs`, `src/emu.rs` (AMX flag only), `emu-icicle/src/main.rs`, `emu/PROTOCOL.md`, `src/silicon_probe.rs`, `src/run.rs::{platform_for, compare}`, `tests/native_macos.rs`, `tests/amx.rs` | spec.rs, judge.rs |
| WS2 Artifact & Binding | ②, ③, ⑥, ⑦ | `src/spec.rs`, `src/run.rs::load` (load-time checks), `src/image.rs` (patch encoders + patched clone), `tests/polyglot.rs`, `tests/artifact_checks.rs`, `tests/patch.rs`, fixtures | native.rs/emu.rs internals: the two one-line patched-clone call sites go in after WS1's native.rs lands, as a WS2 PR reviewed by WS1 |
| WS3 Policy & Search | ⑨, ⑧, ⑤ | `src/sfi.rs`, `src/optimize.rs`, (`src/lib.rs` API surface if D3), `tests/sfi.rs`, `tests/optimize.rs`, bench | spec.rs/run.rs (gives WS2 a `sfi::check(&[u8], profile) -> Result<()>` to call from `run::load`) |
| WS4 Attestation & Docs | ⑩, docs | per D4/D5: `src/run.rs` `scope` digest keys (coordinate with WS2), `src/attest.rs` or `enterprise/attest.rs` only if (1), `tests/attest.rs`; docs/04–08 updates, README, the implementation report | store.rs (not needed) |
| Lead | Phase 0, integration | `src/main.rs` dispatch, `Cargo.toml`, `Cargo.lock`, `THIRD_PARTY_NOTICES.txt`, ADRs, full test runs | — |

### 4.4 Sequencing

1. Phase 0 (above), with tests green on Mac (except the two known failures) and in CI.
2. In parallel:
   - WS1 Pillar A (host.rs → native.rs) and the AMX emulator subset (CI-testable);
   - WS2 ③ and ⑥a (fixtures only), then ⑦ and ② load-time checks;
   - WS3 ⑨ **first** (② and ⑩ depend on it), then ⑧ (no dependency on ⑤/⑨);
   - WS4 docs + ⑩ per decision.
3. After ⑨: WS2 wires the forbidden-word ban; WS4 adds the `sfi_digest` reference.
4. After Pillar A: WS1 runs the AMX hardware cross-check and ④; WS2 adds the native patched-clone call site.
5. Lead integration:
   - default `cargo test --release --locked`;
   - enterprise `-p mukoz -p mukoz-emu-icicle --features enterprise`;
   - THIRD_PARTY_NOTICES regenerated if dependencies changed;
   - CI result per job.

### 4.5 Revised acceptance criteria

1. Linux CI (default, enterprise, unicorn jobs): all existing and new tests pass.
2. This Mac: all tests pass except the two known macOS-only failures. The macOS-only tests (aarch64-darwin native, AMX hardware, probe-silicon) run here and are reported as **verified on the development machine only** (unless D7 adds a macOS CI job).
3. Each of ①–⑩ has at least one dedicated deterministic test, in per-workstream files. A hardware test that cannot run reports a structured skip reason; it does not fall back.
4. ⑤ timing is reported, not asserted. Parity: the same assessment JSON (excluding run ids) across repeated warm calls.
5. Existing suites produce unchanged `mukoz/1` JSON. New fields appear only when new sections are used. The exception is the Phase 0 layout shift, which changes the aarch64 addresses in diagnostics.

---

## 5. Decisions needed from the user

| ID | Decision | Options (recommended first) |
|---|---|---|
| D1 | aarch64 address layout | **Shift to ≥ 0x80_0000_0000 / 16 KiB pages for all executors** · native-only layout (breaks same-address comparison) |
| D2 | macOS isolation rule | **Seatbelt deny-default + fds + rlimits (docs/08 amended)** · no native execution on macOS (①④ hardware parts dropped) |
| D3 | ⑤ library surface | **rlib + narrow API + bench; no `inprocess`, C-ABI deferred** · no lib at all (bench via CLI) · full design (inprocess + cdylib/staticlib) |
| D4 | ⑩ signing and loader | **(0) owner signs the check output with ssh-keygen; no loader; scope digest keys only** · (1) `ed25519-dalek` verify-attestation, loader = verify-only · (2) hand-rolled Ed25519 + in-process loader (as designed) |
| D5 | ⑩ edition | **Community (if D4 = (0), almost no code)** · Enterprise (`enterprise/attest.rs`, per MONETIZATION.md:101) |
| D6 | ② scope | **max_bytes + AArch64 forbidden words; drop watermark and alignment** · also keep a HINT watermark restricted to unallocated immediates (documented as not future-proof) |
| D7 | macOS CI | **Not now: report Mac-only tests as dev-machine verified** · add a macos-14/15 arm64 job |

**Decided by the user (2026-11-29):** D1 + D2 = shift the aarch64 layout for all executors and use Seatbelt on
macOS (fork-based, no MAP_JIT). D3 = rlib with a narrow API, no `inprocess`, C-ABI deferred. D4 = (0) owner signs
the check output with `ssh-keygen`, no loader, `scope` digest keys only. D5 = Community. D6 and D7 = the
recommended options unless the user says otherwise.

---

## 6. Documentation vs code inconsistencies found

These were found during the review; the code was followed as the reference.

| # | Document | Code / fact |
|---|---|---|
| 1 | Design §0.4/Pillar C: `getrandom, icicle-vm, pcode, object, base64, mach2, half` are "present" for reuse | They are transitive dependencies of emu-icicle only, not of `mukoz` (`Cargo.lock` `mukoz` entry) |
| 2 | Design ⑤: "warm VM … no JSON IPC" as a new capability | A persistent worker already exists (`src/emu.rs:199-215`); the engine is an interpreter, not a JIT (`emu-icicle/src/main.rs:381`) |
| 3 | Design ⑩: the check output carries contract/binding digest and `sleigh_digest` | Only inside the `subject_context` hash and the engine string (`src/run.rs:98-110,715-716`) |
| 4 | Design ①: AMX is in the "HINT space", `0x00201000..0x0020143F`, set ≈ `0x00201200` | HINT is `0xD503201F|imm7<<5`; AMX is `..=0x002012DF`, set `0x00201220` [V on hardware] |
| 5 | Design §3: "zero file contention" | §2 of the same design lists spec.rs/run.rs/judge.rs/main.rs under several workstreams |
| 6 | Design AC3 `cargo test --features enterprise` | CI and README use `-p mukoz -p mukoz-emu-icicle --features enterprise` (`.github/workflows/ci.yml:51`) |
| 7 | MONETIZATION.md §3: Community Core includes "Linux / macOS arm64 host execution and isolation" | Native execution and isolation are Linux-only (`src/native.rs:9`, `src/host.rs:3`) |
| 8 | MONETIZATION.md:101: signed audit trail is Enterprise | The design puts attestation in Community `src/` |
| 9 | docs/08 8.3: macOS "Unverified (no host)"; ADR-06: first environment Linux x86-64 | The design targets macOS aarch64 first |
| 10 | docs/08:76: seccomp **strict mode** | `src/native.rs:199-216` installs a BPF filter allowing only exit_group; the probe (`src/host.rs:418-431`) and the gate (`src/run.rs:213`) test strict mode |
| 11 | docs/05:115: catching syscalls "not initially" supported | `src/native.rs:391` already kills on any syscall |
| 12 | docs/04 4.7: Suite `contract`/`binding` are ids; `[limits] guest_memory_bytes`, `trace_bytes_per_case` | The code treats them as paths (`src/spec.rs:815-816`); those limits are rejected by `deny_unknown_fields` (`src/spec.rs:719-726`) |
| 13 | docs/04 4.8: regression path `<contract digest>/<target>` | The code uses `<id>/<digest16>/<target>` (`src/store.rs:66`) |
| 14 | docs/07 7.3: `claims_preview`, `platforms`, `missing_required_claims` | The code emits `claims` and a `platform` object (`src/run.rs:703-743`); the doc marks its example illustrative |
| 15 | docs/06 6.4: `method` axis | Not emitted |
| 16 | Cargo.toml comment "links neither", ADR-24/25, `src/run.rs:171` "separate process" | Would become false under the design's `inprocess`; consistent today |

---

## 7. Unverified items

- The full test suite after the layout shift (D1) has not been run.
- AMX inside the Seatbelt sandbox; pointer-authentication instructions in native runs; SME data-processing in SLEIGH.
- Future availability of `sandbox_init` (a deprecated API).
- The 600–900-line estimate for hand-rolled Ed25519.
- Whether a hardened-runtime distribution needs the allow-jit entitlement (moot if MAP_JIT is dropped).
- The allocated-HINT list (from memory; check against the Arm ARM before any D6 watermark option).
- Whether icicle's `JIT::new` maps executable memory even with the JIT disabled.
- That existing `.mukoz` stores are address-independent (D1).

## 8. Side effects of the review

The WS1 hardware experiments made macOS write 15 crash reports (`jit-*`, `amx2-*`, `h-*` `.ips`) to
`~/Library/Logs/DiagnosticReports/`. They have not been deleted (deletion needs the user's approval).
Experiment sources and binaries are kept in the session scratchpad (`ws1/`–`ws4/`).
