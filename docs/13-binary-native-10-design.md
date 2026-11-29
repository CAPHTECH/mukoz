# Mukoz Binary-Native 10 Approaches: Architecture & Implementation Design

**Applies to:** Mukoz 0.1.0 (`mukoz/` workspace, Rust edition 2024, `rust-version = "1.97"`)  
**Target Host:** macOS `aarch64` (Apple Silicon, e.g., Apple M4 Max) + cross-ISA emulation (`x86_64`, `aarch64`)  
**Status:** Design Specification for Team Review

---

## 0. Purpose & Global Invariants

Assembly can already produce any static sequence of standard mnemonic instructions. To make direct machine-code synthesis uniquely compelling, Mukoz must support all **10 binary-native approaches** that assembly toolchains either reject, canonicalize away, cannot invoke without `as`/`ld`, or cannot structurally constrain/attest.

Every module and feature in this design MUST preserve Mukoz's core invariants:

1. **License & Feature Hygiene:**
   - Default workspace build (`cargo build` / `cargo test` with `default = ["disasm"]`) MUST remain strictly **MIT OR Apache-2.0** (plus Apache-2.0 SLEIGH specs).
   - Zero GPL (`mukoz-emu` / Unicorn) leakage into `mukoz` or `mukoz-emu-icicle`.
   - Zero `--features enterprise` code leakage into the community/default build (`src/` must compile cleanly with and without `--features enterprise`).
2. **Diagnostics vs. Verdicts Separation:**
   - Capstone (`disasm` feature) MUST remain strictly diagnostic (`show --disasm`). Verdicts, claims, SFI checks, and optimizations MUST NEVER depend on Capstone.
3. **API & Regression Compatibility:**
   - All existing `mukoz/1` JSON envelope schemas (`src/main.rs::emit`), CLI commands, and integration tests (`mukoz/tests/*.rs`) MUST continue to pass unchanged.
4. **Offline / Minimal Dependency Footprint:**
   - Prefer crates already present in `mukoz/Cargo.lock` (`sha2`, `serde`, `serde_json`, `toml`, `anyhow`, `libc`, `icicle-vm`, `pcode`, `object`, `base64`, `mach2`, `getrandom`, `half`).
   - For Approach ⑩ cryptographic signatures (Ed25519), implement RFC 8032 directly over `sha2` (zero new external crate dependencies) or explicitly flag in review if an existing locked/audited crate is preferred.
5. **Fail-Closed Discipline:**
   - Unrecognized instructions, violated isolation, failed SFI masks, failed attestation signatures, or unconfirmed host probes MUST fail closed (`HOLD`, `REJECT`, `NATIVE_NOT_PERMITTED`, or load refusal) — never silently fall back or admit.

---

## 1. The Three Common Architectural Pillars

All 10 approaches share three cohesive extensions across `mukoz` and `mukoz-emu-icicle`:

### Pillar A: `macos-aarch64` Isolated Native Routine Executor (`src/native_macos.rs` + `src/host.rs`)

Currently, `src/native.rs` is gated to `#![cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), ...)]` and `src/host.rs` probes Linux namespaces/seccomp only.

1. **Fork-Safe Child Execution (`mukoz --internal-native-child`):**
   - On macOS, calling `fork()` after allocating `MAP_JIT` or multi-threaded state is unsafe. Instead, `native_macos.rs` spawns a fresh child via `Command::new(current_exe()).arg("--internal-native-child")` communicating over inherited pipe/shared-memory file descriptors (`shm_open` or `mkstemp` + `mmap`).
   - Child applies:
     - `setrlimit` (`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`)
     - `sigaltstack` + handlers for `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGSYS`, `SIGALRM` capturing faulting `pc`/`addr`/signal into the shared status page.
     - Code mapping via `mmap(..., PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0)` (with `pthread_jit_write_protect_np(0)` → `memcpy` → `sys_icache_invalidate` → `pthread_jit_write_protect_np(1)`).
     - Memory regions + stack surrounded by `PROT_NONE` guard pages.
2. **AArch64 Darwin Trampoline (`global_asm!`):**
   - Saves host callee-saved registers (`x19..x29`, `x30`, `d8..d15`) and host `sp`.
   - **Critical Darwin ABI invariant:** NEVER clobber or overwrite `x18` (platform register reserved by macOS). Capture `x18` before call and verify it is unchanged on return (`machine.abi.reserved`).
   - Reads cycle/timer counter before and after (`isb; mrs reg, cntvct_el0`) to return `elapsed_ticks` in `Observation` / native measurement.
   - Verifies return via sentinel `x30 = SENTINEL` (with sentinel page `PROT_NONE` or trampoline return address).
3. **Honest macOS Capability Probing (`src/host.rs`):**
   - On `#[cfg(target_os = "macos")]`, `host::probe()` tests and reports actual confirmed capabilities (`process_isolation`, `resource_limits`, `artifact_immutability`) while leaving Linux-only capabilities (`network_restriction`, `filesystem_restriction`, `descendant_process_control`) as unconfirmed unless genuinely enforced.
   - `src/policy.rs` (`[[native_allow]]` / `[[native_trial_zones]]`) works seamlessly on `aarch64/raw/apple-arm64/none` and `aarch64/raw/aapcs64/none` on macOS.

### Pillar B: Library Exposure (`src/lib.rs`), Opt-In In-Process Engine (`inprocess`), & Static SFI (`src/sfi.rs`)

1. **`src/lib.rs` + C-ABI (`include/mukoz.h`):**
   - Move reusable modules into `src/lib.rs`, keeping `src/main.rs` a thin CLI entrypoint.
   - Add `[lib]` (`name = "mukoz"`, `crate-type = ["rlib", "staticlib", "cdylib"]` or `"rlib"` + optional C-ABI exports behind `extern "C"`). Note: verify during review whether `"cdylib"`/`"staticlib"` interferes with workspace binary builds or `cargo test`.
2. **Opt-In `inprocess` Feature (`Cargo.toml`):**
   - Add `inprocess = ["dep:icicle-vm", "dep:pcode"]` (off by default so default CLI preserves child-process isolation and fast compile).
   - Provide `InProcessEmu` holding a warm reusable `icicle_vm::Vm` instance per ISA, resetting memory/registers in-memory without spawning `mukoz-emu-icicle` or parsing JSON lines (`mukoz-emu/1`).
   - Reuse the SLEIGH tree loading mechanism from `emu-icicle` (avoid duplicating SLEIGH build logic if possible; share via a lightweight internal crate or `build.rs` path).
3. **Static Bitmask SFI (`src/sfi.rs`):**
   - Operates directly on raw bytes (`&[u8]`) in `O(N)` microseconds with zero emulator startup.
   - Defines named profiles (e.g., `aarch64-sandbox-v1`, `aarch64-amx-sandbox-v1`, `x86_64-sandbox-v1`):
     - **AArch64 rules (32-bit LE word decode):** deny `SVC`, `HVC`, `SMC`, `BRK`/`HLT` (unless explicitly permitted), indirect branches `BR`/`BLR`/`RETAA`/`RETAB` (allow `RET x30` only), `MSR`/`MRS` (optionally allow `MRS Xt, CNTVCT_EL0` / `CTR_EL0`), writes to `x18` (and optionally `sp` outside frame bounds), and optionally AMX instructions (`0x00201000..0x0020143F`) unless `allow_amx = true`.
     - **x86-64 rules:** scan instruction stream via minimal opcode/prefix decoder (not Capstone!) rejecting `0x0F 0x05` (`syscall`), `0x0F 0x34` (`sysenter`), `0xCD` (`int imm8`), `0xCC` (`int3` unless permitted), `0xF4` (`hlt`), port I/O (`in`/`out`), and privilege prefixes.
   - Exports deterministic JSON bitmask/trie rules (`mukoz sfi export-mask`) usable by constrained LLM token/byte decoders.

### Pillar C: Binary Overlay/Patch Loader (`src/image.rs`, `src/patch.rs`) & Minimal-TCB Attestation (`src/attest.rs`, `src/jit_loader.rs`)

1. **Overlay & Parameterized Patching:**
   - `Image::overlay_patch` replaces `[slot_offset .. slot_offset + slot_len]` inside an existing ELF/Mach-O/raw artifact, padding remaining slot bytes with ISA NOPs if `patch.len() < slot_len` (or rejecting if `patch.len() > slot_len`).
   - `patch.rs` supports declarative bit-field patching (`imm12`, `movz_movk`, `b_rel26`, `raw_bytes`) on template `.bin` buffers without invoking any assembler.
2. **Minimal-TCB Attestation & `MAP_JIT` Loader:**
   - Pure-Rust RFC 8032 Ed25519 signing/verification built directly on `sha2::Sha512` (zero new external crate dependencies) + `getrandom` for key generation.
   - `Attestation` envelope (`mukoz.attestation/1`) binding:
     - `artifact_sha256`
     - `contract_digest`, `binding_digest`
     - `evaluator_version`, `engine_id`, `sleigh_digest`
     - `sfi_profile` + `sfi_digest`
     - `admission` (`ACCEPT_WITHIN_SCOPE` only — refuse attesting `HOLD`/`REJECT`)
     - `signature_ed25519` + `pubkey_hex`
   - `jit_loader.rs`: minimal fail-closed loader verifying Ed25519 signature + `sha256(bytes) == artifact_sha256` + `sfi::check` before copying bytes into `MAP_JIT` (on macOS `aarch64`) or `PROT_EXEC` (Linux) and returning a callable pointer/handle.

---

## 2. Detailed Design for Each of the 10 Approaches

### ① Undocumented / Vendor Instructions (Apple AMX)
* **Files:** `emu-icicle/src/amx.rs` (new), `emu-icicle/src/main.rs`, `src/native_macos.rs`, `src/emu.rs`
* **Mechanism:**
  1. **Emulated Verification (`mukoz-emu-icicle`):** Apple AMX instructions encode inside the AArch64 `HINT`/custom system space (`0x0020_1000 .. 0x0020_143F`, i.e., `op` in `0..21`, `operand = Xn` GPR). When `icicle-vm` encounters an `InvalidInstruction` (or via pre-lift block decode hook) in `0x0020_1000..=0x0020_143F`, `amx.rs` decodes `op = (word >> 5) & 0x3f`, `reg = word & 0x1f`, and maintains architectural AMX state (`x[8][64]`, `y[8][64]`, `z[64][64]`, `enabled: bool`) backed by VM memory reads/writes (`ldx`, `ldy`, `stx`, `sty`, `ldz`, `stz`, `set`, `clr`, `mac16`, `fma32`, `fma16`, `vecint`, `matint`).
     - Update `ENGINE` / `SLEIGH_DIGEST` cleanly so AMX support is tracked in evidence.
  2. **Native Verification (`native_macos.rs`):** On Apple Silicon hosts, `native-routine` executes real hardware AMX instructions inside the isolated child process under `policy.toml` (`allow_amx` / `native_allow`), comparing real silicon outputs against the emulated AMX state machine!
* **Test:** Synthesize a minimal raw AArch64 AMX routine (`AMX_SET`, `LDX`, `LDY`, `MAC16`/`MATINT`, `STZ`, `AMX_CLR`, `RET`) in bytes, verify `ACCEPT_WITHIN_SCOPE` on `mukoz-emu-icicle`, and (when running on Apple Silicon with policy) cross-check via `native-routine`.

### ② Encoding Freedom (NOP-Free Alignment & Zero-Cost Watermarking)
* **Files:** `src/binary_props.rs` (new), `src/spec.rs`, `src/judge.rs`, `src/run.rs`
* **Mechanism:**
  - Extend `Contract` / `Suite` with optional `[binary_properties]` (checked statically on the artifact bytes before/alongside execution):
    - `max_bytes: Option<usize>`
    - `forbid_opcodes: Vec<String>` (e.g., `"aarch64_nop"`, `"x86_nop_90"`, `"x86_multibyte_nop"`) — verifies zero NOP padding was used.
    - `branch_target_align: Option<usize>` — checks all decoded branch targets align to `N` bytes (e.g., `16`).
    - `watermark`: `{ scheme = "aarch64_hint" | "x86_redundant_rex", expected_hex = "..." }` — extracts embedded provenance bits from unused `HINT` immediates or redundant x86 encoding bits without touching architectural semantics.
  - Emit machine properties: `binary.max_bytes`, `binary.no_nop_padding`, `binary.watermark_match` in `judge.rs`.
* **Test:** Construct two functionally identical routines (one padded with NOPs, one aligned using redundant encoding / carrying an embedded `HINT`/prefix watermark) and verify `binary.no_nop_padding` + `binary.watermark_match` distinguish them while functional claims stay `SATISFIED_IN_SCOPE`.

### ③ Overlapping Instructions & Multi-ISA Polyglot
* **Files:** `src/spec.rs`, `src/run.rs`, `src/main.rs`
* **Mechanism:**
  - Support `[[targets]]` in `suite.toml` (array of `{ id, binding, policy_target? }`) alongside the existing single `[binding]` format (100% backward compatible).
  - When `[[targets]]` is present (or `--multi-target` is used), `run::check_multi` evaluates the **exact same artifact byte slice** (`--artifact`) against every listed target/binding (e.g., `aarch64/raw/aapcs64/none` AND `x86_64/raw/sysv-x86_64/none`), aggregating claims per target and admitting `ACCEPT_WITHIN_SCOPE` only when **all** targets satisfy their contracts.
* **Test:**
  1. **x86-64 Overlapping Instruction Test:** A compact raw x86-64 routine jumping into the middle of an immediate operand byte sequence (`EB 01 <prefix/opcode>`) — proving Capstone/linear disassembly assumptions do not break Mukoz execution or verification.
  2. **Dual-ISA Polyglot Test:** A single `.bin` whose first instruction dispatches differently on x86-64 (`xchg`/`jmp` or `eb ..`) vs AArch64 (`b ..` at offset 0 whose little-endian bytes are harmless/skipped on x86-64) passing `[[targets]]` for both `aarch64` and `x86_64` simultaneously.

### ④ Black-Box Silicon Probing (`mukoz probe-silicon`)
* **Files:** `src/silicon_probe.rs` (new), `src/native_macos.rs`, `src/main.rs`
* **Mechanism:**
  - CLI: `mukoz probe-silicon --isa aarch64 --spec <probe.toml> [--store <dir>] [--policy <policy.toml>]` (or built-in default probe set).
  - Probes candidate raw instruction words or short instruction pairs (e.g., undocumented encoding space, fusion pairs, zero-idiom latency) inside the isolated `native_macos.rs` child process (requiring explicit `policy.toml` opt-in or `--allow-probe` gated under sandboxed child).
  - Classifies each probe word/pair into `Accepted { ticks, reg_diff }` vs `SigIll` vs `SigSegv` vs `SigBus` vs `Timeout`.
  - Persists structured probe table to `.mukoz/host/silicon-probe.json` via `Store::put_host`.
* **Test:** Probe known valid (`nop`, `add x0, x0, x1`), guaranteed invalid (`0x0000_0000` UDF), and AMX (`0x0020_1200` AMX_SET / CLR) words in isolated child processes on macOS `aarch64` (gracefully skipping hardware execution tests on non-macOS CI with structured status).

### ⑤ Sub-ms Toolchain-Free In-Process Crystallization (`libmukoz` + `inprocess`)
* **Files:** `Cargo.toml`, `src/lib.rs` (new), `src/inprocess.rs` (new), `include/mukoz.h` (new)
* **Mechanism:**
  - Expose `mukoz::verify_bytes_inprocess(bytes, &contract, &binding, &cases)` when `--features inprocess` is enabled.
  - Uses a warm thread-local / reusable `icicle_vm::Vm` (no `Command::spawn`, no temp files, no JSON IPC).
  - Also export C-ABI symbols (`mukoz_sfi_check_aarch64`, `mukoz_verify_bytes_json`, `mukoz_free_str`) documented in `include/mukoz.h` so `llama.cpp` / C++ hosts can link `libmukoz` directly.
* **Test:** Benchmark/assert warm in-process verification of a raw AArch64 routine in `< 1 ms` per check (after initial VM init) and verify parity with out-of-process `mukoz-emu-icicle`.

### ⑥ Data-in-Instruction & Parameterized Live Bit-Patching
* **Files:** `src/patch.rs` (new), `src/spec.rs`, `src/run.rs`, `src/judge.rs`
* **Mechanism:**
  - Support `[patch_template]` in `binding.toml` / `suite.toml`:
    - Declares named parameter slots `{ name, offset, encoding = "aarch64_imm12" | "aarch64_movz_movk64" | "aarch64_b_rel26" | "u32_le" | "u64_le" }`.
    - `patch::apply(template, &[(name, value)]) -> Result<Vec<u8>>` validates bit-width bounds (fail-closed on overflow) and patches instruction words directly in memory.
  - `run::check` verifies either a concrete parameter instantiation or sweeps declared template parameter samples (`patch_samples` in suite), ensuring every patched W^X image satisfies the contract.
  - **Data-in-Instruction:** Verify a zero-`.rodata` constant-folding / state-machine binary where all lookup values live inside `MOVZ`/`MOVK` / `CMP #imm` / `B.cond` instruction words (`code_regions` only, zero data segments).
* **Test:**
  1. Zero-rodata Data-in-Instruction DFA / lookup routine (`ACCEPT_WITHIN_SCOPE`).
  2. Parameterized `add_k` / `scale_imm` template `.bin` patched across multiple runtime constants (`k = 1, 7, 42, 0x1234`) with overflow rejection test.

### ⑦ Fixed-Slot Binary Surgery on Prebuilt Binaries (`[overlay]`)
* **Files:** `src/image.rs`, `src/spec.rs`, `src/judge.rs`, `src/run.rs`
* **Mechanism:**
  - Add `[overlay]` section to `Binding`:
    - `base_artifact: PathBuf` (or `--base <file>`)
    - `slot_offset: u64` (offset inside loaded code segment or raw base image)
    - `slot_len: usize`
    - `clobber_allowlist: Vec<String>` (registers allowed to differ from entry to slot exit; all other GPR/SIMD registers MUST be preserved!)
    - `pad_nop: bool` (default `true`; pads tail `[patch.len()..slot_len]` with ISA NOPs)
  - `Image::overlay_patch` loads the base image, verifies `patch.len() <= slot_len`, overwrites `[slot_offset .. slot_offset + slot_len]` inside the executable segment, and sets entry/stop monitors around the slot (or calls the surrounding function).
  - `judge.rs` adds `machine.abi.clobber_allowlist` when `clobber_allowlist` is non-empty, checking every non-allowlisted register stayed identical.
* **Test:** Build a synthetic prebuilt raw/ELF/Mach-O host binary containing a placeholder NOP sled slot; verify a patch exceeding `slot_len` is rejected (`SLOT_OVERFLOW`), a patch clobbering a non-allowlisted register is `REJECT`, and a valid replacement patch is `ACCEPT_WITHIN_SCOPE` while preserving the rest of the base binary.

### ⑧ Assembler-Free Binary-Space Superoptimization (`mukoz optimize`)
* **Files:** `src/optimize.rs` (new), `src/main.rs`
* **Mechanism:**
  - CLI: `mukoz optimize <suite.toml> --seed <seed.bin> --budget <N> [--measure-native] [--sfi-profile <name>] [--out <best.bin>]`
  - Operates directly on `Vec<u32>` (AArch64 instruction words, excluding final `RET` or preserving control-flow invariants):
    - Mutation operators: (1) independent instruction swap, (2) scratch-register rename (`x9..x15` within liveness), (3) NOP / redundant-move removal, (4) equivalent instruction substitution (e.g., `MUL` by power-of-2 ↔ `LSL`, `ADD Rd, Rn, #0` ↔ `MOV Rd, Rn` removal, `SUB x, x, x` ↔ `MOVZ x, #0`).
  - **Multi-Stage Filter Pipeline:**
    1. O(N) `sfi::check` (instant discard of unsafe mutations)
    2. Fast 4-case smoke check (via `inprocess` if compiled, else `mukoz-emu-icicle` persistent worker)
    3. Score accepted candidates by `(instruction_count, optional native cntvct_el0 ticks)`
    4. Full contract + regression + boundary check (`run::check`) before declaring the winning binary `ACCEPT_WITHIN_SCOPE`.
* **Test:** Feed a sub-optimal seeded AArch64 routine (containing redundant `NOP`, `ADD x0, x0, #0`, unscheduled moves) to `mukoz optimize` and verify it automatically shrinks byte size / instruction count and produces a smaller `ACCEPT_WITHIN_SCOPE` `.bin`.

### ⑨ Bitmask-Level SFI & Constrained Decoding Export (`mukoz sfi`)
* **Files:** `src/sfi.rs` (new), `src/spec.rs`, `src/run.rs`, `src/judge.rs`, `src/main.rs`
* **Mechanism:**
  - CLI:
    - `mukoz sfi check <artifact.bin> --isa <aarch64|x86_64> [--profile <name>]`
    - `mukoz sfi export-mask --isa aarch64 --profile <name>` (outputs JSON bitmask rules: `word_masks: [{ mask, value, allow_or_deny, reason }]` + byte-level prefix DFA spec for constrained LLM decoding).
    - `mukoz check <suite.toml> --sfi-profile <name>` (or `[sfi] profile = "..."` in `suite.toml`): runs SFI as a fail-closed machine property `machine.sfi.allowed_subset` prior to execution.
* **Test:** Verify `aarch64-sandbox-v1` rejects `SVC #0` (`0xd4000001`), `BR x16` (`0xd61f0200`), `MRS x0, TPIDR_EL0`, and `MOV x18, #1`, while admitting clean arithmetic/NEON + `RET` bytes, and verify `export-mask` JSON correctly classifies those exact 32-bit words.

### ⑩ Minimal-TCB End-to-End Attestation & Fail-Closed `MAP_JIT` Loader
* **Files:** `src/attest.rs` (new), `src/jit_loader.rs` (new), `src/store.rs`, `src/main.rs`
* **Mechanism:**
  - **Ed25519 over `sha2` (RFC 8032):** Self-contained pure-Rust Ed25519 keygen, sign, and verify module in `src/attest.rs` (tested against official RFC 8032 test vectors!).
  - **CLI:**
    - `mukoz keygen --out <key.json>`
    - `mukoz attest <suite.toml> --artifact <file.bin> --key <key.json> [--sfi-profile <name>] [--out <attestation.json>]` — runs full `check` (refuses unless `Admission::AcceptWithinScope`), records `artifact_sha256`, `contract_digest`, `binding_digest`, `sleigh_digest`, `engine`, `sfi_profile`, and signs the canonical JSON payload.
    - `mukoz verify-attestation <attestation.json> --artifact <file.bin> --pubkey <hex>` — verifies signature + digest offline without touching any compiler/assembler.
  - **Fail-Closed `MAP_JIT` Loader (`src/jit_loader.rs`):**
    - `load_and_execute_attested(bytes, &attestation, &pubkey, expected_contract_digest, args)` verifies: (1) Ed25519 signature valid, (2) `sha256(bytes) == attestation.artifact_sha256`, (3) `attestation.admission == "ACCEPT_WITHIN_SCOPE"`, (4) `contract_digest` matches, (5) `sfi::check` passes if specified. Only then maps `MAP_JIT` (`PROT_READ | PROT_WRITE | PROT_EXEC`, `pthread_jit_write_protect_np`) and executes. Any 1-bit flip in code, attestation, or pubkey MUST return an error before `mmap`.
* **Test:** RFC 8032 Ed25519 test vector pass; end-to-end `keygen → attest → load_and_execute_attested` succeeds on verified AArch64 routine and fails closed on 1-bit tampered binary, tampered signature, wrong contract digest, or `REJECT` verdict.

---

## 3. Proposed 4-Workstream Team Split

To execute in parallel with zero file contention, Claude Code should organize a 4-worker team + Lead integration:

| Workstream | Approaches | Owned Files | Key Deliverable |
| :--- | :--- | :--- | :--- |
| **WS1: Native & Silicon** | ① AMX, ④ Silicon Probe | `src/native_macos.rs`, `src/host.rs`, `src/silicon_probe.rs`, `emu-icicle/src/amx.rs`, `emu-icicle/src/main.rs` | Darwin `MAP_JIT` child runner, macOS probe, AMX emulator + HW execution, `probe-silicon` |
| **WS2: Contracts, Image, Patch & Polyglot** | ② Encoding/Watermark, ③ Polyglot, ⑥ Patch, ⑦ Overlay | `src/binary_props.rs`, `src/patch.rs`, `src/image.rs`, `src/spec.rs`, `src/judge.rs`, `src/run.rs` | `[binary_properties]`, `[[targets]]` multi-ISA, `[patch_template]`, `[overlay]` + `clobber_allowlist` |
| **WS3: Library, In-Process, SFI & Superopt** | ⑤ In-Process Lib, ⑧ Superopt, ⑨ SFI | `Cargo.toml`, `src/lib.rs`, `src/inprocess.rs`, `src/sfi.rs`, `src/optimize.rs`, `include/mukoz.h` | `libmukoz` + C-ABI, `--features inprocess`, `sfi` check/export-mask, `mukoz optimize` |
| **WS4: Attestation, JIT Loader & Unified E2E** | ⑩ Attestation/JIT + All-10 Integration | `src/attest.rs`, `src/jit_loader.rs`, `src/store.rs`, `tests/binary_native_10.rs` | RFC 8032 Ed25519 `attest`, fail-closed `MAP_JIT` loader, E2E suite covering ①–⑩ |
| **Lead (Claude Code)** | Integration & Verification | `src/main.rs`, `docs/13-design-review.md`, `docs/13-implementation-report.md` | CLI dispatch wiring, cross-WS integration, full `cargo test` runs across default / `inprocess` / `enterprise` |

---

## 4. Acceptance Criteria

1. `cargo test` (default MIT/Apache-2.0 build) passes 100% of existing tests + all new unit/integration tests for ①–⑩.
2. `cargo test --features inprocess` passes in-process verification & sub-ms warm timing checks.
3. `cargo test --features enterprise` passes without feature conflicts or license boundary violations.
4. Every one of the 10 approaches has a dedicated, deterministic test in `mukoz/tests/binary_native_10.rs` (with host-specific hardware tests like AMX native execution gated cleanly by `cfg(all(target_os = "macos", target_arch = "aarch64"))` and explicit fallback reporting if entitlements block an instruction).
