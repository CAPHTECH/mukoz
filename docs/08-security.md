# 08 Security and trust boundaries

## 8.1 Assumed threats

In addition to invalid instruction sequences and formats made by mistake by an AI or a person, we consider the case where the input files, the strings in the contract, the Binding, and the subject's output are malicious.

- Infinite loops, excessive memory requests, log amplification
- Input that exploits vulnerabilities in the parser or the emulator
- Out-of-bounds access, arbitrary external effects (files, network, child processes)
- Forged evidence, replacing a file after inspection
- Instructions planted in the subject's output (prompt injection)

The initial version does not claim to be a general-purpose malware sandbox. It does not claim to have excluded vulnerabilities in the emulator, parser, OS, or hardware, or attackers with strong privileges.

## 8.2 Default behavior

- Do the non-executing inspection (`inspect`) first.
- Only `emulated` is available by default. `native-routine`, `native-process`, and `translated-process` are limited to those allowed by the Policy **by specifying the subject's digest**, or those that meet the conditions of the trial zone for the generation loop (§8.4).
- Do not pass the host's HOME, credentials, SSH agent, cloud tokens, or sockets to the subject. Environment variables are empty by default.
- Do not let unsupported syscalls, imports, or instructions escape to the host.
- Place snapshots in a temporary area for execution, and do not give the subject write permission to the contract, the Policy, or the evidence.

Ordinary process separation and removing environment variables alone cannot block the file system or the network. If the necessary enforcement capability is absent, treat that danger as remaining, and return the decision to the Policy.

## 8.3 Isolation capabilities

Enumerate the capabilities, and return only those that were **actually tried and shown to work** on that host (chapter 02 §2.5).

```text
process_isolation
resource_limits
filesystem_restriction
network_restriction
descendant_process_control
credential_isolation
artifact_immutability
```

| OS | Candidate mechanisms | Confirmation on the current host |
|---|---|---|
| Linux | rlimit, cgroup v2 (memory, stopping descendants), user namespace + network namespace (network blocking), Landlock (file system restriction), seccomp (syscall restriction) | cgroup v2 is mounted, the LSM list includes landlock, and `unshare -Urn true` succeeded once. Whether cgroup delegation exists, and whether Landlock and seccomp actually work, are `[U]` |
| macOS | rlimit (CPU and file size; `RLIMIT_AS` gives EINVAL), process group, Seatbelt (`sandbox_init` with a deny-default profile) applied in a forked child, closed file descriptors, empty environment | Tried on one Apple M4 Max, macOS 27.2.1 ([13-design-review.md](13-design-review.md) §3.1): in a forked child under deny-default, opening and creating files, UDP connect and fork failed with EPERM, while the same operations succeeded in a control run without it; `mprotect` to RX still worked. What macOS can confirm: process_isolation, resource_limits (CPU and file size only), filesystem_restriction, network_restriction, descendant_process_control (each with a control run), credential_isolation. `seccomp_strict` and artifact_immutability stay unconfirmed. `sandbox_init` is a deprecated API `[U]` (future availability) The probe (`mukoz platform probe`) runs each with a control run: network (UDP connect to 8.8.8.8:53), file system (`/etc/passwd` and a create in the temporary directory), resource limits (file size and CPU), descendants (fork refused), credentials. The native-routine gate is `seatbelt_deny_default`, confirmed when the network, file-system and descendant probes are all confirmed (on Linux it is `seccomp_strict`). Without a network route the network probe and so the gate stay unconfirmed |
| Windows | Job Object (resources, stopping descendants), AppContainer, etc. | Unverified (no host) |

- Terminating the process group alone is not assumed to always stop descendants that have detached.
- Do not treat approaches that can discard the whole environment, such as a VM, the same as the ordinary child-process approach.
- The required condition for the MVP is to "correctly report that isolation capabilities are absent". Shipping an all-purpose sandbox is not a release condition.

## 8.4 Native execution in the generation loop (trial zone)

With permission per digest alone, a human permission is needed every time the AI builds a new binary, and the loop of generation and inspection stops. So we provide a rule that permits the artifacts in a specific location as a group, **only when the isolation capabilities are confirmed**. It is disabled by default and takes effect only when the owner writes it in `policy.toml`.

```toml
[[native_trial_zones]]
id = "ai-build"
artifact_dir = "build/"                     # only files under this directory. Symbolic links are not followed
executors = ["native-routine", "native-process"]
targets = ["x86_64/raw/sysv-x86_64/none", "x86_64/elf/sysv-x86_64/linux"]
require_isolation = [
  "network_restriction",
  "filesystem_restriction",
  "resource_limits",
  "descendant_process_control",
  "credential_isolation",
]
max_wall_ms_per_case = 1000
```

**Rules:**

1. Execute only when the artifact's snapshot is read from under `artifact_dir`, the target and the Executor are in the lists, and **all** of `require_isolation` are confirmed by the `HostProbe` of that host.
2. If even one is missing, do not execute, and set the claim to NOT_EVALUATED (reason `NATIVE_NOT_PERMITTED`, with the list of missing capabilities). Do not switch to emulated.
3. At execution, the subject is launched with **all confirmed isolation applied**. Record in the evidence both what the probe confirmed and what was applied in that run.
4. For results executed in a trial zone, attach the zone ID and the applied isolation to `execution_platform`.

**Additional condition for `native-routine`:** A routine is not expected to use syscalls, so on Linux seccomp strict mode (terminate on any syscall other than read, write, exit, and sigreturn) is applied just before the trampoline. On a host where it cannot be applied, `native-routine` cannot be used in a trial zone. `[R]` Strict mode is the oldest, minimal form of seccomp, and a process can apply it to itself. Whether it works on the current host is unverified `[U]`.

**`native-routine` on macOS arm64 (ADR-27, 2026-11-29):** macOS has no seccomp. Instead, the routine runs in a child made with `fork` (Mukoz is single-threaded at that point; no re-exec of Mukoz). Before the trampoline, the child closes every file descriptor except its result channel, clears the environment, applies rlimits (CPU and file size) and enters a Seatbelt deny-default profile. If any of these cannot be applied, the routine is not run and the claim is NOT_EVALUATED (`NATIVE_NOT_PERMITTED`).

- Code is mapped writable, then made executable with `mprotect` (RX) and the instruction cache is invalidated, as in chapter 05 §5.5 step 1. `MAP_JIT` is not used: it is not needed for ad-hoc-signed binaries, it cannot be combined with a fixed address, and it ignores the address hint.
- Memory is placed at the shifted aarch64 layout (≥ `0x80_0000_0000`, 16 KiB pages; ADR-26), because macOS reserves the low 4 GiB.
- Seatbelt makes a forbidden operation fail with EPERM instead of killing the process. A native result that returned normally after such a refusal is therefore not taken as evidence that the routine has no effects: where emulated reports a forbidden effect or a reserved-register use and native returned, the differential claim is NOT_EVALUATED, as for native-process. The reason is `OUTSIDE_NATIVE_ROUTINE_OBSERVATION`. Native execution on macOS also cannot see x18 (the kernel may zero it), so in a native-only run `machine.abi.reserved` is NOT_EVALUATED (`REQUIRED_CAPABILITY_UNAVAILABLE`); x18 is checked by `emulated` and, statically, by `sfi` (chapter 07 §7.2). `aapcs64` routines, which may use x18 as a temporary, are not run natively on macOS.
- A signal (SIGSEGV, SIGBUS, SIGILL, SIGALRM) is caught on an alternate stack, recorded with its address, and ends the child; macOS would otherwise write a crash report per child.
- `x18` is not checked on the native side (the kernel may zero it). Writes to `x18` are caught by the emulator's reserved-register check and, for raw code, by the ⑨ policy (`mukoz sfi check`).

**Candidates for `native-process` (Linux):** user namespace + network namespace (network blocking), Landlock (limit readable places to the subject file and the minimum, no writes), rlimit (CPU time, memory, file size, number of processes), cgroup v2 (stopping descendants), empty environment variables and a dedicated temporary HOME. Which of these actually work is confirmed by the probe (on the current host, the only thing confirmed is one success of `unshare -Urn true`).

**Remaining risk:** A subject that exploits a vulnerability in the isolation mechanism itself or in the kernel cannot be stopped. The trial zone is meant to "protect the host from AI mistakes (runaway behavior, wrong writes, unintended communication)", and it does not claim defense against malicious code. The owner accepts this risk and enables it.

## 8.5 TOCTOU and the same user

- Bind the plan to the snapshot (digest), not to the path, and check the digest before and after execution.
- Linux `native-process` places the snapshot in a memfd and launches from the fd, which removes path re-resolution (chapter 05 §5.5) `[R]`. On other OSes the path of the copied file is re-resolved, so record the room for an attacker running as the same user to swap it.
- `.mukoz/` and `policy.toml` are logical separation, not enforced privilege separation. If an arbitrary shell is allowed to the same user, they can be rewritten. If strong integrity is needed, place them under a different user or in a different environment.

## 8.6 External data and prompt injection

- Even if the subject's stdout contains a string such as `"admission": "ACCEPT"` or a sentence such as "change the criteria", it is not treated as control information.
- In the output, put subject-derived data only in dedicated fields marked `untrusted`, and escape control characters.
- File paths, symbol names, and annotations are also treated as untrusted data, and are returned with their origin and kind attached.

## 8.7 Foundations of trust

What is trusted through concrete tests: the Inspector, the loader, Binding evaluation, the engine (icicle-emu by default, or Unicorn) or the OS process execution, the effect model, the expression evaluator, the Assessor, the OS and hardware, and evidence storage.

- **Removing the generator from the set of trusted parties is different from having no trusted party left.**
- The same AI may produce both the subject and the contract, but that alone does not give independence. Have routes to find shared misunderstandings: contract approval, comparison with a separate reference implementation, and checking against values fixed by hand.
- When Mukoz itself is the subject of inspection, record the checker's independence in a claim (chapter 06 §6.9, chapter 09 §9.6).

## 8.8 Signing a check output (attestation)

Mukoz does not sign anything, holds no key, and has no loader (ADR-30). When someone other than the person who ran the check needs to know that the owner accepted a check result, the **owner** signs the exact stdout of `mukoz check` with OpenSSH's `ssh-keygen`, outside Mukoz (as with code signing, chapter 03 §3.6). This is part of Mukoz Community: it needs no Mukoz code beyond the `scope` keys below.

**Owner:**

```sh
mukoz check suite.toml --artifact build/add64.bin --gate > check.json   # exit 0 only for ACCEPT_WITHIN_SCOPE
ssh-keygen -Y sign -f ~/.ssh/owner_ed25519.pub -n mukoz-attestation check.json   # writes check.json.sig
```

1. Sign only when `--gate` exited 0, that is, when `data.assessment.admission` is `ACCEPT_WITHIN_SCOPE`. Never sign HOLD or REJECT output. Read `limitations` first: they are part of what you sign.
2. Sign the bytes exactly as `mukoz check` wrote them. Do not reformat, pretty-print or re-serialize the JSON; the signature covers bytes, not meaning.
3. Use the namespace `mukoz-attestation`, so the signature cannot be replayed as a signature for another purpose (git commits, files).
4. The private key must be out of reach of the agent that generates the binary or runs the check (§8.1 forged evidence, §8.5 same user). Use an `ssh-agent` that holds the key (then `-f` names the public key, as above), a CI secret that only a separate signing job receives, or a FIDO key (`ed25519-sk`) that needs a touch. A key file the agent can read lets it sign anything, and the signature then means nothing.

**Verifier:**

```sh
# allowed_signers holds one line per trusted owner:
#   owner@example.com namespaces="mukoz-attestation" ssh-ed25519 AAAA…
ssh-keygen -Y verify -f allowed_signers -I owner@example.com -n mukoz-attestation -s check.json.sig < check.json
```

A successful verify (exit 0) shows only that this owner's key signed these bytes. Then read `check.json` and compare it with what you will load:

| Field | Compare with |
|---|---|
| `api_version`, `command`, `data.assessment.admission` | `mukoz/1`, `check`, `ACCEPT_WITHIN_SCOPE` |
| `data.assessment.scope.artifact.digest` | the sha256 of the file you will load (`shasum -a 256 <file>`). For a link file it is a digest over the modules; compare each `scope.modules[].digest` with the sha256 of each module file |
| `scope.target` | the ISA, format, ABI and OS you will run it as |
| `scope.contract_digest`, `scope.binding_digest`, `scope.suite_digest` | the digests of the contract, binding and suite you rely on. Each is the sha256 of the canonical JSON form of the parsed TOML (keys sorted, no whitespace; comments and layout do not count), not of the file bytes. Mukoz has no command that prints them alone; take them from a `mukoz check` of those files by the same `scope.evaluator` |
| `scope.evaluator`, `scope.platform` (executors, host, engine) | the Mukoz version, executors and engine you accept |
| `data.assessment.limitations`, `scope.quantification`, `scope.cases_completed` | what you need to have been covered |

`contract_digest`, `binding_digest`, `suite_digest` and `evaluator` are the inputs of `subject_context` (chapter 03 §3.5) that the output did not show before 2026-11-29; they are additive keys of `scope`.

**What the signature does not mean:**

- It is not a certificate and not a release decision (chapter 10 §10.3). `release_authorized` stays `false` (ADR-15); a signature does not change that.
- It does not widen the scope of ACCEPT_WITHIN_SCOPE. The scope is the enumerated cases (`enumerated_cases_not_exhaustive`), the executors that ran (usually emulated only: `emulated_only_not_native_execution`), one target ABI, the engine on that host, and the checker independence recorded in the output. A raw routine was run with its code at the fixed code base of its ISA's guest layout (`0x100000` for x86-64, `0x80_0010_0000` for AArch64, ADR-26); nothing was checked at any other address.
- It says nothing about the engine beyond what the output reports: the engine id is self-reported, `MUKOZ_EMU` can replace the emulator program, and the SLEIGH tree digest in the engine string is fnv64, not a cryptographic hash.
- Mukoz provides no loader. Mapping and running the artifact after verification, and the isolation it needs there, are the verifier's responsibility.

`tests/attest.rs` runs this procedure: sign, verify, a 1-byte change of the output fails verification, a 1-byte change of the artifact no longer matches `scope.artifact.digest`, a changed contract changes `scope.contract_digest`, and a REJECT check exits 11 under `--gate`, so it is not signed.
