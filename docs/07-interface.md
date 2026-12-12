# 07 Interface

## 7.1 Policy

- The MVP interface is only a **CLI that outputs JSON**. AI agents, humans, and CI all use the same CLI. A Rust program can also call the same `check` through the library (§7.7); it has no other verdict logic.
- Every command prints the same JSON envelope (7.3) on stdout; there is no other output format (no `--format` option). `mukoz` without a command, with an unknown command or option, or with `--help` prints the usage on stderr instead (exit 2, or 0 for `--help`). A display built on the envelope holds no admission logic.
- JSON-RPC (stdio) and MCP are later extensions that expose the same operations over a different transport (chapter 10).
- The CLI cannot run arbitrary shell, run arbitrary host paths, change Policy, change signing or OS settings, or deploy.
- There is no dependency on an LLM SDK or API key.

## 7.2 Commands

| Command | Description | Runs the subject? |
|---|---|---|
| `mukoz platform probe` | Probe and store host information and the capabilities of each Executor | Only test code for capability checks |
| `mukoz platform qualify --isa <isa>` | Run the engine qualification and store an `EngineQualification` | Test code only |
| `mukoz platform show` | Show the stored host information, capabilities, and qualification records | No |
| `mukoz inspect <file>` | Register a snapshot and return the format-check result and a LoadPlan | No |
| `mukoz check <suite.toml> [--artifact <file>] [--fail-fast]` | Load → plan → run → assess → admission, in one step | Yes |
| `mukoz consistency <suite.toml> [--gate] [--store <dir>]` | At each planned case, whether the contract's ensures and frame claims contradict each other; a contradiction only with a checked certificate (ADR-35) | No |
| `mukoz plan <suite.toml> [--artifact <file>]` | Build and fix a Plan and return its ID | No |
| `mukoz run <plan-id>` | Run a fixed Plan | Yes |
| `mukoz assess <run-id>` | Reissue the admission against the current subject context | No |
| `mukoz show <id> [--page N] [--disasm]` | Partial retrieval of a claim / finding / case / counterexample / trace / diagnostic information | No |
| `mukoz replay <counterexample-id>` | Re-run a counterexample (if the subject has changed, a diagnosis in the new context) | Yes |
| `mukoz shrink <counterexample-id>` | Shrink a counterexample while preserving the property and the premises | Yes |
| `mukoz regressions list <suite.toml>` | List the regression cases for that contract and target | No |
| `mukoz regressions prune <suite.toml> --case <id>…` | Explicitly remove regression cases. The removal is recorded | No |
| `mukoz schema list` / `schema print <id>` | Show the input and output schemas | No |
| `mukoz sfi check <file> [--profile <name>]` | Check every 32-bit word of a raw AArch64 file against an instruction-subset profile (ADR-28). Default profile `aarch64-leaf-v1` | No |
| `mukoz sfi export [--profile <name>]` | Print the profile's allowlist table as canonical JSON with its sha256, for constrained decoders | No |
| `mukoz optimize <suite.toml> --artifact <seed> [--budget <checks>] [--out <file>]` | Deletion-only greedy search for a smaller artifact that still gets ACCEPT_WITHIN_SCOPE, with `check` as the oracle (default budget 200 checks) | Yes |
| `mukoz probe-silicon [--spec <probe.toml>] [--policy <policy.toml>]` | Run probe instruction words on the host CPU in the isolated native child and store the classification as `host/silicon-probe.json` in the store | Yes (probe words only) |

`check` is the composition of `plan`, `run`, and `assess`, and has no separate verdict logic.

**Implemented commands (2026-10-05):** `check` (`--artifact` `--module <name>=<file>` `--fail-fast` `--gate` `--store` `--policy`. `--module` replaces a module of a link file, chapter 12. `--policy` is the trial-zone Policy; the default is `policy.toml` in the parent directory of the store), `show` (`--page <n>`: long lists in pages of 32 items, with the next command in `_pages`. `--disasm`: disassemble the preceding instructions with Capstone; in a build without Capstone only the display changes), `shrink` (`--budget`, default 400 executions), `replay`, `inspect` (including the load results for ELF and Mach-O), `regressions list` / `prune`, `platform probe` / `show` / `qualify --isa <x86_64|aarch64>`, `expr check`. `plan` / `run` / `assess` / `schema` are not implemented. Running `mukoz` with no arguments prints usage.

**Added 2026-11-29 ([13-design-review.md](13-design-review.md)):**

- `sfi check <file>` (`--profile`: `aarch64-leaf-v1`, the default, `aarch64-leaf-nopad-v1`, the same without the NOP and BTI padding words, or `aarch64-apple-amx-leaf-v1`, the nopad table plus the AMX words the emulator models: set, clr, ldx / ldy / stx / sty / ldz / stz, fma32, mac16, fma16, any operand register; set/clr balance and operand bits are left to `mukoz check`). `data`: `path`, `allowed`, `profile`, `policy_digest`, `sha256` (of the file), `words`, `violations` (`offset`, `word` or null, `reason`) and `scope`. Exit status 0 when `allowed`, 1 on any violation, 2 on an I/O error or an unknown profile (`UNSUPPORTED_FEATURE`). The profile is an instruction-subset / closed-control-flow policy, not memory isolation (ADR-28): no write to x18 or x30, direct branch targets inside the code, the last word `B` or `RET`.
- `sfi export` (`--profile`): `data.policy` is the allowlist table (`rows`: `class`, `mask`, `value`, `gpr_destination_fields`, `branch`) and the rules; `policy_digest` is the sha256 of the compact JSON of `policy` (keys sorted).
- `optimize <suite.toml> --artifact <seed>` (`--budget`: checks, default 200; `--out`). AArch64 raw routines at entry offset 0 only (`UNSUPPORTED_FEATURE` otherwise). The seed must get ACCEPT_WITHIN_SCOPE (`SEED_NOT_ACCEPTED` otherwise). Each candidate deletes one word and is checked against a scratch store; the winner is then checked against `--store` and written to `--out` only if that check also gives ACCEPT_WITHIN_SCOPE (`OPTIMIZE_NOT_ACCEPTED` otherwise, and nothing is written). `data`: `seed`, `seed_bytes`, `best_bytes`, `best_digest`, `out`, `removed_offsets` (byte offsets in the seed), `checks_used`, `budget`, `completed`, `admission`, `run_id`, `search`.
- `probe-silicon` (`--spec`, `--policy`): the spec, permit and output are in chapter 05 §5.5.

**Added 2026-12-12 (ADR-35):** `consistency <suite.toml>` (`--gate`, `--store`). It reads the Contract and the Suite only (not the Binding or the artifact) and runs nothing. It plans the cases `check` would plan without regressions (the same generator, `requires` filter and appended `values`) and, per case, asks whether some values of `result.*` / `after.*` make every ensures and frame claim true: known subterms are evaluated, the rest is bit-blasted, cases with an identical CNF are solved once, and the external SAT solver (CaDiCaL) answers. An UNSAT answer is shrunk to a minimal set of claims by re-solving and its CNF proof must be accepted by the external checker `xiryu-kernel` (protocol 2, RUP only); the first certified case ends the check. A process-boundary contract is not checked. Each Suite is checked on its own: for a link file, check the root Suite and each `[monitors]` Suite separately.

Each solver or checker call runs in its own process group, led by a guard (`/bin/sh`) that waits for end of file on a pipe whose write end mukoz keeps open (close-on-exec). When mukoz ends during a call, however it ends (Ctrl-C, SIGTERM, SIGHUP, or SIGKILL from a caller's timeout, which a handler could not catch), the guard kills the group, so neither program nor anything it started outlives mukoz (one that leaves the group, e.g. with `setsid`, can). A second guard, in a group of its own, removes the private directory (`$TMPDIR/mukoz-consistency-<pid>-<n>`, mode 0700, holding the proof and its copy, at most 64 MiB each); a normal end removes it before exiting. mukoz installs no signal handler: a catchable signal ends it with that signal's status. A kill of mukoz's process group does not reach the guards, which leave it on purpose and end within about a second of mukoz; a guard that someone else kills protects nothing. A copy of the write end inherited by a process that does not exec (a fork without exec in a program that calls `mukoz::api::consistency`; on macOS, which sets close-on-exec only after creating the pipe, also a program another thread spawns at that moment) delays this protection for as long as the copy lives; a call or run that ends normally never waits for it.

- `data` (`schema` `mukoz.consistency/1`, `method` `solver_checked`): `verdict` is `CONTRADICTION`, `NO_CONTRADICTION_FOUND` (nothing was found at the planned cases; it does not mean consistent) or `UNDECIDED`. `scope`: `contract`, `contract_digest`, `suite`, `suite_digest`, `quantification` (`planned_cases_not_exhaustive`), `cases_planned`, `cases_checked`, `distinct_queries`, `cases_with_abstraction`, `regressions_included` (false). `conflict` (or null): `case_id`, `origin`, `values` (the case's inputs, replayable), where `case_id` is the id `check` gives the same case when the store has no regression cases (`check` numbers its cases after the regression cases it runs, so with n of them the same values have the index n higher), `core` (`property` as in `check`, `<contract.id>/<ensures id>` or `<contract.id>/frame.<state>`; `residual`, the claim reduced at the case, for display only; `abstracted`) and `certificate` (`cnf_sha256`, `cnf_vars`, `cnf_clauses`, `proof_sha256`, `proof_bytes`, `encoder`, `solver` `{program, version}`, `checker` `{program, protocol, sha256, result}`, `stored`). `undecided` (at most 32 of `undecided_total`): `case_id` when per case, `reason` and `message`; reasons are `SOLVER_UNAVAILABLE`, `CHECKER_UNAVAILABLE`, `SOLVER_LIMIT`, `CHECKER_LIMIT`, `SOLVER_ERROR` (a solver model that falsifies its CNF also stops the check, as `ENCODER_MISMATCH` does), `CNF_LIMIT`, `PROOF_LIMIT`, `TIME_LIMIT`, `CERTIFICATE_REJECTED`, `ENCODER_MISMATCH` (a solver model that the evaluator contradicts: an internal inconsistency; the check stops), `TEMP_DIR_UNAVAILABLE` and `UNSUPPORTED_FEATURE`. `limitations`, `limits` (`call_seconds` 10 per solver or checker call; `total_seconds` 120: no call runs past it and no case starts after it, so the command ends at most one case's encoding later; `max_clauses` 200,000 and `max_eval_steps` 10,000,000 per case, `CNF_LIMIT` when exceeded; `max_proof_bytes` 64 MiB, checked when the solver has ended: while it runs, its disk use is bounded only by its time limit).
- Without `--store` nothing is written (unlike the other commands, there is no default store). With it, the core CNF and the proof are stored as objects (`certificate.stored`, re-checkable with `xiryu-kernel <cnf> <proof>`) and the result as `cons-<digest12>` for `show`.
- Exit status 0 when the check completed (any verdict), 2 on a load, plan or store-write error, 4 when the `--store` directory cannot be opened. With `--gate`: `NO_CONTRADICTION_FOUND` = 0, `UNDECIDED` = 10, `CONTRADICTION` = 11.

Environment: `mukoz` reads `MUKOZ_EMU` (the emulator program, §7.7), `MUKOZ_SAT_SOLVER` and `MUKOZ_DRAT_CHECKER` (the programs of `consistency`; each is otherwise `cadical` / `xiryu-kernel` next to the mukoz executable, else the first executable file of that name on PATH) and `MUKOZ_PROBE_DEBUG` (diagnostic output of the host probe) only. There is no `MUKOZ_NO_FALLBACK`, and setting it changes nothing: there is no fallback to switch off. An unsupported instruction, system call or feature is already `UNSUPPORTED_*` and HOLD, never a substitute result (chapter 10 §10.3).

**Options:**

- `--artifact <file>`: Override the Suite's `[artifact] path`. Use it when the file name changes on every generation (chapter 04 §4.7).
- `--fail-fast`: Stop at the first counterexample without running the remaining cases. Regression cases run first, so a recurrence is seen immediately. The result is valid as REJECT, but the number of unrun cases is reported (chapter 06 §6.6). ACCEPT_WITHIN_SCOPE requires running all cases, so do not use it when confirming a pass.

## 7.3 Output envelope

```json
{
  "api_version": "mukoz/1",
  "command": "check",
  "ok": true,
  "data": {
    "run_id": "run_…",
    "execution": "completed",
    "assessment": {
      "admission": "ACCEPT_WITHIN_SCOPE",
      "context_match": true,
      "release_authorized": false,
      "scope": {
        "contract": "arith.add64",
        "target": "x86_64/raw/sysv-x86_64/none",
        "platforms": [
          { "executor": "emulated", "host": "linux-x86_64", "engine": "icicle-emu git 3292602fd485 … via mukoz-emu-icicle 0.1.0" }
        ],
        "quantification": "enumerated_cases_not_exhaustive",
        "cases_planned": 4160,
        "cases_completed": 4160,
        "cases_failed": 0,
        "missing_required_claims": 0
      },
      "limitations": ["not_all_bv64_pairs", "not_native_execution"]
    },
    "claims_preview": { "total": 6, "returned": 1, "next_offset": 1, "truncated": true, "items": [] }
  },
  "errors": []
}
```

This is an illustrative shape, not measured output.

- `ok: true` means "the operation completed", not that the check succeeded. Read the admission from `data.assessment.admission`. Even if the subject is REJECT, `ok: true` holds when the check itself finished correctly.
- Output of the subject (stdout, etc.) goes only into fields that are escaped and marked `untrusted` (chapter 08 §8.6).
- `scope` also carries `contract_digest`, `binding_digest`, `suite_digest` and `evaluator` (added 2026-11-29), the inputs of `subject_context` (chapter 03 §3.5), so that a signed `check` output names what the admission depended on (chapter 08 §8.8).

## 7.4 Exit codes

| Exit code | Meaning |
|---|---|
| 0 | The operation completed (default; unrelated to the admission) |
| 1 | `platform qualify`: the qualification ran and did not pass. `sfi check`: the file has a violation |
| 2 | Usage or input error, and any other failure not listed under 4, including a failed write to the store (`check`, `consistency --store`, `shrink`, …) |
| 4 | The store directory cannot be opened or created (`check`, `consistency --store`, `platform probe` / `show` / `qualify`; the other commands give 2). Also `platform probe` when storing its record fails, and `platform qualify` (except a missing or unknown `--isa`: 2) and `probe-silicon` on any error |

No code path returns 3. An internal error that panics ends the process with Rust's panic status 101 and prints no envelope.

To turn the admission into an exit code in CI, add `--gate`. Only then are ACCEPT_WITHIN_SCOPE = 0, HOLD = 10, and REJECT = 11 returned. Without `--gate`, the admission and the exit code are not mixed.

## 7.5 Generate-and-check loop

A procedure for the loop in which the AI generates a binary, Mukoz checks it, and the AI reads the result and fixes it.

```text
1. Prepare (human or AI): Write the Contract, Binding, and Suite. Do not write the artifact path in the Binding
2. Generate (AI):         Produce build/add64.bin (outside Mukoz)
3. Check:                 mukoz check suites/add64.toml --artifact build/add64.bin --fail-fast
4. Read the result:       Look at data.assessment.admission
     REJECT  → go to 5
     HOLD    → Read the reason. If it is unsupported or lacking capability, it is a problem of the generation approach or the Suite/Policy. Do not fix it as a fault of the subject
     ACCEPT  → go to 6
5. Diagnose:              mukoz show <finding-id>          failure point, recent instructions, violating access, value mismatch
                          mukoz shrink <counterexample-id>  shrink the counterexample if needed
                          → go back to 2 and fix. The counterexample enters the next check automatically as a regression case
6. Confirm:               mukoz check suites/add64.toml --artifact build/add64.bin   (without --fail-fast)
                          If ACCEPT_WITHIN_SCOPE, it passes within that scope. Read limitations to confirm the scope
```

- Re-run `check` after every fix. Do not skip the verdict by leaving "this binary passed" in the AI's memory.
- The agent needs to hold only the Suite path, the artifact path, the latest run ID, and the IDs of the finding / counterexample it is working on. Do not construct digests by guessing.
- Regression cases are bound to the contract, not the artifact, so they apply automatically to a new binary (chapter 04 §4.8).
- To include native execution in the loop, the owner must configure a trial zone and the isolation capability must be confirmed (chapter 08 §8.4). Without that configuration, the loop runs on emulated only.
- The limits on the number of iterations and on time are set outside Mukoz (on the agent side). Mukoz has limits for each single check.

## 7.6 Limits

| Target | Initial limit |
|---|---|
| Artifact | 64 MiB |
| Expression | depth 64, 8,192 nodes in total |
| Plan | 8,192 cases |
| Guest memory | 16 MiB per case (huge virtual regions are not actually allocated) |
| Detailed trace | 4 MiB per case, 256 MiB per run in total |
| Summary output | target of 8 KiB |
| Page | at most 32 items, 64 KiB |
| stdout/stderr | 1 MiB each per case (can be made smaller in the Suite) |

Limits can be lowered further by Policy. They cannot be raised during a run. If cases remain unrun because of a timeout, the result is HOLD. Unlimited execution is not the default.

## 7.7 Library

Mukoz is also a Rust library (ADR-29). `src/lib.rs` declares `mukoz::cli` (`cli::main()` returns the exit status; `src/main.rs` only calls it) and `mukoz::api`, a narrow surface for Rust programs that call Mukoz operations in one process and reuse the persistent emulator worker. Every other module is private to the crate. The checks still run the emulator as a separate program (chapter 03 §3.3); there is no in-process emulator and no C ABI.

Every function in `mukoz::api` accepts only standard Rust / `std::path::Path` / slice inputs (plus `CheckOptions<'_>`), returns `anyhow::Result<serde_json::Value>` containing the same `data` object that the CLI prints, and exposes no internal Mukoz types:

- `check(suite, artifact, store)` and `check_with_options(suite, artifact, store, &CheckOptions { policy, modules, fail_fast })` — full parity with `mukoz check`, including `--policy`, `--module`, and `--fail-fast`.
- `show(id, page, disasm, store)`, `shrink(counterexample_id, budget, store)`, `replay(counterexample_id, artifact, store)` — counterexample navigation, shrinking, and replay.
- `inspect(path)`, `regressions_list(suite, store)`, `regressions_prune(suite, case_id, store)` — static inspection and regression-case management.
- `platform_probe(store)`, `platform_qualify(isa, store)`, `platform_show(store)` — host capability probing, ISA engine qualification, and platform status.
- `sfi_check(path, profile)`, `sfi_check_bytes(code, profile)`, `sfi_export(profile)` — AArch64 instruction-subset policy checking (on a file or in-memory bytes) and allowlist export.
- `optimize(suite, seed, budget, out, store)`, `probe_silicon(spec, policy, store)` — binary-space deletion search and policy-gated silicon probing.
- `consistency(suite, store: Option<&Path>)` — parity with `mukoz consistency` (`None`: nothing is written).

The emulator program is found as for the CLI: `$MUKOZ_EMU`, else `mukoz-emu-icicle` next to the running executable, else the first executable file of that name on PATH (chapter 03 §3.3), so a library caller whose executable lives elsewhere sets `MUKOZ_EMU`. Measured on one Apple M4 Max (release, 200 warm calls in one process, not a guarantee): 1 case p50 0.34 ms, max 0.62 ms; 4 cases p50 0.55 ms, max 0.79 ms.

## 7.8 Compatibility

- `mukoz/1` is the version of the output envelope. The schema versions of Contract, Binding, Suite, and evidence are kept separately.
- When an output type changes, publish the schema. A breaking change gets a new version.
- The mapping to the 12 operations of the old Mukoz v0.3 that version 0.4 assumed will be decided after checking the old implementation's code and schema (unverified, because it does not exist in this repository).
