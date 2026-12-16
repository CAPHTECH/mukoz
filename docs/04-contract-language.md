# 04 Contracts, Binding, Suite

## 4.1 Write the three separately

```text
Contract: returns the 64-bit wrapping sum of a and b.          (ISA-independent)
Binding:  on x86_64 SysV, a=rdi, b=rsi, result=rax.            (platform-dependent)
Suite:    Cartesian product of boundary values plus 4096 random cases with a fixed seed. (checking method)
```

- A Contract knows nothing about register assignment. Several Bindings, one per ISA, can be attached to the same Contract.
- A Binding does not define what is correct.
- A Suite does not remove required claims.

## 4.2 File format

- The format humans write is **TOML**. The canonical form between machines is **JSON**. Both are converted to the same internal model and identified by the digest of the normalized JSON.
- Unknown fields and duplicate keys are rejected.
- Expressions are written as **strings** inside TOML/JSON (4.3) and converted to a typed AST on load. The normalized JSON stores the AST, not the expression string.
- Each file carries a version, as in `schema = "mukoz.contract/1"`.

## 4.3 Expression language

Arbitrary Python, JavaScript, and shell are not allowed. Only a small typed expression language is interpreted.

### Types

| Type | Meaning |
|---|---|
| `bool` | Boolean |
| `bv8` `bv16` `bv32` `bv64` | Fixed-width bit vector. Arithmetic is modular at that width |
| `bytes` | Variable-length byte string. `max_len` is required at declaration |

Mathematical integers, floating point, and widths of 128 bits or more will be added in a later version.

### Syntax

```text
expr    := or_expr
or_expr := and_expr ("or" and_expr)*
and_expr:= not_expr ("and" not_expr)*
not_expr:= "not" not_expr | cmp
cmp     := bitor (("==" | "!=") bitor)?
bitor   := bitxor ("|" bitxor)*
bitxor  := bitand ("^" bitand)*
bitand  := add ("&" add)*
add     := mul (("+" | "-") mul)*
mul     := unary ("*" unary)*
unary   := "~" unary | postfix
postfix := primary ("[" expr "]")*
primary := path | literal | call | "(" expr ")"
        | ("forall" | "count" | "join") IDENT "in" bitor ".." bitor ":" expr
path    := IDENT ("." IDENT)*
call    := IDENT "(" (expr ("," expr)*)? ")"
literal := "true" | "false"
        | "bv" WIDTH "(" "-"? (HEX | DEC) ")" # bv64(0xff), bv8(10), bv16(-1); WIDTH is 8, 16, 32 or 64
        | 'b"' ... '"'                         # bytes, with \n \t \r \0 \\ \" and \xNN escapes
        | 'hex"' HEXDIGITS '"'                 # bytes
        | HEX | DEC                            # only as the width / bit arguments of zext, sext, extract
```

- `+ - * & | ^ ~` apply only to bv operands of the same width. **There is no implicit width conversion.**
- Ordered comparisons must always name their signedness interpretation: `ult ule ugt uge slt sle sgt sge` (two bv operands of the same width; bool). There is no `<` symbol.
- Other functions (`x`, `y`: bv; `b`: bytes):
  - `ite(c, a, b)`: `c` bool, `a` and `b` of the same type. Only the selected branch is evaluated.
  - `zext(x, N)`, `sext(x, N)`: `N` is an integer literal 8, 16, 32 or 64, not below the width of `x`.
  - `extract(x, hi, lo)`: bits `hi..lo` of `x`; integer literals with `hi` below the width of `x` and `hi − lo + 1` = 8, 16, 32 or 64 (the result width).
  - `shl(x, n)`, `lshr(x, n)`, `ashr(x, n)`: `n` has the width of `x`; a shift by the width or more gives 0 (`ashr` of a negative `x`: all ones).
  - `udiv(x, y)`, `urem(x, y)`: unsigned quotient and remainder. `sdiv(x, y)`, `srem(x, y)`: two's-complement signed; the quotient is truncated toward zero and the remainder has the sign of `x`; `sdiv(MIN, −1)` is MIN and `srem(MIN, −1)` is 0. Operands of the same width; the result has that width. A divisor of 0 is an evaluation error (INCONCLUSIVE) for all four.
  - `len(b)` (bv64), `slice(b, off, n)` (`off` and `n` bv64; out of range is an evaluation error), `concat(a, b)` (two bytes).
  - `le_bytes(x)`: `x` as width/8 bytes, little-endian.
  - `dec(x)` and `u16le` / `u32le` / `u64le(b, off)`: §4.10. `addr(<region>)` (bv64): only in a Binding's `[arguments]` (§4.6).
  - Mukoz Enterprise builds (`--features enterprise`) add `fold` and IEEE-754 builtins ([enterprise/README.md](../enterprise/README.md)); other builds reject them with `ENTERPRISE_FEATURE_REQUIRED`.
- `b[i]` is the i-th element of bytes (bv8). An out-of-range index is an evaluation error and counts as neither success nor failure (`EVALUATION_ERROR` → the claim is INCONCLUSIVE).
- `forall i in lo..hi: p` is a bounded quantification over the half-open interval `[lo, hi)`. `i` is bv64. `count i in lo..hi: p` is the number of `i` for which `p` holds (bv64). `join i in lo..hi: e` concatenates the bytes `e` for each `i` (at most 1 MiB). The range may be at most 65,536 long (a fixed limit; longer is an evaluation error); an empty range gives true, 0 and empty bytes.
- `and` and `or` evaluate both operands, so an evaluation error on either side is never hidden. Guard a partial operation (division, index, slice) with `ite`, not with `and`.
- `==` works on bv, bool, and bytes. Comparing bytes requires equal length and all bytes equal.

### Variable namespaces

| Namespace | Meaning |
|---|---|
| `input.*` | Inputs. Immutable values at the start of execution |
| `before.*` | State values at the start |
| `after.*` | State values at the end |
| `result.*` | Return values of the routine |
| `stdout` `stderr` `exit.*` | Observations at the process boundary (4.5) |

Evaluating an expression does not re-run the subject and does not read host files or environment variables. The limits are depth 64 and 8,192 nodes.

## 4.4 Contracts at the routine boundary

### Example 1: 64-bit wrapping addition

```toml
schema = "mukoz.contract/1"
id = "arith.add64"
boundary = "routine"

[inputs]
a = "bv64"
b = "bv64"

[results]
value = "bv64"

[[ensures]]
id = "sum"
expr = "result.value == input.a + input.b"

[effects]
allow = []

[termination]
kind = "must_return"
```

The full property id is `arith.add64/sum`. Omitting `requires` means "always true".

### Example 2: buffer copy (variable length)

```toml
schema = "mukoz.contract/1"
id = "mem.copy"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 256 }

[state]
dst = { type = "bytes", max_len = 256 }

[[requires]]
id = "same_len"
expr = "len(before.dst) == len(input.src)"

[[ensures]]
id = "copied"
expr = "after.dst == input.src"

[effects]
allow = []

[termination]
kind = "must_return"
```

`modifies` is a top-level key, so in TOML it must come before any table heading. For state not listed in `modifies`, a claim that the state at the end equals the state at the start is generated automatically (`frame`), with the property name `<contract id>/frame.<state>`. An ensures id starting with `frame.` is therefore reserved and refused (`CONTRACT_GAP`).

### Example 3: stateful counter (failure path stated explicitly)

```toml
schema = "mukoz.contract/1"
id = "counter.checked_inc"
boundary = "routine"
modifies = ["count"]

[inputs]
n = "bv64"

[state]
count = "bv64"

[results]
status = "bv32"

[[ensures]]
id = "ok_path"
expr = "(result.status == bv32(0)) == (not ult(before.count + input.n, before.count))"

[[ensures]]
id = "ok_updates"
expr = "ite(result.status == bv32(0), after.count == before.count + input.n, after.count == before.count)"

[effects]
allow = []

[termination]
kind = "must_return"
```

The contract states that on overflow the routine "leaves the state unchanged and returns nonzero". If it did not say so, that behavior would not be checked (chapter 01 §1.4).

## 4.5 Contracts at the process boundary

Version 0.4 had no way to write a program's stdout or exit code in a contract. `boundary = "process"` is added.

| Observation | Type |
|---|---|
| `stdout` `stderr` | bytes (`max_len` is the Suite output limit) |
| `exit.exited` | bool (whether it exited normally) |
| `exit.code` | bv32 (the OS exit code. On Linux only the low 8 bits are meaningful) |
| `exit.signaled` / `exit.signal` | bool / bv32 (when it ended by a signal) |
| `input.stdin` | bytes |

```toml
schema = "mukoz.contract/1"
id = "hello.smoke"
boundary = "process"

[inputs]
stdin = { type = "bytes", max_len = 0 }

[[ensures]]
id = "stdout"
expr = 'stdout == b"Hello from raw x86-64 ELF!\n"'

[[ensures]]
id = "exit_zero"
expr = "exit.exited and exit.code == bv32(0)"

[[ensures]]
id = "no_stderr"
expr = "len(stderr) == bv64(0)"

[effects]
allow = ["write:1", "exit"]
```

### Effect vocabulary

`effects.allow` lists the effects that cross the boundary and are permitted. All others are forbidden.

| Effect | Meaning |
|---|---|
| `write:<fd>` | Write to the given fd |
| `read:<fd>` | Read from the given fd |
| `exit` | Process exit |
| `mem:<region>` | The routine has an effect outside the given region (Binding). Normally not written |

For a forbidden effect, the attempt itself is a violation (chapter 06 §6.3). On an Executor that cannot observe effects, this claim becomes NOT_EVALUATED.

### Write robustness contracts separately

The hello example is a smoke contract for an environment in which write always succeeds in full. Whether the program "writes everything or ends with the specified error" in an environment where short writes or failures occur is checked with a separate contract and a separate environment model. Do not claim robustness from the success of a smoke contract.

## 4.6 Binding

### Routine (x86_64 SysV)

```toml
schema = "mukoz.binding/1"
id = "arith.add64@x86_64-sysv"
contract = "arith.add64"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "input.a"
rsi = "input.b"

[results]
value = "rax"

[stack]
bytes = 16384

[completion]
kind = "return_to_sentinel"
```

### AArch64 Binding for the same contract

```toml
schema = "mukoz.binding/1"
id = "arith.add64@aarch64-aapcs64"
contract = "arith.add64"
target = "aarch64/raw/aapcs64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
x0 = "input.a"
x1 = "input.b"

[results]
value = "x0"

[stack]
bytes = 16384

[completion]
kind = "return_to_sentinel"
```

### Code regions

- For a raw routine, omitting `code_regions` makes **the whole file one code region**. Even if the AI changes instruction lengths on each generation, the Binding does not need to be rewritten.
- When instructions and data share a file, state `[[code_regions]]` (`offset`, `size`) and `[[data_regions]]` explicitly. The sizes must not exceed the file length (`BINDING_MISMATCH`).
- A Binding **does not say which file to check**. The artifact is given by the Suite or the CLI (4.7). This lets one Binding be reused for artifacts that change on every generation.

### Routine that uses regions (mem.copy, x86_64 SysV)

```toml
schema = "mukoz.binding/1"
id = "mem.copy@x86_64-sysv"
contract = "mem.copy"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[arguments]
rdi = "addr(dst)"
rsi = "addr(src)"
rdx = "len(input.src)"

[completion]
kind = "return_to_sentinel"
```

- The harness places each region at a separate location and puts an **unallocated guard region** between them. It also detects out-of-region accesses with byte-level access monitoring.
- The placement of regions (alignment and relative position) can be a generation target of the Suite (4.7).
- Pointer arguments are fixed at their entry values and are not re-resolved if a register is later overwritten. Reading state uses `observe_as` to point at a region.
- For each region, mapped, initialized, readable, writable, and unchanged at exit can be specified separately. The default is derived from `access`.

### Machine claims the Binding adds automatically

| claim | Content |
|---|---|
| `machine.returned` | Returned to the return address prepared at entry, with the correct SP (chapter 05 §5.3) |
| `machine.abi.callee_saved` | The ABI's callee-saved registers equal their entry values |
| `machine.abi.stack` | SP is restored, and alignment holds at the specified points |
| `machine.abi.reserved` | Reserved registers are not used (example: x18 on Apple / Windows ARM64), and Apple AMX is off again at return (apple-arm64, emulated) |
| `machine.memory.access` | Every access falls entirely within a permitted region |
| `effects.no_forbidden` | No attempt at a forbidden effect |

The content for each ABI is set by the table in chapter 05 §5.4.

The [security access example](../examples/security_access/README.md) uses these claims to reject
reads from a write-only buffer and temporary writes to a read-only input, even when a control
execution leaves the expected final data. It includes both x86-64 and AArch64 binaries.
The [further security examples](../examples/security_checks/README.md) also exercise ABI claims,
module contracts, signed/unsigned argument extension and permitted effects.

### Process (x86_64 Linux ELF)

```toml
schema = "mukoz.binding/1"
id = "hello.smoke@x86_64-linux"
contract = "hello.smoke"
target = "x86_64/elf/sysv-x86_64/linux"

[entry]
kind = "format_entry"          # ELF e_entry

[process]
argv = ["hello"]
env = {}

[environment]
model = "linux-stdio/1"
write_results = "full-success/1"
```

## 4.7 Suite

```toml
schema = "mukoz.suite/1"
id = "arith.add64.primary"
contract = "arith.add64"
binding = "arith.add64@x86_64-sysv"
executors = ["emulated"]

[artifact]
path = "build/add64.bin"      # Path relative to the Suite file. Can be overridden by the CLI's --artifact

[generate]
seed = "20261004"
boundary = "product"          # Cartesian product of the default boundary values per type
random_cases = 4096

[limits]
instructions_per_case = 100000
wall_ms_per_case = 1000
guest_memory_bytes = 16777216
trace_bytes_per_case = 4194304
```

- `path` in `[artifact]` only shows the location. Identity is decided by the digest of the snapshot taken at load time. The Plan is bound to that digest, and the digest is checked immediately before and after execution (chapter 08 §8.5).
- If neither `[artifact]` nor `--artifact` is given, this is a usage error (exit code 2), not `CONTRACT_GAP`.
- The default boundary values for bv64 are eight: `0, 1, 2, 0x7fff…ffff, 0x8000…0000, 0xffff…fffe, 0xffff…ffff, 0x0101…0101`. The Cartesian product of two inputs gives 64 cases, and with the random cases 4,160. Duplicates are not removed, and the generation order is included in the case ID. The number of duplicate inputs is reported, and the result is never described as "4,160 distinct inputs".
- Boundary values can be added or controlled with `[generate.vars.<variable name>]` (implemented items are in 4.10).
- For bytes, the defaults are length 0, 1, `max_len`, and a random length.
- The required claims are, by default, "all ensures of the Contract + frame + the Binding's machine claims". A Suite can add claims but cannot remove them. Removal is done only by Policy, and that fact is recorded in the evidence.
- **Regression cases:** Past counterexamples are added automatically as regression cases (4.8). They can be excluded with `[regressions] include = false`, but the exclusion is recorded in the evidence and in the output's `limitations`.
- If `executors` lists several, the same cases run on several Executors and the differences are compared (chapter 06 §6.8).
- If a limit exceeds the Policy limit, the plan is rejected and the limit is not silently truncated.
- If there are 0 valid cases (those that satisfy the precondition), the result is HOLD (`VACUOUS_SCOPE`).
- If the valid cases are below the lower bound, the result is HOLD (`LOW_ADMITTED_CASES`). The default lower bound is min(100, 1/4 of the generated count). A precondition that discards most cases is a sign that the generator cannot produce the inputs the contract assumes, and a pass on the few remaining cases would make the scope look larger than it is. To narrow deliberately, state the lower bound explicitly with `[limits] min_admitted_cases`. The number of discarded cases is always shown in `limitations`.

## 4.8 Regression cases

When the AI repeats generation and checking, counterexamples are accumulated **bound to the contract and the target, not to the artifact**, so that each round can confirm that a previously found failure has not recurred.

```text
.mukoz/regressions/<contract id>/<first 16 hex digits of contract digest>/<target platform>/<case digest>.json
```

- The record stores the semantic inputs (`input.*`, `before.*`), the filler seed, the contract ID and digest, the target and the source counterexample ID. The executor uses the seed to reconstruct placement and unspecified registers under the current Suite and Binding.
- Paired security regressions also store the second input. Both inputs and the shared seed determine the regression key. Older records can recover the pair from the source counterexample when available.
- If a shrunk counterexample exists, store it; otherwise store the original counterexample. If both exist, store both.
- In the next `plan` / `check`, regression cases are placed **before** the generated cases, and their case IDs start with `reg-`. Their count is reported separately from the generated cases.
- A regression case remains usable when the Binding changes, as long as the contract and the target are the same. The current Binding maps the recorded inputs to the initial registers. Records with incompatible input types count as not applicable.
- If the contract's digest changes, the old regression set is reported only by count, as **not applicable**. It is not migrated automatically to the new contract (the meaning of the expected values may change).
- Regression cases are never deleted automatically. If the limit (default 1,024) is exceeded, the plan is rejected (`REGRESSION_LIMIT_EXCEEDED`) and cases are not silently thinned. Cleanup is done explicitly with `mukoz regressions prune`, and the operation is recorded.
- A regression case passing means "that counterexample has not recurred". It does not mean overall correctness (chapter 06 §6.10).

## 4.9 Missing and contradictory contracts

| Situation | Report |
|---|---|
| Required information is missing (type, completion condition, etc.) | `CONTRACT_GAP` |
| Types do not match | `CONTRACT_TYPE_ERROR` |
| The generator cannot produce cases that satisfy the precondition | `VACUOUS_SCOPE` (not asserted to be a logical contradiction) |
| The ensures and frame claims cannot all hold at some planned case (no `result.*` / `after.*` values satisfy them) | `check` does not assert this. At that case no observation makes every ensures and frame claim true, and `check` plans the same case, so no artifact gets ACCEPT_WITHIN_SCOPE from that Suite (REJECT or HOLD). `mukoz consistency` reports it as `CONTRADICTION` with the case, a minimal set of conflicting claims and a checked UNSAT certificate (ADR-35, chapter 07 §7.2); `NO_CONTRADICTION_FOUND` and `UNDECIDED` assert nothing |
| The variables of the Binding and the Contract do not correspond | `BINDING_MISMATCH` |

## 4.10 Implementation status (Mukoz 0.2.0; the process boundary and module splitting are in chapter 12)

**The implemented form of the process boundary (`boundary = "process"`), files, link files, and boundary monitoring is written in chapter 12.**

This chapter is the design, and the implementation is a subset of it. **When they differ, the implementation (the tool's error messages) is correct.** For agents that write contracts, the implemented scope is fixed here.

| Item | Implementation in 0.2.0 |
|---|---|
| Suite `contract` / `binding` | **File paths** (relative to the Suite). Referencing by ID is not implemented |
| `executors` | `["emulated"]` (default), `["native-routine"]`, `["native-process"]`, `["emulated", "native-routine"]`, `["emulated", "native-process"]` (differential test, claim `differential.emulated_vs_<native>`). Native without Policy permission is NOT_EVALUATED (`NATIVE_NOT_PERMITTED`) and gives HOLD. There is no automatic substitution between Executors |
| `[entry] kind` | `raw_offset`, `elf_entry` (ELF executable), `macho_entry` (Mach-O, chapter 12), `symbol` (link file), `object_symbol` (a function symbol in an ELF relocatable object ET_REL, as the routine. `symbol = "name"`. The target is `<isa>/elf/<abi>/none`. If the function contains a relocation, the result is `UNRESOLVED_DEPENDENCY`: Mukoz does not link) |
| `[selfcheck] checkers` | When the subject is Mukoz itself, a file listing the checkers of the previous version (chapter 06 §6.9). When given, `assessment.independence` becomes `self` / `previous_version`. When not given, it is `independent` |
| Regression cases | The ID is `reg-<stored digest>` and is the same across runs. The stored filler seed is used as is (the same execution as the original counterexample) |
| `[generate]` | `seed`, `boundary` (`product` / `none`), `random_cases` |
| `[generate.vars.<name>]` | `values`: additional values (bv as a decimal / 0x-hex string, bytes as a hex string; not the `hex"..."` form). `len`: expression for the length of bytes (may refer to earlier variables; example `len(input.src) + len(input.src)`). `max`: expression for the upper bound of bv (inclusive; may refer to earlier variables). `bytes`: value range of bytes, `nonzero` / `ascii`. `pieces`: build bytes by concatenating weighted hex fragments (`"c280:20"`). `expr`: give the value directly as an expression over earlier variables (derived input; example: build well-formed file contents from simple variables. Cannot be combined with other items; exceeding `max_len` gives `PLAN_ERROR`). An item that does not fit the type is an error |
| Boundary values | For bv, {0, 1, max/2, max−1, max} if `max` is given, otherwise the 4.7 default. For bytes, the single length given by `len` if present, otherwise {0, 1, max_len/2, max_len}. `values` is added to these. If the Cartesian product exceeds `max_cases/2`, it switches to "one variable at a time at boundary values, the others random", and reports `plan_stats.boundary_mode = "one_at_a_time"` and `limitations` |
| Check of generated inputs | `data.assessment.scope.input_summary` shows the range for each variable (bv: min, max, number of distinct values, count of 0 and all-ones; bytes: min and max length, number of distinct lengths, count of empty; bool: counts) |
| Non-termination | With `must_return`, reaching the instruction limit gives HOLD (`BUDGET_EXHAUSTED`). Non-termination cannot be shown by a finite execution, so it is not REJECT (I1) |
| Dependent generation | Variables referenced by `len` / `max` are generated first (a cycle is an error). If `len` exceeds the contract's `max_len`, the result is `PLAN_ERROR` (no truncation) |
| `[limits]` | `instructions_per_case`, `wall_ms_per_case`, `max_cases` (upper limit 8192), `min_admitted_cases`. `guest_memory_bytes` / `trace_bytes_per_case` are not implemented |
| Generation of region placement | `[generate] placement = "varied"` (default): shifts the start alignment of each region by 0 to 15 bytes per case (derived from the case's seed, so re-runs and regressions get the same placement). `"aligned"` fixes it to a 16-byte boundary. Relative placement between regions and placement at high addresses are not implemented |
| machine claims | `machine.returned` (including SP restoration), `machine.abi.callee_saved`, `machine.abi.flags` (x86 DF), `machine.abi.reserved` (x18 of apple-arm64 only, and AMX left enabled at return: reason `AMX_LEFT_ENABLED`), `machine.memory.access`, `effects.no_forbidden`. `machine.abi.stack` is not an independent claim and is included in `machine.returned` |
| Expressions | The typed expressions of 4.4. Integer literals state the width explicitly as `bvN(...)` (a bare integer in a contract is `CONTRACT_TYPE_ERROR`). `mukoz expr check` checks syntax only; types are checked when the contract is loaded |
| Range of `forall` / `count` / `join` | Up to 65,536 per expression. `join i in a..b: <bytes>` concatenates the bodies (the result is up to 1 MiB) |
| Additional functions | `dec(bv)`: unsigned decimal string (bytes). `u16le` / `u32le` / `u64le(bytes, off)`: little-endian reads (out of range is an evaluation error → INCONCLUSIVE) |
| `[security]` and `secret = true` | Routine contracts only (emulated executor). `secret = true` on `[inputs.<name>]` / `[state.<name>]` tables marks secret values; `[security]` enables `trace_oblivious`, `stack_secret_free`, and `stack_zeroed` (below) |
| Process Binding and environment model | Chapter 12 |
| Suite `[artifact]` load-time checks (2026-11-29) | `max_bytes`, `sfi_profile`, `base`, `slot`, below. Each is checked when the artifact is loaded, before any case runs; a failure is a load error (exit code 2, no admission), like other Artifact checks such as `FORMAT_MISMATCH` (chapter 06 §6.1). They are optional; a Suite without them keeps its digest and its output |
| Binding `[[patch]]` (2026-11-29) | Per-case instruction-field patching of a raw template, below |

### Artifact checks and patch sweeps (2026-11-29)

```toml
# suite.toml
[artifact]
path = "build/add_k.bin"
max_bytes = 64                       # ②: the artifact may be at most 64 bytes
sfi_profile = "aarch64-leaf-v1"      # ⑨: every word must be admitted by the profile (mukoz sfi check)
base = "prebuilt/host.bin"           # ⑦: the prebuilt file the artifact was made from (relative to the Suite)
slot = { offset = 0x40, len = 16 }   # ⑦: the only bytes (file offsets) allowed to differ from base
```

- `max_bytes`: the artifact's length in bytes must not exceed it (ADR-32).
- `sfi_profile`: `aarch64-leaf-v1`, `aarch64-leaf-nopad-v1` or `aarch64-apple-amx-leaf-v1` (ADR-28; chapter 07 §7.2). An AArch64 raw routine only.
- `base` and `slot`: the artifact must have the same length as `base`, and every byte outside `[offset, offset + len)` must equal `base`. Execution still starts at the Binding's entry, so the contract covers the whole routine with the new slot (ADR-33). `base` and `slot` are given together.

All three are load-time checks: a failure prints no assessment (`ok` is false) and names the first violation.

| Check | Error code |
|---|---|
| larger than `max_bytes` | `ARTIFACT_TOO_LARGE` |
| a word the profile does not admit (the whole file is checked, including bytes outside `code_regions`) | `SFI_VIOLATION` |
| length differs from `base`, or a byte outside the slot differs | `SLOT_MISMATCH` |
| `slot` exceeds `base`, or only one of `base` / `slot` given | `USAGE` |
| any of these keys with a link file, `sfi_profile` on a target other than AArch64 raw, or `sfi_profile` with `[[patch]]` | `UNSUPPORTED_FEATURE` |

```toml
# binding.toml: the template's words are patched per case from contract inputs
[arguments]
x0 = "input.a"

[[patch]]
offset = 4                           # file offset of the instruction word (or data) to patch
encoding = "aarch64_add_imm12"       # how the value is encoded into it
value = "input.k"                    # expression over the contract's inputs, like [arguments]
```

| `encoding` | Field written | Value range |
|---|---|---|
| `aarch64_add_imm12` | imm12 of an `ADD (immediate)` word | 0 to 4095; when the template word has `sh = 1`, a multiple of 4096 up to `0xfff000` |
| `aarch64_movz_movk64` | the four hw fields of a `MOVZ` + 3 × `MOVK` sequence (16 bytes) on one register | any 64-bit value |
| `aarch64_b_imm26` | imm26 of a `B` word; the value is the byte offset from the word | −2^27 ≤ offset < 2^27, a multiple of 4 |
| `u32_le` / `u64_le` | 4 / 8 bytes of data, little-endian | width of the field |

- Patch parameters are contract inputs, so the contract can state how the result depends on them, and the generator sweeps them like any other input. Bound them to the field's range with `[generate.vars.<name>] max` or a `requires`; otherwise most generated values do not fit and those cases are HOLD (below).
- Every case runs a fresh patched copy of the template image; the file itself is never changed and `scope.artifact.digest` is the template's digest.
- Fail-closed: at load time, each template word must already be of the class its encoding expects (for example an `ADD (immediate)` word), otherwise the Binding is rejected. A value that does not fit the field is a setup error for that case (INCONCLUSIVE, so HOLD); it is never truncated.
- `native-process` with `[[patch]]` gives `BINDING_MISMATCH`.

- `value` is any bitvector expression over `input.*` and `before.*`, as in `[arguments]` (no `addr()`), for example `"input.k & bv64(0xfff)"`.
- Load-time errors (`BINDING_MISMATCH`): an unknown encoding, a value that is not a bitvector, an entry other than `raw_offset` (ELF and Mach-O file offsets are not mapped), an `aarch64_*` encoding on another ISA or at an offset that is not 4-aligned, a site beyond the file, overlapping patches, a template word of the wrong class (`ADD (immediate)`; `B`, not `BL`; `MOVZ Xd` hw 0 then `MOVK Xd` hw 1, 2, 3), and `native-process` among the Executors. A monitored callee whose Binding has `[[patch]]` gives `MONITOR_UNSUPPORTED`.
- At run time a value that does not fit gives the setup error `PATCH_OUT_OF_RANGE`.

### Security hygiene checks (`[security]`, routine contracts)

```toml
# contract.toml
[inputs]
cond = { type = "bv64", secret = true }
src  = { type = "bytes", max_len = 64 }

[security]
trace_oblivious = true      # ISA-level PC sequence + memory access trace independent of secret inputs
stack_secret_free = true    # stack writes below entry SP on return must not depend on secret inputs
stack_zeroed = false        # every stack byte written below entry SP must be 0x00 on return
```

- `secret = true`: optional boolean on `[inputs.<name>]` or `[state.<name>]` table declarations. `trace_oblivious` and `stack_secret_free` require at least one `secret = true` variable (`CONTRACT_GAP` otherwise); `[security]` on a `process` contract returns `UNSUPPORTED_FEATURE`.
- **Paired checks (`trace_oblivious`, `stack_secret_free`):** for each base case that satisfies `requires`, Mukoz deterministically mutates the `secret = true` values while keeping non-secret values, secret byte lengths, and `filler_seed` identical, and compares the emulated execution:
  - `security.trace_oblivious`: requires identical stop kind, SHA-256 of executed PCs (`trace_pc_hash`), and SHA-256 of memory accesses `(step, addr, size, write)` (`trace_mem_hash`). Violations report `SECRET_DEPENDENT_STOP`, `SECRET_DEPENDENT_CONTROL_FLOW` (with `branch_insn`), or `SECRET_DEPENDENT_MEMORY_ACCESS` (with `insn` and diverging addresses). Scope note (`trace_oblivious_isa_level_only`): checks ISA-level instruction and memory-address traces within the finite enumerated suite, not hardware microarchitectural timing (e.g. variable-latency instructions or speculation).
  - `security.stack_secret_free`: requires every byte written to the stack below `entry_sp` (including the x86-64 red zone) to be identical across secret pairs on return (`SECRET_STACK_RESIDUE` otherwise). Public callee-saved register saves/restores do not trigger false positives.
- For generated cases Mukoz also tries changing each secret separately, subject to `requires`. A claim counts each base case once. Any violating pair takes precedence over inconclusive or passing pairs. The scope reports the number of evaluated pairs and the number of base cases without a distinct valid partner. With no evaluated pairs the paired claim is `NOT_EVALUATED`.
- `compare` evaluates both sides on the same pairs from the reference plan. The per-side claims have `reference/` and `candidate/` prefixes. `replay` and regression checks use the recorded pair. `shrink` keeps public inputs equal and secret byte lengths matched, checks both preconditions, and spends two executions per trial including the initial reproduction.
- **Per-case check (`stack_zeroed`):** requires every byte written below `entry_sp` to be `0x00` on return (`STACK_RESIDUE_NONZERO` otherwise).
- **Emulated-only:** if the `emulated` executor is absent (e.g. `native-routine`-only), `[security]` claims are `NOT_EVALUATED` (`OUTSIDE_NATIVE_ROUTINE_OBSERVATION`) and admission is `HOLD`.
