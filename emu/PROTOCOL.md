# mukoz-emu/1

`mukoz-emu` is a machine emulator program. A client starts it and talks to it over stdin /
stdout, one JSON object per line in each direction. The emulator knows nothing about contracts,
bindings or verdicts: it maps memory, sets registers, runs code, stops on accesses outside the
ranges it is given, and asks the client what to do at system calls, interrupts and breakpoints.
`mukoz` is one client; any program can be.

Numbers are unsigned 64-bit JSON integers. Byte strings are lowercase hex (`"hex": "c3"`).
Registers are named: x86-64 `rax rbx rcx rdx rsi rdi rbp rsp r8`–`r15 rip rflags`; AArch64
`x0`–`x30 sp pc nzcv d0`–`d31 q0_hi`–`q31_hi` (`d<n>` = bits 0–63 and `q<n>_hi` = bits 64–127 of
v<n>; writing one half leaves the other unchanged).

## Session

| Client sends | Emulator answers |
|---|---|
| `{"op":"hello"}` | `{"protocol":"mukoz-emu/1","program":"<program name>","engine":"<engine and version>","version":"<program version>"}` |
| `{"op":"run", …}` | events (below), ending with `{"event":"end", …}` or `{"event":"setup_error","error":…}` |
| `{"op":"quit"}` | exits. End of input also ends the program. |

`mukoz-emu --version` prints the same identity and exits.

## run

```json
{"op":"run","isa":"x86_64",
 "map":[{"addr":1048576,"size":4096,"perm":"rwx"}],
 "write":[{"addr":1048576,"hex":"488d0437c3"}],
 "regs":[["rsp",2147418048],["rdi",1],["rsi",2]],
 "entry":1048576,"until":233492480,"insn_limit":10000,"timeout_ms":1000,
 "allowed":[[lo,hi,read,write]],
 "code":[[lo,hi]],
 "frozen":{"x18":0},
 "breaks":[addr]}
```

| Field | Meaning |
|---|---|
| `isa` | `x86_64` or `aarch64` |
| `map` | Pages to map; `perm` is `rwx` or `rw`. Nothing else is mapped. |
| `write` | Initial memory contents, in order. |
| `regs` | Initial registers, in the order given. |
| `entry`, `until` | Start address; the run ends when execution reaches `until`. |
| `insn_limit`, `timeout_ms` | Instruction budget and wall-clock limit. |
| `allowed` | Data accesses must fall entirely inside one range `[lo, hi)` that allows that kind of access (`read` / `write` are 0 or 1). Any other access stops the run. |
| `code` | Every executed instruction must lie inside one of these ranges. |
| `frozen` | Registers that must keep these values; a change stops the run. |
| `breaks` | Addresses at which the emulator reports a `break` event before executing the instruction. |
| `amx` | Optional, `isa` `aarch64` only. `true` executes Apple AMX words (below); absent or `false`, they are undefined instructions. Any other value, or `true` with `x86_64`, is a `setup_error`. |
| `trace` | Optional. `"hash"` records SHA-256 digests of the executed PC sequence and memory access sequence; `"full"` additionally returns the bounded sequences (`trace_pcs`, `trace_mem`, `trace_truncated`, capped at 65,536 entries). Absent or `null`: tracing off. |
| `stack_watch` | Optional `[lo, hi]` (`lo <= hi`). Tracks the bounding box `[written_lo, written_hi]` of data writes overlapping `[lo, hi)`. |

A fresh engine instance is created for every `run`; nothing carries over between runs.

### Apple AMX (`amx`)

An AMX word is `0x00201000 | op << 5 | operand`, `op` 0..=22; `operand` names the general
register holding the operand (x0–x30). The state (X and Y: 8 × 64 bytes each, Z: 64 × 64
bytes, on/off) starts off in every run. `mukoz-emu-icicle` implements this subset:

| Word | Operand | Effect |
|---|---|---|
| `set` `0x00201220`, `clr` `0x00201221` | — | AMX on (X, Y, Z zeroed) / off |
| `ldx` `ldy` `stx` `sty` (op 0–3) | bits 0–55 address, 56–58 register; bits 59–63 zero, except bit 62 on `ldx` / `ldy` | load / store 64 bytes; `ldx` / `ldy` with bit 62 load 128 bytes into registers `r` and `(r + 1) mod 8` |
| `ldz` `stz` (op 4, 5) | bits 0–55 address, 56–61 Z row; bits 62–63 zero | load / store 64 bytes |
| `fma32` (op 12) | bits 0–8 Y byte offset, 10–18 X byte offset, 20–25 Z row, 27 skip Z; every other bit zero | matrix mode, f32 lanes: `Z[(row & 3) + 4j][i] = fma(X[i], Y[j], Z)` for i, j in 0..16 (bit 27: `X[i] * Y[j]`), single rounding, subnormals kept, every NaN result `0x7fc00000` |
| `mac16` (op 14) | bits 0–8 Y byte offset, 10–18 X byte offset, 20–25 Z row; every other bit zero | matrix mode, 16-bit lanes: `Z[2j + (row & 1)][i] += X[i] * Y[j]` (wrapping) for i, j in 0..32; X and Y lanes are read at the byte offset within the 512-byte X or Y pool, wrapping |
| `fma16` (op 15) | bits 0–8 Y byte offset, 10–18 X byte offset, 20–25 Z row, 27 skip Z, 62 f32 Z; every other bit zero | matrix mode, f16 X / Y lanes i, j in 0..32. Bit 62 clear: `Z[2j + (row & 1)][i] = fma(X[i], Y[j], Z)` on f16 lanes. Bit 62 set: `Z[2j + (i & 1)][i >> 1] = fma(X[i], Y[j], Z)` on f32 lanes (all 64 rows; the Z row operand is ignored). Bit 27: `X[i] * Y[j]`. Single rounding, subnormals kept, every NaN result the default NaN (`0x7e00` / `0x7fc00000`) |

An AMX word executes like any other instruction: it is counted, recorded in `ring` and `visited`,
checked against `code`, `frozen` and `breaks`, and its memory operand must fall inside `allowed`
(otherwise stop `access`, `size` 64, or 128 for a pair load) and be mapped (otherwise stop `fault`).
Reaching `until` with AMX still on ends the run with stop `frozen`, `name` `amx` (the caller's next
`set` would trap). Any other AMX word
— any op while AMX is off, a second `set`, op 17 with an operand other than 0 / 1, an op or
operand bit outside the table (bit 62 on `ldz` and the stores: their second register wraps differently on
the hardware), operand register 31 — gives the `interrupt` event `intno` 1
(undefined instruction). The hardware (an M4 Max) traps with SIGILL for the first three.

`mukoz-emu` (Unicorn) does not implement AMX and ignores the field: AMX words stay undefined
instructions (`intno` 1).

## Events during a run

Each event waits for the client. The client may send any number of machine operations, then
`{"op":"continue"}` (resume) or `{"op":"stop"}` (end the run now; the end event then has stop
kind `client`). Neither of these two gets a reply.

| Event | When |
|---|---|
| `{"event":"break","pc":…,"sp":…}` | before executing an instruction at a breakpoint address |
| `{"event":"syscall","insn":"syscall"\|"sysenter","pc":…}` | x86-64 system call instruction |
| `{"event":"interrupt","intno":…,"pc":…}` | interrupt or exception (A64 `svc` = 2, undefined instruction = 1, `brk`; x86 `int`) |

`pc` in `syscall` and `interrupt` is the address of the last instruction started.

## Machine operations

Allowed during an event and after the end event.

| Request | Reply |
|---|---|
| `{"op":"reg_read","names":["rax",…]}` | `{"regs":{"rax":…}}` or `{"error":…}` |
| `{"op":"reg_write","regs":{"rax":…}}` | `{"ok":true}` or `{"error":…}` |
| `{"op":"mem_read","addr":…,"len":…}` | `{"hex":…}` or `{"error":…}` (at most 64 MiB) |
| `{"op":"mem_write","addr":…,"hex":…}` | `{"ok":true}` or `{"error":…}` |
| `{"op":"break_add","addr":…}` / `{"op":"break_remove","addr":…}` | `{"ok":true}` |

Machine operations ignore `allowed`: they are the client's own accesses.

## End of a run

```json
{"event":"end","stop":null,"error":null,"pc":…,"sp":…,"count":3,"elapsed_ms":0,"ring":[[addr,size],…],"visited":[[addr,size],…]}
```

| Field | Meaning |
|---|---|
| `stop` | Why the emulator stopped the run, or null. The first reason wins. Kinds: `undecodable {pc}`, `left_code {from, target}` (an instruction or fetch outside `code`), `frozen {name, pc}`, `access {write, addr, size, pc}` (outside `allowed`), `fault {write, addr, size, pc}` (unmapped or protected), `client`. |
| `error` | The engine's error if it ended with one (for example `INSN_INVALID`), else null. |
| `pc`, `sp` | Program counter and stack pointer at the end. |
| `count` | Instructions executed. |
| `elapsed_ms` | Wall-clock time of the run. |
| `ring` | The last 64 instructions executed (address, size), oldest first. |
| `visited` | Every distinct instruction executed in the run (address, size), sorted. Required: a client may treat an end event without it as a protocol error. |
| `trace_pc_hash` | Emitted when `trace` is `"hash"` or `"full"`. Lowercase hex SHA-256 over each executed instruction address (`addr` as 8-byte little-endian `u64`). |
| `trace_mem_hash` | Emitted when `trace` is `"hash"` or `"full"`. Lowercase hex SHA-256 over each data access (`step` as `u64` LE, `addr` as `u64` LE, `size.min(255)` as `u8`, `write` as `u8`; `step = count.saturating_sub(1)`). |
| `trace_pcs` | Emitted when `trace` is `"full"`. Array of executed instruction addresses, capped at 65,536 entries. |
| `trace_mem` | Emitted when `trace` is `"full"`. Array of `[step, addr, size, write]` (`write` is `0` or `1`), capped at 65,536 entries. |
| `trace_truncated` | Emitted when `trace` is `"full"`. `true` if `trace_pcs` or `trace_mem` exceeded 65,536 entries. |
| `stack_written` | Emitted when `stack_watch` was given. `[lo, hi]` bounding box of writes overlapping `[watch_lo, watch_hi)`, or `null` if none overlapped. |

When `stop` and `error` are both null, the run reached `until`, or the budget or the time limit
ended it (compare `count` with `insn_limit` and `elapsed_ms` with `timeout_ms`).

After the end event the client may read registers and memory, and ends the run with
`{"op":"done"}`, answered by `{"ok":true}`. The emulator is then ready for the next `run`.
