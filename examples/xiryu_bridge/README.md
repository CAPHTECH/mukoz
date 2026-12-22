# Test machine code against a higher-level xiryu model

A Mukoz contract describes one call. [xiryu](https://github.com/CAPHTECH/xiryu) describes which
**sequences** of calls are allowed, in terms people can review. This example connects them for the
`checked_inc` routine, a 64-bit counter that must refuse an addition that would overflow.

```text
requirements.xry   "accepting" and "full"
      ^  xiryu refine (map.txt)                    proof, over the two models
counter.xry        c = 0..3, add1, add2, wrapped
      ^  xiryu conformance (obs.toml, driver.py)   test, over the calls that were driven
checked_inc.bin    each call runs in `mukoz check` under examples/checked_inc/contract.toml
```

| File | Contents |
|---|---|
| `requirements.xry` | What people agree on: additions are accepted until the counter is full, and full stays full |
| `counter.xry` | The design: how much room is used and what each call does to it |
| `map.txt` | What "accepting" and "full" mean in the design |
| `counter_wrap.xry` | The design with a mistake: adding to a full counter starts again from zero |
| `obs.toml` | How the design's state is read from the 64-bit counter in memory |
| `driver.py` | Turns each `add1` / `add2` request into a one-case `mukoz check` |
| `run.py` | Runs every layer and compares each result with the expected one |

## When to use it

The aim is to accept machine code, for example code an AI agent wrote, by reviewing the
requirements and the mappings instead of the instructions. Compared with `mukoz check` alone, the
model adds:

- **Sequences of calls.** xiryu generates call sequences and checks each state against the model. A
  contract for one call misses an ordering mistake, such as a write after close, unless it
  describes the state that the order depends on.
- **Design mistakes before code exists.** `refine` can refuse a design before anyone writes a binary.
- **Reuse across implementations.** The same models apply to an optimized version or another ISA.
  Only the driver's binding and artifact change.

Good fits:

- low-level parts with state and rules about order: ring buffers, allocators, locks, protocol
  handling, file operations;
- binaries without source, or written directly as machine code;
- one set of requirements for several implementations.

| Poor fit | Use instead |
|---|---|
| Functions without state, such as an addition or a copy | `mukoz check` |
| Applications with source that ordinary tests can call | `xiryu conformance` with a driver that calls the application |
| A proof that the binary is correct | Neither tool gives one: the last layer is a test |

The good fits are where we expect the model to help. Only the counter here has been tried. The driver
sends one request at a time, so it cannot find races in a lock.

**This counter shows how the parts connect, not that the model is necessary.** `mukoz check` alone
also finds its mutant, as the results below show. A case for the model would be a mutant that passes
the contract of every call and fails only in a sequence. This example does not include one.

## Run it

You need Python 3.11+, the `xiryu` CLI and CaDiCaL (bundled with the xiryu release archive). The
example was run with xiryu 0.6.0 and 0.8.1 on Linux x86-64.

```sh
cargo build --release
python3 examples/xiryu_bridge/run.py        # XIRYU_BIN or --xiryu selects another xiryu
```

One binary, by hand:

```sh
xiryu refine examples/xiryu_bridge/counter.xry examples/xiryu_bridge/requirements.xry \
  examples/xiryu_bridge/map.txt
xiryu conformance examples/xiryu_bridge/counter.xry examples/xiryu_bridge/obs.toml \
  --cmd "python3 examples/xiryu_bridge/driver.py fixtures/x86_64/checked_inc.bin" \
  --episodes 6 --depth 6 --seed 1 --timeout 60 --require-enabled --require-action-coverage
```

For AArch64, pass `--isa aarch64` and a binary from `fixtures/aarch64/` to the driver.

| Checked | Correct | With the mistake |
|---|---|---|
| Design against requirements | `REFINES` | `REFINEMENT VIOLATION: Step(wrap)` (`counter_wrap.xry`) |
| Binary against the contract | `ACCEPT_WITHIN_SCOPE` | `REJECT` (`checked_inc_mut_nocheck.bin`) |
| Binary against the design | `CONFORMS` | `IMPLEMENTATION_ERROR`: a contract claim failed during the run |
| Same, driver with `--model-only` | not run | `GUARD_FALSE`: the call succeeded where the design forbids it |

By default a violated Mukoz claim stops the run, so `CONFORMS` also means that the contract held on
every driven call. `--model-only` leaves the contract's own claims to stderr, to show what the model
finds alone. Machine claims (return, ABI, memory access, effects) stop the run in both modes.

## What the results establish

- `refine` proves that every step of the design is a step the requirements allow, or changes nothing
  there. It does not prove that additions are eventually accepted.
- `CONFORMS` covers only the driven calls, starting at 2^64 - 4. It is not a proof about the binary,
  so the proof about the models does not extend to the binary beyond those calls.
- Nothing checks that `requirements.xry` says what you meant, or that `map.txt`, `obs.toml` and the
  register mapping in the binding are the right reading of it. Review them.
- The driver keeps the counter between calls and gives it to the next check. State that a routine
  keeps anywhere else is not carried over.

## Adapt it

Change `EXAMPLE`, `CALLS`, `START` and the suite template in `driver.py`, and project the new state in
`obs.toml`. Mukoz reports observed values only with a violation, so the driver adds a claim that is
always false (`observe`) and reads the values from its finding. The check itself therefore always
says `REJECT`. The driver looks at the individual claims instead.
