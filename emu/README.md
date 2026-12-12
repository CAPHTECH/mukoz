# mukoz-emu

An optional machine emulator program for Mukoz's `emulated` executor. It wraps
[Unicorn](https://github.com/unicorn-engine/unicorn) 2.1.1 and speaks the line protocol in
[PROTOCOL.md](PROTOCOL.md). It does not contain or link any part of `mukoz`, and `mukoz` does not
link it: `mukoz` starts it as a child process when `$MUKOZ_EMU` names it. The default program is
`mukoz-emu-icicle` (../emu-icicle/), which contains no GPL code. This one is built only on request:
`cargo build --release -p mukoz-emu` (needs CMake and a C compiler).

## Limitation on aarch64 hosts

On an aarch64 host (Apple silicon, ARM Linux), Unicorn 2.1.1's code generator keeps its TLB fast
path for guest loads even when a memory hook is installed, so a read that hits the TLB never
reaches the `MEM_READ` hook through which this program checks reads against the allowed ranges.
`machine.memory.access` can then miss real over-reads of mapped memory outside the allowed ranges
(a read of unmapped memory still faults). On x86-64 hosts any memory hook forces every access
through the slow path, so every read is checked. Compare `qemu/tcg/i386/tcg-target.inc.c`
(`tcg_out_tlb_load`: "fast path if hookmem is not enable") with
`qemu/tcg/aarch64/tcg-target.inc.c` (`tcg_out_tlb_read`, no such test) in the Unicorn 2.1.1
sources. `mukoz-emu-icicle`, the default, does not use Unicorn.

## License

mukoz-emu is distributed under the GNU General Public License, version 2 or (at your option)
any later version (`GPL-2.0-or-later`), because it links Unicorn, which is distributed under the
GPL version 2. The full text is in [LICENSE](LICENSE).

`mukoz` itself, in the parent directory, is under `MIT OR Apache-2.0`.

Copyright (c) 2026 CAPH TECH Inc..
