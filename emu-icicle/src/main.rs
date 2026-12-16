// SPDX-License-Identifier: MIT OR Apache-2.0
//! mukoz-emu-icicle: a machine emulator process driven over the `mukoz-emu/1` line protocol
//! (../emu/PROTOCOL.md), built on icicle-emu, a SLEIGH / p-code interpreter that shares no code
//! with Unicorn or QEMU. It knows nothing about contracts: it maps memory, sets registers, runs,
//! stops on accesses outside the ranges it is given, and asks its client what to do at every
//! system call, interrupt and breakpoint.
//!
//! How the protocol maps onto icicle:
//! - Every lifted block is instrumented: a hook after each instruction marker (code ranges, frozen
//!   registers, budget, time, ring, breakpoints) and a hook before each RAM load and store (the
//!   allowed ranges, checked before the access happens).
//! - System calls, interrupts and faults end `Vm::run` with an exception; the event is served
//!   outside the engine and execution resumes after the instruction.
//! - One engine per ISA, reset before every run (memory, registers and translated code).

use icicle_vm::cpu::{Config, Cpu, Exception, ExceptionCode, StoreRef, mem::{Mapping, perm}};
use icicle_vm::{BlockTable, CodeInjector, Vm, VmExit};
use pcode::{Op, Value as PValue, VarNode};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

mod sleigh {
    include!(concat!(env!("OUT_DIR"), "/sleigh_files.rs"));
}

const PROTOCOL: &str = "mukoz-emu/1";
/// `community` or `enterprise` (build.rs, from the `enterprise` feature).
const EDITION: &str = env!("MUKOZ_EDITION");
/// The SLEIGH tree under `sleigh/` (or `enterprise/sleigh/`) is modified from upstream, so its digest is part of the identity.
const ENGINE: &str = concat!("icicle-emu git 3292602fd485 (interpreter, ", env!("MUKOZ_EDITION"), " edition; SLEIGH specs derived from icicle-emu/ghidra 50230050fa58, sleigh tree fnv64 ", env!("SLEIGH_DIGEST"), ")");
const RING: usize = 64;
const TRACE_CAP: usize = 65_536;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TraceMode {
    Off,
    Hash,
    Full,
}

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            len: 0,
            buf: [0; 64],
            buf_len: 0,
        }
    }
    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let add = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            self.state[i] = self.state[i].wrapping_add(add[i]);
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    fn finalize_hex(mut self) -> String {
        let bit_len = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let zeros = [0u8; 64];
            let pad = 64 - self.buf_len;
            self.update(&zeros[..pad]);
        }
        let pad = 56 - self.buf_len;
        if pad > 0 {
            let zeros = [0u8; 56];
            self.update(&zeros[..pad]);
        }
        let mut block = self.buf;
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        self.compress(&block);
        let mut out = String::with_capacity(64);
        for word in self.state {
            for b in word.to_be_bytes() {
                use std::fmt::Write;
                let _ = write!(&mut out, "{b:02x}");
            }
        }
        out
    }
}
/// Exception values marking a stop requested by this program's own hooks, and a jump the client
/// made during a break event (resumed at the new pc).
const HALT: u64 = 0x6d75_6b6f_7a00;
const REDIRECT: u64 = 0x6d75_6b6f_7a01;

#[derive(Clone, Copy, PartialEq)]
enum Isa {
    X86_64,
    Aarch64,
}

struct Io {
    input: std::io::StdinLock<'static>,
    out: std::io::StdoutLock<'static>,
}

impl Io {
    fn send(&mut self, v: &Value) {
        let mut s = v.to_string();
        s.push('\n');
        if self.out.write_all(s.as_bytes()).and_then(|_| self.out.flush()).is_err() {
            std::process::exit(0);
        }
    }
    fn recv(&mut self) -> Value {
        let mut line = String::new();
        match self.input.read_line(&mut line) {
            Ok(0) | Err(_) => std::process::exit(0),
            Ok(_) => serde_json::from_str(&line).unwrap_or_else(|e| json!({ "op": "invalid", "error": e.to_string() })),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn u(v: &Value, k: &str) -> Result<u64, String> {
    v[k].as_u64().ok_or_else(|| format!("`{k}` must be an unsigned integer"))
}

/// The protocol's register names on top of SLEIGH's. SLEIGH keeps each status flag in its own
/// register, so `rflags` and `nzcv` are assembled from (and split into) those.
struct Regs {
    isa: Isa,
    named: HashMap<String, VarNode>,
    /// (bit, flag register); `fixed` bits always read as set (x86 bit 1).
    flags: Vec<(u32, VarNode)>,
    fixed: u64,
    sp: VarNode,
}

impl Regs {
    fn new(vm: &Vm, isa: Isa) -> Result<Regs, String> {
        let sleigh = &vm.cpu.arch.sleigh;
        let var = |n: &str| -> Result<VarNode, String> { sleigh.get_reg(n).and_then(|r| r.get_var()).ok_or_else(|| format!("SLEIGH register `{n}` missing")) };
        let mut named = HashMap::new();
        let (flag_names, fixed, sp): (&[(u32, &str)], u64, &str) = match isa {
            Isa::X86_64 => {
                for n in ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"] {
                    named.insert(n.to_string(), var(&n.to_uppercase())?);
                }
                (&[(0, "CF"), (2, "PF"), (4, "AF"), (6, "ZF"), (7, "SF"), (8, "TF"), (9, "IF"), (10, "DF"), (11, "OF"), (14, "NT"), (18, "AC"), (21, "ID")], 0x2, "RSP")
            }
            Isa::Aarch64 => {
                for i in 0..=30 {
                    named.insert(format!("x{i}"), var(&format!("x{i}"))?);
                }
                // d<n>: the low 64 bits of v<n>; q<n>_hi: its high 64 bits.
                for i in 0..32 {
                    named.insert(format!("d{i}"), var(&format!("d{i}"))?);
                    let q = var(&format!("q{i}"))?;
                    named.insert(format!("q{i}_hi"), q.try_slice(8, 8).ok_or_else(|| format!("SLEIGH register `q{i}` is not 16 bytes"))?);
                }
                named.insert("sp".into(), var("sp")?);
                (&[(31, "NG"), (30, "ZR"), (29, "CY"), (28, "OV")], 0, "sp")
            }
        };
        let flags = flag_names.iter().map(|(b, n)| Ok((*b, var(n)?))).collect::<Result<_, String>>()?;
        Ok(Regs { isa, named, flags, fixed, sp: var(sp)? })
    }

    fn is_pc(&self, name: &str) -> bool {
        name == match self.isa {
            Isa::X86_64 => "rip",
            Isa::Aarch64 => "pc",
        }
    }

    fn is_flags(&self, name: &str) -> bool {
        name == match self.isa {
            Isa::X86_64 => "rflags",
            Isa::Aarch64 => "nzcv",
        }
    }

    fn known(&self, name: &str) -> bool {
        self.is_pc(name) || self.is_flags(name) || self.named.contains_key(name)
    }

    fn read(&self, cpu: &mut Cpu, name: &str) -> Option<u64> {
        if self.is_pc(name) {
            return Some(cpu.read_pc());
        }
        if self.is_flags(name) {
            return Some(self.flags.iter().fold(self.fixed, |a, (b, v)| a | ((cpu.read_reg(*v) & 1) << b)));
        }
        self.named.get(name).map(|v| cpu.read_reg(*v))
    }

    fn write(&self, cpu: &mut Cpu, name: &str, val: u64) -> bool {
        if self.is_pc(name) {
            cpu.write_pc(val);
            return true;
        }
        if self.is_flags(name) {
            for (b, v) in &self.flags {
                cpu.write_reg(*v, (val >> b) & 1);
            }
            return true;
        }
        match self.named.get(name) {
            Some(v) => {
                cpu.write_reg(*v, val);
                true
            }
            None => false,
        }
    }
}

/// Per-run state shared by the hooks and the run loop.
struct State {
    io: Io,
    stop: Option<Value>,
    count: u64,
    ring: VecDeque<(u64, u32)>,
    visited: HashSet<(u64, u32)>,
    breaks: HashSet<u64>,
    /// Instruction lengths, from the instruction markers of lifted code.
    lens: HashMap<u64, u32>,
    allowed: Vec<(u64, u64, bool, bool)>,
    code: Vec<(u64, u64)>,
    frozen: Vec<(String, u64)>,
    until: u64,
    insn_limit: u64,
    deadline: Instant,
    ticks: u64,
    /// The last data access seen: (addr, size, write, pc).
    last_access: Option<(u64, u64, bool, u64)>,
    trace_mode: TraceMode,
    pc_hasher: Sha256,
    mem_hasher: Sha256,
    trace_pcs: Vec<u64>,
    trace_mem: Vec<(u64, u64, u8, bool)>,
    trace_truncated: bool,
    stack_watch: Option<(u64, u64)>,
    stack_written: Option<(u64, u64)>,
}

impl State {
    fn last_pc(&self) -> Option<u64> {
        self.ring.back().map(|(a, _)| *a)
    }
    fn set_stop(&mut self, v: Value) {
        if self.stop.is_none() {
            self.stop = Some(v);
        }
    }
    fn timed_out(&mut self) -> bool {
        self.ticks += 1;
        self.ticks % 256 == 0 && Instant::now() >= self.deadline
    }
    fn record_access(&mut self, addr: u64, size: u64, write: bool) {
        if self.trace_mode != TraceMode::Off {
            let step = self.count.saturating_sub(1);
            let sz = size.min(255) as u8;
            let mut rec = [0u8; 18];
            rec[0..8].copy_from_slice(&step.to_le_bytes());
            rec[8..16].copy_from_slice(&addr.to_le_bytes());
            rec[16] = sz;
            rec[17] = write as u8;
            self.mem_hasher.update(&rec);
            if self.trace_mode == TraceMode::Full {
                if self.trace_mem.len() < TRACE_CAP {
                    self.trace_mem.push((step, addr, sz, write));
                } else {
                    self.trace_truncated = true;
                }
            }
        }
        if write {
            if let Some((wlo, whi)) = self.stack_watch {
                let lo = addr.max(wlo);
                let hi = addr.saturating_add(size).min(whi);
                if lo < hi {
                    self.stack_written = Some(match self.stack_written {
                        Some((plo, phi)) => (plo.min(lo), phi.max(hi)),
                        None => (lo, hi),
                    });
                }
            }
        }
    }
}

fn halt(cpu: &mut Cpu) {
    cpu.exception = Exception::new(ExceptionCode::Environment, HALT);
}

/// What `enter` decided about the instruction about to execute.
enum Enter {
    Go,
    Halt,
    /// The client moved the pc during a break event.
    Redirect,
}

/// Before the instruction at `addr` (`len` bytes) executes: until, code ranges, frozen
/// registers, budget, time, then count, ring, visited and breakpoints.
fn enter(cpu: &mut Cpu, s: &mut State, regs: &Regs, addr: u64, len: u32) -> Enter {
    if s.stop.is_some() || addr == s.until {
        return Enter::Halt;
    }
    if !s.code.iter().any(|(lo, hi)| addr >= *lo && addr + len as u64 <= *hi) {
        let from = s.last_pc();
        s.set_stop(json!({ "kind": "left_code", "from": from, "target": addr }));
        return Enter::Halt;
    }
    for i in 0..s.frozen.len() {
        let (name, v0) = (s.frozen[i].0.clone(), s.frozen[i].1);
        if regs.read(cpu, &name).unwrap_or(v0) != v0 {
            let pc = s.last_pc();
            s.set_stop(json!({ "kind": "frozen", "name": name, "pc": pc }));
            return Enter::Halt;
        }
    }
    if s.count >= s.insn_limit || s.timed_out() {
        return Enter::Halt;
    }
    s.count += 1;
    if s.trace_mode != TraceMode::Off {
        s.pc_hasher.update(&addr.to_le_bytes());
        if s.trace_mode == TraceMode::Full {
            if s.trace_pcs.len() < TRACE_CAP {
                s.trace_pcs.push(addr);
            } else {
                s.trace_truncated = true;
            }
        }
    }
    s.visited.insert((addr, len));
    if s.ring.len() == RING {
        s.ring.pop_front();
    }
    s.ring.push_back((addr, len));
    if s.breaks.contains(&addr) {
        let sp = cpu.read_reg(regs.sp);
        if !event(cpu, s, regs, json!({ "event": "break", "pc": addr, "sp": sp })) {
            return Enter::Halt;
        } else if cpu.read_pc() != addr {
            return Enter::Redirect;
        }
    }
    Enter::Go
}

/// Apple AMX words: `0x00201000 | op << 5 | operand`, op 0..=22 (validated on an M4 Max).
const AMX_WORDS: std::ops::RangeInclusive<u32> = 0x0020_1000..=0x0020_12df;

/// The Apple AMX state of one run (enabled by the run request's `amx`): X and Y are 8 registers
/// of 64 bytes each, held as one 512-byte pool because compute operands index them by byte
/// offset; Z is 64 rows of 64 bytes.
struct Amx {
    on: bool,
    x: [u8; 512],
    y: [u8; 512],
    z: [u8; 4096],
}

/// What an AMX word did.
enum AmxDone {
    Executed,
    /// The hardware traps (AMX off, a second `set`) or this subset does not implement the
    /// word: the same `interrupt` event as any undefined instruction.
    Undefined,
    /// A memory operand outside `allowed` or unmapped: the stop is recorded.
    Stopped,
}

impl Amx {
    fn new() -> Amx {
        Amx { on: false, x: [0; 512], y: [0; 512], z: [0; 4096] }
    }

    /// Executes `w` at `pc`: `set` (op 17 operand 0, zeroes X, Y and Z), `clr` (operand 1), `ldx ldy stx sty ldz stz`
    /// (op 0..=5) with a 56-bit address and a register / row index and every other operand bit
    /// zero, except bit 62 on `ldx`/`ldy` (128 bytes into registers idx and idx+1 mod 8), `fma32`
    /// (op 12), `mac16` (op 14) and `fma16` (op 15) in matrix mode with X/Y byte offsets and the Z row (and,
    /// for fma32 and fma16, bit 27: skip Z; for fma16, bit 62: f32 Z), every other operand bit zero. Validated
    /// on an M4 Max (exp6/PHASE6_DESIGN.md §6.2, exp7_amx16/PHASE7_AMX16_REPORT.md). Memory operands go through `allowed` like any other data access.
    fn exec(&mut self, cpu: &mut Cpu, s: &mut State, regs: &Regs, pc: u64, w: u32) -> AmxDone {
        let (op, rn) = ((w >> 5) & 31, w & 31);
        if op == 17 {
            match (rn, self.on) {
                (0, false) => *self = Amx { on: true, ..Amx::new() },
                (1, true) => self.on = false,
                _ => return AmxDone::Undefined,
            }
            return AmxDone::Executed;
        }
        if !self.on || rn == 31 {
            return AmxDone::Undefined;
        }
        let v = regs.read(cpu, &format!("x{rn}")).unwrap_or(0);
        match op {
            0..=5 => {
                // 128-byte pair: ldx / ldy only (stores wrap differently on the hardware).
                let pair = op <= 1 && v >> 62 & 1 == 1;
                let v = v & !((pair as u64) << 62);
                let (pool, idx_bits, nregs): (&mut [u8], u32, usize) = match op {
                    0 | 2 => (&mut self.x, 3, 8),
                    1 | 3 => (&mut self.y, 3, 8),
                    _ => (&mut self.z, 6, 64),
                };
                if v >> (56 + idx_bits) != 0 {
                    return AmxDone::Undefined;
                }
                let (addr, idx, write) = (v & ((1 << 56) - 1), (v >> 56) as usize, matches!(op, 2 | 3 | 5));
                let size = if pair { 128 } else { 64 };
                s.last_access = Some((addr, size, write, pc));
                s.record_access(addr, size, write);
                if !allowed_ok(&s.allowed, addr, size, write) {
                    s.set_stop(json!({ "kind": "access", "write": write, "addr": addr, "size": size, "pc": pc }));
                    return AmxDone::Stopped;
                }
                let mut buf = [0u8; 128];
                let buf = &mut buf[..size as usize];
                let regs: Vec<usize> = (0..size as usize / 64).map(|k| (idx + k) % nregs * 64).collect();
                let r = if write {
                    for (k, at) in regs.iter().enumerate() {
                        buf[k * 64..k * 64 + 64].copy_from_slice(&pool[*at..at + 64]);
                    }
                    cpu.mem.write_bytes(addr, buf, perm::WRITE)
                } else {
                    cpu.mem.read_bytes(addr, buf, perm::READ).map(|()| {
                        for (k, at) in regs.iter().enumerate() {
                            pool[*at..at + 64].copy_from_slice(&buf[k * 64..k * 64 + 64]);
                        }
                    })
                };
                if r.is_err() {
                    s.set_stop(json!({ "kind": "fault", "write": write, "addr": addr, "size": size, "pc": pc }));
                    return AmxDone::Stopped;
                }
            }
            // fma32: Z[(row & 3) + 4j][i] = fma(X[i], Y[j], Z) for f32 lanes i, j in 0..16 (bit 27: X[i] * Y[j]).
            // Single rounding, subnormals kept, every NaN result is the default NaN (measured on an M4 Max).
            12 if v & !(0x1ff | 0x1ff << 10 | 0x3f << 20 | 1 << 27) == 0 => {
                let (yoff, xoff, zrow, skip_z) = ((v & 0x1ff) as usize, (v >> 10 & 0x1ff) as usize, (v >> 20 & 0x3f) as usize, v >> 27 & 1 == 1);
                for j in 0..16 {
                    let yv = f32::from_le_bytes(lane(&self.y, yoff + 4 * j));
                    let row = ((zrow & 3) + 4 * j) * 64;
                    for i in 0..16 {
                        let z = &mut self.z[row + 4 * i..row + 4 * i + 4];
                        let xv = f32::from_le_bytes(lane(&self.x, xoff + 4 * i));
                        let r = if skip_z { xv * yv } else { xv.mul_add(yv, f32::from_le_bytes([z[0], z[1], z[2], z[3]])) };
                        z.copy_from_slice(&if r.is_nan() { 0x7fc0_0000u32.to_le_bytes() } else { r.to_le_bytes() });
                    }
                }
            }
            14 if v & !(0x1ff | 0x1ff << 10 | 0x3f << 20) == 0 => {
                let (yoff, xoff, zrow) = ((v & 0x1ff) as usize, (v >> 10 & 0x1ff) as usize, (v >> 20 & 0x3f) as usize);
                for j in 0..32 {
                    let yv = i16::from_le_bytes(lane(&self.y, yoff + 2 * j));
                    let row = (j * 2 + (zrow & 1)) * 64;
                    for i in 0..32 {
                        let z = &mut self.z[row + 2 * i..row + 2 * i + 2];
                        let acc = i16::from_le_bytes([z[0], z[1]]).wrapping_add(i16::from_le_bytes(lane(&self.x, xoff + 2 * i)).wrapping_mul(yv));
                        z.copy_from_slice(&acc.to_le_bytes());
                    }
                }
            }
            // fma16: f16 X[i], Y[j] for i, j in 0..32; single rounding, subnormals kept, every NaN result the
            // default NaN (measured on an M4 Max, exp7_amx16/probes/amx_fma16_arith.c). Bit 62 clear (f16 Z):
            // Z[2j + (row & 1)][i] = fma(X[i], Y[j], Z). Bit 62 set (f32 Z, the Z row operand is ignored):
            // Z[2j + (i & 1)][i >> 1] = fma(X[i], Y[j], Z). Bit 27: X[i] * Y[j].
            15 if v & !(0x1ff | 0x1ff << 10 | 0x3f << 20 | 1 << 27 | 1 << 62) == 0 => {
                let (yoff, xoff, zrow, skip_z, f32_z) = ((v & 0x1ff) as usize, (v >> 10 & 0x1ff) as usize, (v >> 20 & 0x3f) as usize, v >> 27 & 1 == 1, v >> 62 & 1 == 1);
                for j in 0..32 {
                    let yv = f16_to_f64(u16::from_le_bytes(lane(&self.y, yoff + 2 * j)));
                    for i in 0..32 {
                        let xv = f16_to_f64(u16::from_le_bytes(lane(&self.x, xoff + 2 * i)));
                        if f32_z {
                            let at = (2 * j + (i & 1)) * 64 + 4 * (i >> 1);
                            let z = &mut self.z[at..at + 4];
                            let (x, y) = (xv as f32, yv as f32);
                            let r = if skip_z { x * y } else { x.mul_add(y, f32::from_le_bytes([z[0], z[1], z[2], z[3]])) };
                            z.copy_from_slice(&if r.is_nan() { 0x7fc0_0000u32.to_le_bytes() } else { r.to_le_bytes() });
                        } else {
                            let at = (2 * j + (zrow & 1)) * 64 + 2 * i;
                            let z = &mut self.z[at..at + 2];
                            // f64 holds X[i] * Y[j] exactly, and its fma rounds to f16 like a single rounding.
                            let r = if skip_z { xv * yv } else { xv.mul_add(yv, f16_to_f64(u16::from_le_bytes([z[0], z[1]]))) };
                            z.copy_from_slice(&f16_round(r).to_le_bytes());
                        }
                    }
                }
            }
            _ => return AmxDone::Undefined,
        }
        AmxDone::Executed
    }
}

/// The value of IEEE binary16 `h` (exact in f64).
fn f16_to_f64(h: u16) -> f64 {
    let (sign, e, m) = (if h >> 15 == 1 { -1.0 } else { 1.0 }, (h >> 10 & 31) as i32, (h & 0x3ff) as f64);
    sign * match e {
        0 => m * 2f64.powi(-24),
        31 if m == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (1024.0 + m) * 2f64.powi(e - 25),
    }
}

/// `v` rounded to binary16, ties to even, subnormals kept, overflow to infinity; NaN is the default NaN 0x7e00.
fn f16_round(v: f64) -> u16 {
    if v.is_nan() {
        return 0x7e00;
    }
    let (sign, a) = (if v.is_sign_negative() { 0x8000u16 } else { 0 }, v.abs());
    if a >= 65520.0 {
        return sign | 0x7c00;
    }
    // Quantum 2^(e - 10) with e the exponent of `a`, at least -14 (the subnormal quantum 2^-24). The rounded
    // significand q is in 0..=2048, and (e + 14) * 1024 + q is the encoding (q = 2048 carries into the exponent).
    let e = ((a.to_bits() >> 52) as i32 - 1023).max(-14);
    let q = (a * 2f64.powi(10 - e)).round_ties_even() as u16;
    sign | ((e + 14) as u16 * 1024 + q)
}

/// `N` bytes of the 512-byte X or Y pool at byte offset `off`, wrapping.
fn lane<const N: usize>(pool: &[u8; 512], off: usize) -> [u8; N] {
    std::array::from_fn(|b| pool[(off + b) % 512])
}

/// Answer machine operations until the client says `continue` (true) or `stop` (false).
/// Outside an event (after the run) `done` ends the conversation and returns true.
fn serve(cpu: &mut Cpu, st: &mut State, regs: &Regs, in_event: bool) -> bool {
    loop {
        let m = st.io.recv();
        let reply = match m["op"].as_str().unwrap_or("") {
            "continue" if in_event => return true,
            "stop" if in_event => return false,
            "done" if !in_event => {
                st.io.send(&json!({ "ok": true }));
                return true;
            }
            "reg_read" => {
                let mut out = serde_json::Map::new();
                let mut err = None;
                for n in m["names"].as_array().cloned().unwrap_or_default() {
                    let n = n.as_str().unwrap_or("").to_string();
                    match regs.read(cpu, &n) {
                        Some(v) => {
                            out.insert(n, json!(v));
                        }
                        None => err = Some(format!("unknown register `{n}`")),
                    }
                }
                match err {
                    Some(e) => json!({ "error": e }),
                    None => json!({ "regs": out }),
                }
            }
            "reg_write" => {
                let mut err = None;
                for (n, v) in m["regs"].as_object().cloned().unwrap_or_default() {
                    if !v.as_u64().is_some_and(|v| regs.write(cpu, &n, v)) {
                        err = Some(format!("bad register write `{n}`"));
                    }
                }
                match err {
                    Some(e) => json!({ "error": e }),
                    None => json!({ "ok": true }),
                }
            }
            "mem_read" => match (u(&m, "addr"), u(&m, "len")) {
                (Ok(a), Ok(n)) if n <= 64 << 20 => {
                    let mut b = vec![0u8; n as usize];
                    match cpu.mem.read_bytes(a, &mut b, perm::NONE) {
                        Ok(()) => json!({ "hex": hex(&b) }),
                        Err(e) => json!({ "error": format!("{e:?}") }),
                    }
                }
                _ => json!({ "error": "mem_read needs addr and len (at most 64 MiB)" }),
            },
            "mem_write" => match (u(&m, "addr"), m["hex"].as_str().and_then(unhex)) {
                (Ok(a), Some(b)) => match cpu.mem.write_bytes(a, &b, perm::NONE) {
                    Ok(()) => json!({ "ok": true }),
                    Err(e) => json!({ "error": format!("{e:?}") }),
                },
                _ => json!({ "error": "mem_write needs addr and hex" }),
            },
            "break_add" | "break_remove" => match u(&m, "addr") {
                Ok(a) => {
                    if m["op"] == "break_add" {
                        st.breaks.insert(a);
                    } else {
                        st.breaks.remove(&a);
                    }
                    json!({ "ok": true })
                }
                Err(e) => json!({ "error": e }),
            },
            other => json!({ "error": format!("unexpected op `{other}` here") }),
        };
        st.io.send(&reply);
    }
}

/// Ask the client about an event; record a client stop if it says so. Returns true to continue.
fn event(cpu: &mut Cpu, st: &mut State, regs: &Regs, v: Value) -> bool {
    st.io.send(&v);
    let go = serve(cpu, st, regs, true);
    if !go {
        st.set_stop(json!({ "kind": "client" }));
    }
    go
}

/// Is [addr, addr+len) inside one range that allows this kind of access?
fn allowed_ok(allowed: &[(u64, u64, bool, bool)], addr: u64, len: u64, write: bool) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len) else { return false };
    allowed.iter().any(|(lo, hi, r, w)| addr >= *lo && end <= *hi && if write { *w } else { *r })
}

fn ranges(v: &Value, k: &str) -> Vec<Vec<u64>> {
    v[k].as_array().cloned().unwrap_or_default().iter().map(|r| r.as_array().cloned().unwrap_or_default().iter().map(|x| x.as_u64().unwrap_or(0)).collect()).collect()
}

/// Inserts the instruction hook after every instruction marker and the access hook (with the
/// address and size written to a trace store first) before every RAM load and store.
struct Instrument {
    insn_hook: pcode::HookId,
    access_hook: pcode::HookId,
    store_id: u16,
    st: Rc<RefCell<State>>,
    tmp: pcode::Block,
}

impl Instrument {
    fn check(&mut self, addr: PValue, size: u8, write: bool) {
        let a = match addr {
            PValue::Const(v, _) => PValue::from(v),
            PValue::Var(v) if v.size == 8 => addr,
            PValue::Var(_) => {
                let t = self.tmp.alloc_tmp(8);
                self.tmp.push((t, Op::ZeroExtend, addr));
                t.into()
            }
        };
        self.tmp.push((Op::Store(self.store_id), (0_u64, a)));
        self.tmp.push((Op::Store(self.store_id), (8_u64, size as u64 | (write as u64) << 32)));
        self.tmp.push(Op::Hook(self.access_hook));
    }
}

impl CodeInjector for Instrument {
    fn inject(&mut self, _cpu: &mut Cpu, group: &icicle_vm::cpu::BlockGroup, code: &mut BlockTable) {
        for id in group.range() {
            let block = &mut code.blocks[id];
            self.tmp.clear();
            self.tmp.next_tmp = block.pcode.next_tmp;
            let stmts: Vec<pcode::Instruction> = block.pcode.instructions.drain(..).collect();
            for stmt in stmts {
                match stmt.op {
                    Op::InstructionMarker => {
                        self.tmp.push(stmt);
                        self.st.borrow_mut().lens.insert(stmt.inputs.first().as_u64(), stmt.inputs.second().as_u64() as u32);
                        self.tmp.push(Op::Hook(self.insn_hook));
                    }
                    Op::Load(pcode::RAM_SPACE) => {
                        self.check(stmt.inputs.first(), stmt.output.size, false);
                        self.tmp.push(stmt);
                    }
                    Op::Store(pcode::RAM_SPACE) => {
                        self.check(stmt.inputs.first(), stmt.inputs.second().size(), true);
                        self.tmp.push(stmt);
                    }
                    _ => self.tmp.push(stmt),
                }
            }
            std::mem::swap(&mut self.tmp.instructions, &mut block.pcode.instructions);
            block.pcode.next_tmp = self.tmp.next_tmp;
            code.modified.insert(id);
        }
    }
}

/// One engine for one ISA, reused (after a reset) for every run.
struct Machine {
    vm: Vm,
    regs: Rc<Regs>,
}

fn build(isa: Isa, processors: &std::path::Path, st: &Rc<RefCell<State>>) -> Result<Machine, String> {
    let triple = match isa {
        Isa::X86_64 => "x86_64-none",
        Isa::Aarch64 => "aarch64-none",
    };
    let cfg = Config {
        triple: triple.parse().map_err(|e| format!("{e:?}"))?,
        enable_jit: false,
        enable_jit_mem: false,
        enable_shadow_stack: false,
        enable_recompilation: false,
        track_uninitialized: false,
        optimize_instructions: false,
        optimize_block: false,
    };
    let mut vm = icicle_vm::build_with_path(&cfg, processors).map_err(|e| format!("icicle build {triple}: {e:?}"))?;
    vm.icount_limit = u64::MAX;
    let regs = Rc::new(Regs::new(&vm, isa)?);
    let store: StoreRef = vm.cpu.trace.register_store(vec![0u64; 2]);

    // Before every instruction: until, code ranges, frozen registers, budget, time, ring, breaks.
    let insn_hook = {
        let st = st.clone();
        let regs = regs.clone();
        vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            let mut s = st.borrow_mut();
            let len = s.lens.get(&addr).copied().unwrap_or(1);
            match enter(cpu, &mut s, &regs, addr, len) {
                Enter::Go => {}
                Enter::Halt => halt(cpu),
                Enter::Redirect => cpu.exception = Exception::new(ExceptionCode::Environment, REDIRECT),
            }
        })
    };
    // Before every data access: the allowed ranges.
    let access_hook = {
        let st = st.clone();
        vm.cpu.add_hook(move |cpu: &mut Cpu, pc: u64| {
            let d = cpu.trace[store].data();
            let addr = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let info = u64::from_le_bytes(d[8..16].try_into().unwrap());
            let (size, write) = (info & 0xffff_ffff, info >> 32 & 1 == 1);
            let mut s = st.borrow_mut();
            s.last_access = Some((addr, size, write, pc));
            s.record_access(addr, size, write);
            if !allowed_ok(&s.allowed, addr, size, write) {
                s.set_stop(json!({ "kind": "access", "write": write, "addr": addr, "size": size, "pc": pc }));
                return halt(cpu);
            }
            // A single instruction can loop over memory (x86 `rep`): keep the time limit.
            if s.timed_out() {
                halt(cpu);
            }
        })
    };
    vm.add_injector(Instrument { insn_hook, access_hook, store_id: store.get_store_id(), st: st.clone(), tmp: pcode::Block::new() });
    Ok(Machine { vm, regs })
}

/// Writes the embedded SLEIGH specifications to a fresh private directory, builds both engines
/// and removes the directory again.
fn build_all(st: &Rc<RefCell<State>>) -> Result<(Machine, Machine), String> {
    let base = std::env::temp_dir();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = base.join(format!("mukoz-emu-icicle-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let r = (|| {
        for (name, data) in sleigh::FILES {
            let p = dir.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
            std::fs::write(&p, data).map_err(|e| e.to_string())?;
        }
        Ok((build(Isa::X86_64, &dir, st)?, build(Isa::Aarch64, &dir, st)?))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Instruction bytes at `pc`, as far as they can be read (at most 16).
fn code_at(cpu: &mut Cpu, pc: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..16 {
        let mut b = [0u8];
        if cpu.mem.read_bytes(pc + i, &mut b, perm::NONE).is_err() {
            break;
        }
        out.push(b[0]);
    }
    out
}

/// What raised icicle's `Syscall` exception on x86-64: `Ok(name)` for a system call
/// instruction, `Err(intno)` for an interrupt.
fn x86_trap(bytes: &[u8], fallback: u64) -> Result<&'static str, u64> {
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 | 0x40..=0x4f) {
        i += 1;
    }
    match bytes.get(i..) {
        Some([0x0f, 0x05, ..]) => Ok("syscall"),
        Some([0x0f, 0x34, ..]) => Ok("sysenter"),
        Some([0xcd, n, ..]) => Err(*n as u64),
        Some([0xcc, ..]) => Err(3),
        Some([0xf1, ..]) => Err(1),
        Some([0xce, ..]) => Err(4),
        _ => Err(fallback),
    }
}

/// The exception number Unicorn (QEMU) reports for an A64 trapping instruction word.
fn a64_intno(word: Option<u32>) -> u64 {
    match word {
        Some(w) if w & 0xffe0_001f == 0xd400_0001 => 2, // svc
        Some(w) if w & 0xffe0_001f == 0xd400_0002 => 3, // hvc
        Some(w) if w & 0xffe0_001f == 0xd400_0003 => 4, // smc
        Some(w) if w & 0xffe0_001f == 0xd420_0000 => 7, // brk
        _ => 1,                                          // undefined
    }
}

/// A64 SDIV `w` with the architecture's result: MIN / -1 = MIN, x / 0 = 0.
fn a64_sdiv(cpu: &mut Cpu, regs: &Regs, w: u32) {
    let (rd, rn, rm) = (w & 31, (w >> 5) & 31, (w >> 16) & 31);
    let r = |cpu: &mut Cpu, i: u32| if i == 31 { 0 } else { regs.read(cpu, &format!("x{i}")).unwrap_or(0) };
    let (n, m) = (r(cpu, rn), r(cpu, rm));
    let v = if w >> 31 == 1 {
        let (n, m) = (n as i64, m as i64);
        if m == 0 { 0 } else { n.wrapping_div(m) as u64 }
    } else {
        let (n, m) = (n as u32 as i32, m as u32 as i32);
        if m == 0 { 0 } else { n.wrapping_div(m) as u32 as u64 }
    };
    if rd != 31 {
        regs.write(cpu, &format!("x{rd}"), v);
    }
}

fn run(m: &mut Machine, st: &Rc<RefCell<State>>, isa: Isa, spec: &Value) -> Result<(), String> {
    let vm = &mut m.vm;
    let regs = m.regs.clone();
    let mut amx = match spec.get("amx") {
        None | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) if isa == Isa::Aarch64 => Some(Amx::new()),
        Some(_) => return Err("amx must be a boolean, and true only with isa aarch64".into()),
    };
    let trace_mode = match spec.get("trace") {
        None | Some(Value::Null) => TraceMode::Off,
        Some(Value::String(s)) if s == "hash" => TraceMode::Hash,
        Some(Value::String(s)) if s == "full" => TraceMode::Full,
        Some(_) => return Err("trace must be \"hash\" or \"full\"".into()),
    };
    let stack_watch = match spec.get("stack_watch") {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) if a.len() == 2 => {
            let lo = a[0].as_u64().ok_or("stack_watch bounds must be unsigned integers")?;
            let hi = a[1].as_u64().ok_or("stack_watch bounds must be unsigned integers")?;
            if lo > hi {
                return Err("stack_watch must satisfy lo <= hi".into());
            }
            Some((lo, hi))
        }
        Some(_) => return Err("stack_watch must be [lo, hi]".into()),
    };
    vm.reset();
    for b in vm.breakpoints() {
        vm.remove_breakpoint(b);
    }
    {
        let mut s = st.borrow_mut();
        s.stop = None;
        s.count = 0;
        s.ring.clear();
        s.visited.clear();
        s.lens.clear();
        s.last_access = None;
        s.ticks = 0;
        s.trace_mode = trace_mode;
        s.pc_hasher = Sha256::new();
        s.mem_hasher = Sha256::new();
        s.trace_pcs.clear();
        s.trace_mem.clear();
        s.trace_truncated = false;
        s.stack_watch = stack_watch;
        s.stack_written = None;
        s.allowed = ranges(spec, "allowed").iter().map(|r| (r[0], r[1], r[2] != 0, r[3] != 0)).collect();
        s.code = ranges(spec, "code").iter().map(|r| (r[0], r[1])).collect();
        s.breaks = spec["breaks"].as_array().cloned().unwrap_or_default().iter().filter_map(|a| a.as_u64()).collect();
        s.until = u(spec, "until")?;
        s.insn_limit = u(spec, "insn_limit")?;
        s.frozen = Vec::new();
        for (n, v) in spec["frozen"].as_object().cloned().unwrap_or_default() {
            if !regs.known(&n) {
                return Err(format!("unknown register `{n}`"));
            }
            s.frozen.push((n, v.as_u64().unwrap_or(0)));
        }
    }
    for mm in spec["map"].as_array().cloned().unwrap_or_default() {
        let p = match mm["perm"].as_str() {
            Some("rwx") => perm::READ | perm::WRITE | perm::EXEC,
            Some("rw") => perm::READ | perm::WRITE,
            _ => return Err("map.perm must be rwx or rw".into()),
        };
        let (a, n) = (u(&mm, "addr")?, u(&mm, "size")?);
        if !vm.cpu.mem.map_memory_len(a, n, Mapping { perm: p | perm::INIT, value: 0 }) {
            return Err(format!("engine: cannot map [0x{a:x}, +0x{n:x})"));
        }
    }
    for w in spec["write"].as_array().cloned().unwrap_or_default() {
        let b = w["hex"].as_str().and_then(unhex).ok_or("write.hex is not hex")?;
        let a = u(&w, "addr")?;
        vm.cpu.mem.write_bytes(a, &b, perm::NONE).map_err(|e| format!("engine: write at 0x{a:x}: {e:?}"))?;
    }
    for r in spec["regs"].as_array().cloned().unwrap_or_default() {
        let n = r[0].as_str().unwrap_or("");
        let v = r[1].as_u64().ok_or("register value must be an unsigned integer")?;
        if !regs.write(&mut vm.cpu, n, v) {
            return Err(format!("unknown register `{n}`"));
        }
    }
    vm.cpu.write_pc(u(spec, "entry")?);
    vm.cpu.block_id = u64::MAX;
    let until = u(spec, "until")?;
    vm.add_breakpoint(until);
    let started = Instant::now();
    st.borrow_mut().deadline = started + Duration::from_millis(u(spec, "timeout_ms")?);

    let mut error: Option<String> = None;
    loop {
        let exit = vm.run();
        let pc = vm.cpu.read_pc();
        let (code, value) = match exit {
            VmExit::UnhandledException(e) => e,
            VmExit::Breakpoint if pc == until => break,
            other => {
                error = Some(format!("{other:?}"));
                break;
            }
        };
        let mut s = st.borrow_mut();
        if code == ExceptionCode::Environment && value == HALT {
            break;
        }
        if code == ExceptionCode::Environment && value == REDIRECT {
            vm.cpu.block_id = u64::MAX;
            vm.cpu.block_offset = 0;
            vm.cpu.exception = Exception::none();
            continue;
        }
        if s.stop.is_some() {
            break;
        }
        let cpu = &mut vm.cpu;
        // An event to ask the client about, or how the run ends.
        let ev = match code {
            ExceptionCode::Syscall => match isa {
                Isa::X86_64 => match x86_trap(&code_at(cpu, pc), value) {
                    Ok(name) => json!({ "event": "syscall", "insn": name, "pc": pc }),
                    Err(n) => json!({ "event": "interrupt", "intno": n, "pc": pc }),
                },
                Isa::Aarch64 => {
                    let w = code_at(cpu, pc).get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
                    json!({ "event": "interrupt", "intno": a64_intno(w), "pc": pc })
                }
            },
            // A64 division never traps, but icicle raises this for SDIV of MIN by -1.
            ExceptionCode::DivisionException if isa == Isa::Aarch64 => {
                let w = code_at(cpu, pc).get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
                match w.filter(|w| w & 0x7fe0_fc00 == 0x1ac0_0c00) {
                    Some(w) => {
                        a64_sdiv(cpu, &regs, w);
                        cpu.write_pc(pc + 4);
                        cpu.block_id = u64::MAX;
                        cpu.block_offset = 0;
                        cpu.exception = Exception::none();
                        continue;
                    }
                    None => {
                        error = Some(format!("DivisionException at 0x{pc:x}"));
                        break;
                    }
                }
            }
            ExceptionCode::DivisionException => json!({ "event": "interrupt", "intno": 0, "pc": pc }),
            ExceptionCode::InvalidInstruction | ExceptionCode::UnimplementedOp if isa == Isa::Aarch64 => {
                let w = code_at(cpu, pc).get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
                // icicle does not decode AMX words: with `amx`, execute them here.
                if let (Some(a), Some(aw)) = (amx.as_mut(), w.filter(|w| AMX_WORDS.contains(w))) {
                    cpu.block_id = u64::MAX;
                    cpu.block_offset = 0;
                    cpu.exception = Exception::none();
                    match enter(cpu, &mut s, &regs, pc, 4) {
                        Enter::Halt => break,
                        Enter::Redirect => continue,
                        Enter::Go => {}
                    }
                    match a.exec(cpu, &mut s, &regs, pc, aw) {
                        AmxDone::Executed => {
                            cpu.write_pc(pc + 4);
                            continue;
                        }
                        AmxDone::Stopped => break,
                        AmxDone::Undefined => {}
                    }
                }
                json!({ "event": "interrupt", "intno": a64_intno(w), "pc": pc })
            }
            ExceptionCode::InvalidInstruction => {
                s.set_stop(json!({ "kind": "undecodable", "pc": pc }));
                break;
            }
            ExceptionCode::ExecViolation if value == until => break,
            ExceptionCode::ExecViolation => {
                let from = s.last_pc();
                s.set_stop(json!({ "kind": "left_code", "from": from, "target": value }));
                break;
            }
            ExceptionCode::ReadUnmapped | ExceptionCode::ReadPerm | ExceptionCode::ReadUnaligned | ExceptionCode::ReadUninitialized | ExceptionCode::WriteUnmapped | ExceptionCode::WritePerm | ExceptionCode::WriteUnaligned => {
                let write = matches!(code, ExceptionCode::WriteUnmapped | ExceptionCode::WritePerm | ExceptionCode::WriteUnaligned);
                let (addr, size, write, at) = s.last_access.unwrap_or((value, 0, write, pc));
                s.set_stop(json!({ "kind": "fault", "write": write, "addr": addr, "size": size, "pc": at }));
                break;
            }
            ExceptionCode::SelfModifyingCode => {
                error = Some("SELF_MODIFYING_CODE".into());
                break;
            }
            ExceptionCode::UnimplementedOp => {
                error = Some("UNIMPLEMENTED_OP".into());
                break;
            }
            other => {
                error = Some(format!("{other:?} (0x{value:x})"));
                break;
            }
        };
        if !event(cpu, &mut s, &regs, ev) {
            break;
        }
        // Resume after the trapping instruction, unless the client moved the pc.
        if cpu.read_pc() == pc {
            let len = match isa {
                Isa::X86_64 => s.lens.get(&pc).copied().unwrap_or(2) as u64,
                Isa::Aarch64 => 4,
            };
            cpu.write_pc(pc + len);
        }
        cpu.block_id = u64::MAX;
        cpu.block_offset = 0;
        cpu.exception = Exception::none();
    }
    let elapsed = started.elapsed().as_millis() as u64;
    let pc = vm.cpu.read_pc();
    // Returning with AMX still enabled makes the caller's next `set` trap: a reserved-state stop.
    if amx.as_ref().is_some_and(|a| a.on) && error.is_none() && pc == until {
        let mut s = st.borrow_mut();
        let from = s.last_pc();
        s.set_stop(json!({ "kind": "frozen", "name": "amx", "pc": from }));
    }
    let sp = vm.cpu.read_reg(regs.sp);
    let mut s = st.borrow_mut();
    let mut visited: Vec<(u64, u32)> = s.visited.iter().copied().collect();
    visited.sort_unstable();
    let mut end = json!({
        "event": "end",
        "stop": s.stop,
        "error": error,
        "pc": pc,
        "sp": sp,
        "count": s.count,
        "elapsed_ms": elapsed,
        "ring": s.ring.iter().map(|(a, n)| json!([a, n])).collect::<Vec<_>>(),
        "visited": visited.iter().map(|(a, n)| json!([a, n])).collect::<Vec<_>>(),
    });
    if s.trace_mode != TraceMode::Off {
        end["trace_pc_hash"] = json!(s.pc_hasher.clone().finalize_hex());
        end["trace_mem_hash"] = json!(s.mem_hasher.clone().finalize_hex());
        if s.trace_mode == TraceMode::Full {
            end["trace_pcs"] = json!(s.trace_pcs);
            end["trace_mem"] = json!(s.trace_mem.iter().map(|(st, a, sz, w)| json!([st, a, sz, *w as u8])).collect::<Vec<_>>());
            end["trace_truncated"] = json!(s.trace_truncated);
        }
    }
    if s.stack_watch.is_some() {
        end["stack_written"] = match s.stack_written {
            Some((lo, hi)) => json!([lo, hi]),
            None => Value::Null,
        };
    }
    s.io.send(&end);
    serve(&mut vm.cpu, &mut s, &regs, false);
    Ok(())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("mukoz-emu-icicle {} ({PROTOCOL}; {ENGINE})", env!("CARGO_PKG_VERSION"));
        return;
    }
    let io = Io { input: std::io::stdin().lock(), out: std::io::stdout().lock() };
    let st = Rc::new(RefCell::new(State {
        io,
        stop: None,
        count: 0,
        ring: VecDeque::with_capacity(RING),
        visited: HashSet::new(),
        breaks: HashSet::new(),
        lens: HashMap::new(),
        allowed: Vec::new(),
        code: Vec::new(),
        frozen: Vec::new(),
        until: 0,
        insn_limit: 0,
        deadline: Instant::now(),
        ticks: 0,
        last_access: None,
        trace_mode: TraceMode::Off,
        pc_hasher: Sha256::new(),
        mem_hasher: Sha256::new(),
        trace_pcs: Vec::new(),
        trace_mem: Vec::new(),
        trace_truncated: false,
        stack_watch: None,
        stack_written: None,
    }));
    let mut machines: Option<Result<(Machine, Machine), String>> = None;
    loop {
        let m = st.borrow_mut().io.recv();
        match m["op"].as_str().unwrap_or("") {
            "hello" => st.borrow_mut().io.send(&json!({ "protocol": PROTOCOL, "program": env!("CARGO_PKG_NAME"), "edition": EDITION, "engine": ENGINE, "version": env!("CARGO_PKG_VERSION") })),
            "run" => {
                let isa = match m["isa"].as_str() {
                    Some("x86_64") => Isa::X86_64,
                    Some("aarch64") => Isa::Aarch64,
                    _ => {
                        st.borrow_mut().io.send(&json!({ "event": "setup_error", "error": "isa must be x86_64 or aarch64" }));
                        continue;
                    }
                };
                let built = machines.get_or_insert_with(|| build_all(&st));
                let r = match built {
                    Ok((x86, a64)) => run(if isa == Isa::X86_64 { x86 } else { a64 }, &st, isa, &m),
                    Err(e) => Err(format!("engine: {e}")),
                };
                if let Err(e) = r {
                    st.borrow_mut().io.send(&json!({ "event": "setup_error", "error": e }));
                }
            }
            "quit" => return,
            other => st.borrow_mut().io.send(&json!({ "error": format!("unknown op `{other}`") })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    fn sha(b: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(b);
        h.finalize_hex()
    }

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(sha(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            sha(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 55, 56, 64-byte padding boundaries
        assert_eq!(sha(&[b'a'; 55]), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
        assert_eq!(sha(&[b'a'; 56]), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
        assert_eq!(sha(&[b'a'; 64]), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
    }
}
