// SPDX-License-Identifier: GPL-2.0-or-later
//! mukoz-emu: a machine emulator process (Unicorn) driven over the `mukoz-emu/1` line protocol
//! on stdin / stdout. It knows nothing about contracts: it maps memory, sets registers, runs,
//! stops on accesses outside the ranges it is given, and asks its client what to do at every
//! system call, interrupt and breakpoint. The protocol is documented in PROTOCOL.md.
//!
//! One fresh engine instance per `run`: re-using an instance after rewriting code was observed
//! to execute stale translated blocks.

use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::rc::Rc;
use unicorn_engine::unicorn_const::{Arch, HookType, MemType, Mode, Permission, uc_error};
use unicorn_engine::{InsnSysX86, RegisterARM64, RegisterX86, Unicorn, X86CpuModel};

const PROTOCOL: &str = "mukoz-emu/1";
const ENGINE: &str = "unicorn-engine 2.1.1 (bundled C, crate pin, x86-64 Haswell)";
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

fn reg_id(isa: Isa, name: &str) -> Option<i32> {
    Some(match isa {
        Isa::X86_64 => match name {
            "rax" => RegisterX86::RAX,
            "rbx" => RegisterX86::RBX,
            "rcx" => RegisterX86::RCX,
            "rdx" => RegisterX86::RDX,
            "rsi" => RegisterX86::RSI,
            "rdi" => RegisterX86::RDI,
            "rbp" => RegisterX86::RBP,
            "rsp" => RegisterX86::RSP,
            "r8" => RegisterX86::R8,
            "r9" => RegisterX86::R9,
            "r10" => RegisterX86::R10,
            "r11" => RegisterX86::R11,
            "r12" => RegisterX86::R12,
            "r13" => RegisterX86::R13,
            "r14" => RegisterX86::R14,
            "r15" => RegisterX86::R15,
            "rip" => RegisterX86::RIP,
            "rflags" => RegisterX86::RFLAGS,
            _ => return None,
        }
        .into(),
        Isa::Aarch64 => match name {
            "sp" => RegisterARM64::SP.into(),
            "pc" => RegisterARM64::PC.into(),
            "nzcv" => RegisterARM64::NZCV.into(),
            "x29" => RegisterARM64::X29.into(),
            "x30" => RegisterARM64::X30.into(),
            _ if name.starts_with('d') => {
                let n: i32 = name[1..].parse().ok()?;
                if !(0..32).contains(&n) {
                    return None;
                }
                // D0..D31 (the low 64 bits of v0..v31) are contiguous in Unicorn's enum.
                let d0: i32 = RegisterARM64::D0.into();
                d0 + n
            }
            _ => {
                let n: i32 = name.strip_prefix('x')?.parse().ok()?;
                if !(0..=28).contains(&n) {
                    return None;
                }
                // X0..X28 are contiguous in Unicorn's enum.
                let x0: i32 = RegisterARM64::X0.into();
                x0 + n
            }
        },
    })
}

fn q_hi_index(isa: Isa, name: &str) -> Option<i32> {
    let n: i32 = name.strip_prefix('q')?.strip_suffix("_hi")?.parse().ok()?;
    (matches!(isa, Isa::Aarch64) && (0..32).contains(&n)).then_some(n)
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

/// Per-run state shared by the hooks.
struct State {
    io: Io,
    isa: Isa,
    stop: Option<Value>,
    count: u64,
    ring: VecDeque<(u64, u32)>,
    visited: HashSet<(u64, u32)>,
    breaks: HashSet<u64>,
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

/// Answer machine operations until the client says `continue` (true) or `stop` (false).
/// Outside an event (after the run) `done` ends the conversation and returns true.
fn serve(uc: &mut Unicorn<()>, st: &mut State, in_event: bool) -> bool {
    loop {
        let m = st.io.recv();
        let isa = st.isa;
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
                    match reg_id(isa, &n) {
                        Some(id) => {
                            out.insert(n, json!(uc.reg_read(id).unwrap_or(0)));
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
                    match (reg_id(isa, &n), v.as_u64()) {
                        (Some(id), Some(v)) => {
                            let _ = uc.reg_write(id, v);
                        }
                        _ => err = Some(format!("bad register write `{n}`")),
                    }
                }
                match err {
                    Some(e) => json!({ "error": e }),
                    None => json!({ "ok": true }),
                }
            }
            "mem_read" => match (u(&m, "addr"), u(&m, "len")) {
                (Ok(a), Ok(n)) if n <= 64 << 20 => match uc.mem_read_as_vec(a, n as usize) {
                    Ok(b) => json!({ "hex": hex(&b) }),
                    Err(e) => json!({ "error": format!("{e:?}") }),
                },
                _ => json!({ "error": "mem_read needs addr and len (at most 64 MiB)" }),
            },
            "mem_write" => match (u(&m, "addr"), m["hex"].as_str().and_then(unhex)) {
                (Ok(a), Some(b)) => match uc.mem_write(a, &b) {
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

/// Ask the client about an event raised inside a hook; stop the engine if it says so.
fn event(uc: &mut Unicorn<()>, st: &mut State, v: Value) {
    st.io.send(&v);
    if !serve(uc, st, true) {
        st.set_stop(json!({ "kind": "client" }));
        let _ = uc.emu_stop();
    }
}

fn ranges(v: &Value, k: &str) -> Vec<Vec<u64>> {
    v[k].as_array().cloned().unwrap_or_default().iter().map(|r| r.as_array().cloned().unwrap_or_default().iter().map(|x| x.as_u64().unwrap_or(0)).collect()).collect()
}

/// Is [addr, addr+len) inside one range that allows this kind of access?
fn allowed_ok(allowed: &[(u64, u64, bool, bool)], addr: u64, len: u64, write: bool) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len) else { return false };
    allowed.iter().any(|(lo, hi, r, w)| addr >= *lo && end <= *hi && if write { *w } else { *r })
}

fn run(io: Io, spec: &Value) -> Io {
    let isa = match spec["isa"].as_str() {
        Some("x86_64") => Isa::X86_64,
        Some("aarch64") => Isa::Aarch64,
        _ => {
            let mut io = io;
            io.send(&json!({ "event": "setup_error", "error": "isa must be x86_64 or aarch64" }));
            return io;
        }
    };
    let st = Rc::new(RefCell::new(State {
        io,
        isa,
        stop: None,
        count: 0,
        ring: VecDeque::with_capacity(RING),
        visited: HashSet::new(),
        breaks: HashSet::new(),
        trace_mode: TraceMode::Off,
        pc_hasher: Sha256::new(),
        mem_hasher: Sha256::new(),
        trace_pcs: Vec::new(),
        trace_mem: Vec::new(),
        trace_truncated: false,
        stack_watch: None,
        stack_written: None,
    }));
    let r = run_inner(isa, spec, &st);
    let st = match Rc::try_unwrap(st) {
        Ok(c) => c.into_inner(),
        Err(_) => unreachable!("hooks are dropped with the engine"),
    };
    let mut st = st;
    if let Err(e) = r {
        st.io.send(&json!({ "event": "setup_error", "error": e }));
    }
    st.io
}

fn run_inner(isa: Isa, spec: &Value, st: &Rc<RefCell<State>>) -> Result<(), String> {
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
    {
        let mut s = st.borrow_mut();
        s.trace_mode = trace_mode;
        s.stack_watch = stack_watch;
    }
    let ue = |e: uc_error| format!("engine: {e:?}");
    let mut uc = match isa {
        Isa::X86_64 => Unicorn::new(Arch::X86, Mode::MODE_64),
        Isa::Aarch64 => Unicorn::new(Arch::ARM64, Mode::ARM),
    }
    .map_err(ue)?;
    // The default x86 model lacks POPCNT and BMI2 SHRX, used by the UTF-16 position example.
    if matches!(isa, Isa::X86_64) {
        uc.ctl_set_cpu_model(X86CpuModel::UC_CPU_X86_HASWELL.into()).map_err(ue)?;
    }
    for m in spec["map"].as_array().cloned().unwrap_or_default() {
        let perm = match m["perm"].as_str() {
            Some("rwx") => Permission::ALL,
            Some("rw") => Permission::READ | Permission::WRITE,
            _ => return Err("map.perm must be rwx or rw".into()),
        };
        uc.mem_map(u(&m, "addr")?, u(&m, "size")? as usize, perm).map_err(ue)?;
    }
    for w in spec["write"].as_array().cloned().unwrap_or_default() {
        let b = w["hex"].as_str().and_then(unhex).ok_or("write.hex is not hex")?;
        uc.mem_write(u(&w, "addr")?, &b).map_err(ue)?;
    }
    // Registers in the order given (an array of [name, value]).
    for r in spec["regs"].as_array().cloned().unwrap_or_default() {
        let n = r[0].as_str().unwrap_or("");
        let v = r[1].as_u64().ok_or("register value must be an unsigned integer")?;
        // AArch64 `q<n>_hi`: the high 64 bits of v<n>, written into the 128-bit Q<n>.
        if let Some(i) = q_hi_index(isa, n) {
            let q0: i32 = RegisterARM64::Q0.into();
            let mut q = uc.reg_read_long(q0 + i).map_err(ue)?.to_vec();
            q[8..16].copy_from_slice(&v.to_le_bytes());
            uc.reg_write_long(q0 + i, &q).map_err(ue)?;
            continue;
        }
        let id = reg_id(isa, n).ok_or_else(|| format!("unknown register `{n}`"))?;
        uc.reg_write(id, v).map_err(ue)?;
    }
    let allowed: Rc<Vec<(u64, u64, bool, bool)>> = Rc::new(ranges(spec, "allowed").iter().map(|r| (r[0], r[1], r[2] != 0, r[3] != 0)).collect());
    let code: Vec<(u64, u64)> = ranges(spec, "code").iter().map(|r| (r[0], r[1])).collect();
    let frozen: Vec<(String, i32, u64)> = spec["frozen"]
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|(n, v)| Ok((n.clone(), reg_id(isa, &n).ok_or_else(|| format!("unknown register `{n}`"))?, v.as_u64().unwrap_or(0))))
        .collect::<Result<_, String>>()?;
    st.borrow_mut().breaks = spec["breaks"].as_array().cloned().unwrap_or_default().iter().filter_map(|a| a.as_u64()).collect();
    let sp_id: i32 = match isa {
        Isa::X86_64 => RegisterX86::RSP.into(),
        Isa::Aarch64 => RegisterARM64::SP.into(),
    };

    // Every instruction: undecodable marker, code range, frozen registers, ring, breakpoints.
    {
        let st = st.clone();
        uc.add_code_hook(0, u64::MAX, move |uc, addr, size| {
            let mut s = st.borrow_mut();
            if s.stop.is_some() {
                return;
            }
            // Unicorn reports an undecodable instruction with this size marker.
            if size == 0xf1f1_f1f1 {
                s.set_stop(json!({ "kind": "undecodable", "pc": addr }));
                drop(s);
                let _ = uc.emu_stop();
                return;
            }
            if !code.iter().any(|(lo, hi)| addr >= *lo && addr + size as u64 <= *hi) {
                let from = s.last_pc();
                s.set_stop(json!({ "kind": "left_code", "from": from, "target": addr }));
                drop(s);
                let _ = uc.emu_stop();
                return;
            }
            for (name, id, v0) in &frozen {
                if uc.reg_read(*id).unwrap_or(*v0) != *v0 {
                    let pc = s.last_pc();
                    s.set_stop(json!({ "kind": "frozen", "name": name, "pc": pc }));
                    drop(s);
                    let _ = uc.emu_stop();
                    return;
                }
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
            s.visited.insert((addr, size));
            if s.ring.len() == RING {
                s.ring.pop_front();
            }
            s.ring.push_back((addr, size));
            if s.breaks.contains(&addr) {
                let sp = uc.reg_read(sp_id).unwrap_or(0);
                event(uc, &mut *s, json!({ "event": "break", "pc": addr, "sp": sp }));
            }
        })
        .map_err(ue)?;
    }
    // Data accesses outside the allowed ranges. A read that crosses a page is checked as the guest
    // issued it; Unicorn then performs it as two reads of the same size at the aligned addresses
    // around it and reports both here, though the guest reads none of their other bytes. Those two
    // reports are skipped.
    {
        let st = st.clone();
        let allowed = allowed.clone();
        let page = uc.ctl_get_page_size().map_err(ue)? as u64;
        let mut split: VecDeque<(u64, usize)> = VecDeque::new();
        uc.add_mem_hook(HookType::MEM_READ | HookType::MEM_WRITE, 0, u64::MAX, move |uc, t, addr, size, _v| {
            let write = matches!(t, MemType::WRITE);
            if !write {
                if split.front() == Some(&(addr, size)) {
                    split.pop_front();
                    return true;
                }
                split.clear();
                if size > 1 && addr / page != (addr + size as u64 - 1) / page {
                    let lo = addr & !(size as u64 - 1);
                    split.extend([(lo, size), (lo + size as u64, size)]);
                }
            }
            let mut s = st.borrow_mut();
            s.record_access(addr, size as u64, write);
            if !allowed_ok(&allowed, addr, size as u64, write) {
                let pc = uc.pc_read().unwrap_or(0);
                s.set_stop(json!({ "kind": "access", "write": write, "addr": addr, "size": size, "pc": pc }));
                let _ = uc.emu_stop();
            }
            true
        })
        .map_err(ue)?;
    }
    // Unmapped or protected accesses (the engine faults; record where).
    {
        let st = st.clone();
        uc.add_mem_hook(HookType::MEM_INVALID, 0, u64::MAX, move |uc, t, addr, size, _v| {
            let pc = uc.pc_read().unwrap_or(0);
            let mut s = st.borrow_mut();
            let v = match t {
                MemType::FETCH_UNMAPPED | MemType::FETCH_PROT => json!({ "kind": "left_code", "from": s.last_pc(), "target": addr }),
                _ => json!({ "kind": "fault", "write": matches!(t, MemType::WRITE_UNMAPPED | MemType::WRITE_PROT), "addr": addr, "size": size, "pc": pc }),
            };
            s.set_stop(v);
            false
        })
        .map_err(ue)?;
    }
    // Interrupts and exceptions (A64 `svc`, `brk`, undefined instructions, x86 `int`).
    {
        let st = st.clone();
        uc.add_intr_hook(move |uc, intno| {
            let mut s = st.borrow_mut();
            if s.stop.is_some() {
                let _ = uc.emu_stop();
                return;
            }
            let pc = s.last_pc().unwrap_or_else(|| uc.pc_read().unwrap_or(0));
            event(uc, &mut *s, json!({ "event": "interrupt", "intno": intno, "pc": pc }));
        })
        .map_err(ue)?;
    }
    if isa == Isa::X86_64 {
        for (kind, name) in [(InsnSysX86::SYSCALL, "syscall"), (InsnSysX86::SYSENTER, "sysenter")] {
            let st = st.clone();
            uc.add_insn_sys_hook(kind, 0, u64::MAX, move |uc| {
                let mut s = st.borrow_mut();
                if s.stop.is_some() {
                    return;
                }
                let pc = s.last_pc().unwrap_or(0);
                event(uc, &mut *s, json!({ "event": "syscall", "insn": name, "pc": pc }));
            })
            .map_err(ue)?;
        }
    }

    let started = std::time::Instant::now();
    let res = uc.emu_start(u(spec, "entry")?, u(spec, "until")?, u(spec, "timeout_ms")? * 1000, u(spec, "insn_limit")? as usize);
    let elapsed = started.elapsed().as_millis() as u64;
    let pc = uc.pc_read().unwrap_or(0);
    let sp = uc.reg_read(sp_id).unwrap_or(0);
    let mut s = st.borrow_mut();
    let mut visited: Vec<(u64, u32)> = s.visited.iter().copied().collect();
    visited.sort_unstable();
    let mut end = json!({
        "event": "end",
        "stop": s.stop,
        "error": res.err().map(|e| format!("{e:?}")),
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
    serve(&mut uc, &mut s, false);
    Ok(())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("mukoz-emu {} ({PROTOCOL}; {ENGINE})", env!("CARGO_PKG_VERSION"));
        return;
    }
    let mut io = Io { input: std::io::stdin().lock(), out: std::io::stdout().lock() };
    loop {
        let m = io.recv();
        match m["op"].as_str().unwrap_or("") {
            "hello" => io.send(&json!({ "protocol": PROTOCOL, "program": env!("CARGO_PKG_NAME"), "engine": ENGINE, "version": env!("CARGO_PKG_VERSION") })),
            "run" => io = run(io, &m),
            "quit" => return,
            other => io.send(&json!({ "error": format!("unknown op `{other}`") })),
        }
    }
}
