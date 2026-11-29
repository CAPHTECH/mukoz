// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mukoz-emu/1 protocol end to end: handshake, one run with a breakpoint event, reads after
//! the run, and an access outside the allowed ranges.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

struct P {
    tx: std::process::ChildStdin,
    rx: BufReader<std::process::ChildStdout>,
}

impl P {
    fn send(&mut self, v: Value) {
        writeln!(self.tx, "{v}").unwrap();
    }
    fn recv(&mut self) -> Value {
        let mut l = String::new();
        self.rx.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap()
    }
}

fn start() -> P {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mukoz-emu-icicle")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    P { tx: c.stdin.take().unwrap(), rx: BufReader::new(c.stdout.take().unwrap()) }
}

/// lea rax, [rdi+rsi]; mov [rdi], al; ret — at 0x100000, stack below 0x7fff0000.
fn run_spec(store_to: u64) -> Value {
    let sentinel = 0x0dea_d000u64;
    json!({
        "op": "run", "isa": "x86_64",
        "map": [{ "addr": 0x100000, "size": 0x1000, "perm": "rwx" }, { "addr": 0x7ffe0000u64, "size": 0x10000, "perm": "rw" }],
        "write": [{ "addr": 0x100000, "hex": "488d04378807c3" }, { "addr": 0x7ffeff00u64, "hex": hex(&sentinel.to_le_bytes()) }],
        "regs": [["rsp", 0x7ffeff00u64], ["rdi", store_to], ["rsi", 2]],
        "entry": 0x100000, "until": sentinel, "insn_limit": 100, "timeout_ms": 1000,
        "allowed": [[0x100000, 0x101000, 1, 0], [0x7ffe0000u64, 0x7ffeff08u64, 1, 1], [0x7ffe8000u64, 0x7ffe8010u64, 1, 1]],
        "code": [[0x100000, 0x100007]],
        "breaks": [0x100004]
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn hello_run_break_and_reads() {
    let mut p = start();
    p.send(json!({ "op": "hello" }));
    assert_eq!(p.recv()["protocol"], "mukoz-emu/1");
    p.send(run_spec(0x7ffe8000));
    let ev = p.recv();
    assert_eq!(ev["event"], "break");
    assert_eq!(ev["pc"], 0x100004);
    p.send(json!({ "op": "reg_read", "names": ["rax"] }));
    assert_eq!(p.recv()["regs"]["rax"], 0x7ffe8002u64);
    p.send(json!({ "op": "continue" }));
    let end = p.recv();
    assert_eq!(end["event"], "end", "{end}");
    assert!(end["stop"].is_null() && end["error"].is_null(), "{end}");
    assert_eq!(end["pc"], 0x0dea_d000u64);
    assert_eq!(end["count"], 3);
    p.send(json!({ "op": "mem_read", "addr": 0x7ffe8000u64, "len": 1 }));
    assert_eq!(p.recv()["hex"], "02");
    p.send(json!({ "op": "done" }));
    assert_eq!(p.recv()["ok"], true);
}

#[test]
fn an_access_outside_the_allowed_ranges_stops_the_run() {
    let mut p = start();
    p.send(run_spec(0x7ffeff10)); // mapped (stack page) but above the allowed stack range
    assert_eq!(p.recv()["event"], "break");
    p.send(json!({ "op": "continue" }));
    let end = p.recv();
    assert_eq!(end["stop"]["kind"], "access", "{end}");
    assert_eq!(end["stop"]["write"], true);
    assert_eq!(end["stop"]["addr"], 0x7ffeff10u64);
    p.send(json!({ "op": "done" }));
    assert_eq!(p.recv()["ok"], true);
}

/// Run `code` (x86-64) at 0x100000 with a small stack; returns the end event after answering
/// every event with `answer`.
fn run_x86(p: &mut P, code: &str, regs: Value, insn_limit: u64, mut answer: impl FnMut(&mut P, &Value) -> &'static str) -> Value {
    let sentinel = 0x0dea_d000u64;
    let mut r = vec![json!(["rsp", 0x7ffeff00u64])];
    r.extend(regs.as_array().cloned().unwrap_or_default());
    p.send(json!({
        "op": "run", "isa": "x86_64",
        "map": [{ "addr": 0x100000, "size": 0x1000, "perm": "rwx" }, { "addr": 0x7ffe0000u64, "size": 0x10000, "perm": "rw" }],
        "write": [{ "addr": 0x100000, "hex": code }, { "addr": 0x7ffeff00u64, "hex": hex(&sentinel.to_le_bytes()) }],
        "regs": r,
        "entry": 0x100000, "until": sentinel, "insn_limit": insn_limit, "timeout_ms": 1000,
        "allowed": [[0x100000, 0x101000, 1, 0], [0x7ffe0000u64, 0x7fff0000u64, 1, 1]],
        "code": [[0x100000, 0x101000]],
        "breaks": [0x100000]
    }));
    loop {
        let ev = p.recv();
        if ev["event"] == "end" || ev["event"] == "setup_error" {
            return ev;
        }
        let op = answer(p, &ev);
        p.send(json!({ "op": op }));
    }
}

#[test]
fn a_system_call_resumes_after_the_instruction() {
    let mut p = start();
    // mov eax, 60; syscall; mov eax, 7; ret
    let mut seen = Vec::new();
    let end = run_x86(&mut p, "b83c0000000f05b807000000c3", json!([]), 100, |p, ev| {
        seen.push(ev["event"].as_str().unwrap().to_string());
        if ev["event"] == "syscall" {
            assert_eq!(ev["insn"], "syscall");
            assert_eq!(ev["pc"], 0x100005);
            p.send(json!({ "op": "reg_read", "names": ["rax"] }));
            assert_eq!(p.recv()["regs"]["rax"], 60);
        }
        "continue"
    });
    assert_eq!(seen, ["break", "syscall"]);
    assert!(end["stop"].is_null() && end["error"].is_null(), "{end}");
    assert_eq!(end["pc"], 0x0dea_d000u64);
    assert_eq!(end["count"], 4);
    p.send(json!({ "op": "reg_read", "names": ["rax"] }));
    assert_eq!(p.recv()["regs"]["rax"], 7);
    p.send(json!({ "op": "done" }));
    p.recv();
}

#[test]
fn the_budget_ends_a_loop_and_rflags_round_trips() {
    let mut p = start();
    // std; jmp $ (DF set, then an endless loop)
    let end = run_x86(&mut p, "fdebfe", json!([["rflags", 0x202]]), 50, |_, _| "continue");
    assert!(end["stop"].is_null() && end["error"].is_null(), "{end}");
    assert_eq!(end["count"], 50);
    p.send(json!({ "op": "reg_read", "names": ["rflags"] }));
    assert_eq!(p.recv()["regs"]["rflags"], 0x602);
    p.send(json!({ "op": "done" }));
    p.recv();
}

#[test]
fn a_client_jump_during_a_break_is_followed() {
    let mut p = start();
    // mov eax, 1; ret; (0x100006:) mov eax, 2; ret — the client jumps to 0x100006 at the break.
    let end = run_x86(&mut p, "b801000000c3b802000000c3", json!([]), 100, |p, _| {
        p.send(json!({ "op": "reg_write", "regs": { "rip": 0x100006 } }));
        p.recv();
        "continue"
    });
    assert!(end["stop"].is_null() && end["error"].is_null(), "{end}");
    p.send(json!({ "op": "reg_read", "names": ["rax"] }));
    assert_eq!(p.recv()["regs"]["rax"], 2);
    p.send(json!({ "op": "done" }));
    p.recv();
}

/// AArch64 words for the AMX tests.
fn a64(words: &[u32]) -> String {
    words.iter().map(|w| hex(&w.to_le_bytes())).collect()
}

/// `mov x<rd>, #v` (movz + movk).
fn mov64(rd: u32, v: u64) -> Vec<u32> {
    let mut out = vec![0xd280_0000 | ((v & 0xffff) as u32) << 5 | rd];
    for hw in 1..4 {
        let h = (v >> (16 * hw)) & 0xffff;
        if h != 0 {
            out.push(0xf280_0000 | hw << 21 | (h as u32) << 5 | rd);
        }
    }
    out
}

/// AMX `op` with its operand in x2 = `v`.
fn amx(op: u32, v: u64) -> Vec<u32> {
    let mut out = mov64(2, v);
    out.push(0x0020_1000 | op << 5 | 2);
    out
}

const AMX_SET: u32 = 0x0020_1220;
const AMX_CLR: u32 = 0x0020_1221;
const A64_RET: u32 = 0xd65f_03c0;
const AMX_IN: u64 = 0x200000;
const AMX_OUT: u64 = 0x201000;

/// Run `words` (AArch64) at 0x100000: data at AMX_IN (1 KiB, read-only), AMX_OUT (256 bytes,
/// read-write); `amx` is the run request's field (absent if None). Every event is answered with
/// `stop` and collected. Returns (events, end, AMX_OUT bytes).
fn run_a64(p: &mut P, words: &[u32], amx: Option<Value>, input: &[u8]) -> (Vec<Value>, Value, String) {
    let sentinel = 0x0dea_d000u64;
    let mut req = json!({
        "op": "run", "isa": "aarch64",
        "map": [{ "addr": 0x100000, "size": 0x1000, "perm": "rwx" }, { "addr": AMX_IN, "size": 0x2000, "perm": "rw" }, { "addr": 0x7ffe0000u64, "size": 0x10000, "perm": "rw" }],
        "write": [{ "addr": 0x100000, "hex": a64(words) }, { "addr": AMX_IN, "hex": hex(input) }],
        "regs": [["sp", 0x7ffeff00u64], ["x30", sentinel]],
        "entry": 0x100000, "until": sentinel, "insn_limit": 10000, "timeout_ms": 1000,
        "allowed": [[0x100000, 0x101000, 1, 0], [AMX_IN, AMX_IN + 0x400, 1, 0], [AMX_OUT, AMX_OUT + 0x100, 1, 1]],
        "code": [[0x100000, 0x101000]],
        "breaks": []
    });
    if let Some(a) = amx {
        req["amx"] = a;
    }
    p.send(req);
    let mut evs = Vec::new();
    loop {
        let ev = p.recv();
        if ev["event"] == "end" {
            p.send(json!({ "op": "mem_read", "addr": AMX_OUT, "len": 0x100 }));
            let out = p.recv()["hex"].as_str().unwrap().to_string();
            p.send(json!({ "op": "done" }));
            p.recv();
            return (evs, ev, out);
        }
        assert_ne!(ev["event"], "setup_error", "{ev}");
        evs.push(ev);
        p.send(json!({ "op": "stop" }));
    }
}

/// set; ldx X0 <- [AMX_IN]; stx X0 -> [AMX_OUT]; clr; ret
fn amx_copy() -> Vec<u32> {
    [vec![AMX_SET], amx(0, AMX_IN), amx(2, AMX_OUT), vec![AMX_CLR, A64_RET]].concat()
}

#[test]
fn amx_words_are_undefined_without_the_opt_in() {
    let mut p = start();
    let input: Vec<u8> = (0..64).collect();
    for amx in [None, Some(json!(false))] {
        let (evs, end, _) = run_a64(&mut p, &amx_copy(), amx, &input);
        assert_eq!(evs, [json!({ "event": "interrupt", "intno": 1, "pc": 0x100000 })], "{end}");
        assert_eq!(end["count"], 0, "{end}");
        assert_eq!(end["visited"], json!([]));
    }
}

#[test]
fn amx_loads_and_stores_with_the_opt_in() {
    let mut p = start();
    let input: Vec<u8> = (0..64).map(|i| i * 3 + 1).collect();
    let words = amx_copy();
    let (evs, end, out) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert!(evs.is_empty() && end["stop"].is_null() && end["error"].is_null(), "{evs:?} {end}");
    assert_eq!(end["pc"], 0x0dea_d000u64);
    assert_eq!(&out[..128], hex(&input));
    // Every AMX word is counted and recorded like any other instruction.
    assert_eq!(end["count"], words.len());
    let all: Vec<Value> = (0..words.len() as u64).map(|i| json!([0x100000 + 4 * i, 4])).collect();
    assert_eq!(end["visited"], json!(all));
    assert_eq!(end["ring"], json!(all));
}

#[test]
fn amx_mac16_matches_the_hardware() {
    // X and Y pools from fixed patterns; mac16 with X offset 37, Y offset 500 (wrapping), Z row 3,
    // then X offset 1, Y offset 2, Z row 0; store Z rows 1, 3, 0, 2. `expect` was recorded on an
    // Apple M4 Max running the same AMX sequence.
    let mut p = start();
    let input: Vec<u8> = (0..512u32).map(|k| (k * 7 + 3) as u8).chain((0..512u32).map(|k| (k * 13 + 5) as u8)).collect();
    let mut words = vec![AMX_SET];
    for i in 0..8u64 {
        words.extend(amx(0, (AMX_IN + 64 * i) | i << 56));
        words.extend(amx(1, (AMX_IN + 512 + 64 * i) | i << 56));
    }
    words.extend(amx(14, 3 << 20 | 37 << 10 | 500));
    words.extend(amx(14, 1 << 10 | 2));
    for (k, row) in [1u64, 3, 0, 2].iter().enumerate() {
        words.extend(amx(5, (AMX_OUT + 64 * k as u64) | row << 56));
    }
    words.extend([AMX_CLR, A64_RET]);
    let (evs, end, out) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert!(evs.is_empty() && end["stop"].is_null() && end["error"].is_null(), "{evs:?} {end}");
    let expect = "761b3453f28ab0c26efa2c32ea69a8a166d92411e248a0805eb81cf0da27985f569714cfd29d90d54e0d0c45ca7c88b446ec0424c25b80933ecbfc02ba3a7872120a3c1b662c903dba4ee45f0e71388262938ca4b6b5e0c60ad834e95efa880bb21cdc2d06bc30cd5ade84efae00d81102232c3456458056aa67d478fe89289b36c8e8e39aff4c1bfe36b052626e148ac6a578c12adddcf88e144030f24ba4675683089fba9b6cb71ed3d0ee820a3426e641985d4a79fc94aeb060cc12e8c4033a87587c76719466b25bd050ee450c3b2a304825661a840fa204c0f9deeefce31ad938ce568a747f9274b069ce5eec530a49283e46336428821da012be07dcfc";
    assert_eq!(out, expect);
}

#[test]
fn amx_traps_like_the_hardware_and_checks_memory_operands() {
    let mut p = start();
    let input = [0u8; 64];
    let trap = |pc: u64| vec![json!({ "event": "interrupt", "intno": 1, "pc": pc })];
    // An op while AMX is off, a second set, clr while off, op 17 with operand 2, and operand bits
    // this subset does not implement (the "pair" bit 62 on stz, whose second row wraps differently
    // on the hardware; fma32 and fma16 vector mode, bit 63): the undefined-instruction event.
    let ldx = amx(0, AMX_IN);
    let ldx_at = 0x100000 + 4 * (ldx.len() as u64 - 1);
    let stz_pair = amx(5, AMX_OUT | 1 << 62);
    let fma32_vector = amx(12, 1 << 63);
    let fma16_vector = amx(15, 1 << 63);
    for (words, pc) in [
        ([ldx.clone(), vec![A64_RET]].concat(), ldx_at),
        (vec![AMX_SET, AMX_SET, A64_RET], 0x100004),
        (vec![AMX_CLR, A64_RET], 0x100000),
        (vec![0x0020_1222, A64_RET], 0x100000),
        ([vec![AMX_SET], stz_pair.clone(), vec![A64_RET]].concat(), 0x100000 + 4 * stz_pair.len() as u64),
        ([vec![AMX_SET], fma32_vector.clone(), vec![A64_RET]].concat(), 0x100000 + 4 * fma32_vector.len() as u64),
        ([vec![AMX_SET], fma16_vector.clone(), vec![A64_RET]].concat(), 0x100000 + 4 * fma16_vector.len() as u64),
    ] {
        let (evs, end, _) = run_a64(&mut p, &words, Some(json!(true)), &input);
        assert_eq!(evs, trap(pc), "{end}");
    }
    // A memory operand outside `allowed`: the same access stop as any other load or store.
    let words = [vec![AMX_SET], amx(0, AMX_IN + 0x3f0), vec![AMX_CLR, A64_RET]].concat();
    let (evs, end, _) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert!(evs.is_empty(), "{evs:?}");
    let at = 0x100000 + 4 * (words.len() as u64 - 3);
    assert_eq!(end["stop"], json!({ "kind": "access", "write": false, "addr": AMX_IN + 0x3f0, "size": 64, "pc": at }));
    let words = [vec![AMX_SET], amx(2, AMX_IN), vec![AMX_CLR, A64_RET]].concat(); // stx into read-only data
    let (_, end, _) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert_eq!(end["stop"]["kind"], "access", "{end}");
    assert_eq!(end["stop"]["write"], true);
}

#[test]
fn amx_fma32_and_pair_loads_match_the_hardware() {
    // X0..X7 and Y1..Y7, Y0 from four 128-byte pair loads each (the last Y pair wraps to Y0), then
    // fma32 with X offset 37, Y offset 500 (wrapping), Z row 3; skip-Z with X offset 64, Y offset 4,
    // Z row 1; and Z row 0x3f (rows 3 + 4j, the high bits are ignored). Stores Z rows 3, 7, 1, 63.
    // The f32 lanes are arbitrary bit patterns (NaN, Inf, subnormals). `expect` was recorded on an
    // Apple M4 Max running the same AMX sequence (exp6/probes/amx_fma32_probe.c records the method).
    let mut p = start();
    let input: Vec<u8> = (0..256u32).flat_map(|k| (k.wrapping_mul(2654435761) ^ k << 23).to_le_bytes()).collect();
    let mut words = vec![AMX_SET];
    for i in 0..4u64 {
        words.extend(amx(0, (AMX_IN + 128 * i) | (2 * i) << 56 | 1 << 62));
    }
    for i in 0..4u64 {
        words.extend(amx(1, (AMX_IN + 512 + 128 * i) | (2 * i + 1) << 56 | 1 << 62));
    }
    words.extend(amx(12, 3 << 20 | 37 << 10 | 500));
    words.extend(amx(12, 1 << 20 | 1 << 27 | 64 << 10 | 4));
    words.extend(amx(12, 0x3f << 20));
    for (k, row) in [3u64, 7, 1, 63].iter().enumerate() {
        words.extend(amx(5, (AMX_OUT + 64 * k as u64) | row << 56));
    }
    words.extend([AMX_CLR, A64_RET]);
    let (evs, end, out) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert!(evs.is_empty() && end["stop"].is_null() && end["error"].is_null(), "{evs:?} {end}");
    let expect = "344fefba0a773a8b24d8f229200ecbcd67846167f7500930aa30d0a2d47b863ceedc3ee23e0000804f8d1da54bea65b675351c591195fdb7b8e18a8cd242432f000080ff4ec144bc4f10e86d000080ffcd9723cf0000807f39dd5f31765507e30000807f84752d440f11d3f50f6076a6dbf70958000080ff7acf59b9acabf96afa79b33600000000000000801619e5029cc29aa1b9614c3b00000000fe9cb6883e0b82240000c07f0000008000000000c0a7528bf189112e0000000000000080ebb9a96bdc310b461048b5e40000807f000080ff53c7c2e093699b5d40c848f70000807f8990b8324d75dd554aa12b71000080ff5dd9b36830594f47ccc211ea";
    assert_eq!(out, expect);
}

#[test]
fn amx_fma16_both_z_modes_match_the_hardware() {
    // The fma32 test's input and pair loads, then fma16 with f32 Z (bit 62; X offset 130, Y offset 300, the
    // Z row operand 0x15 is ignored) and Z row 5 stored; then f16 Z accumulating into rows 2j + 1 (X offset
    // 37, Y offset 501, wrapping) and f16 Z skip-Z into rows 2j (Z row 0x3e, X offset 64, Y offset 4); Z rows
    // 3, 6, 63 stored. The f16 lanes are arbitrary bit patterns. `expect` was recorded on an Apple M4 Max
    // running the same AMX sequence (exp7_amx16/probes/amx_fma16_protocol_vector.c).
    let mut p = start();
    let input: Vec<u8> = (0..256u32).flat_map(|k| (k.wrapping_mul(2654435761) ^ k << 23).to_le_bytes()).collect();
    let mut words = vec![AMX_SET];
    for i in 0..4u64 {
        words.extend(amx(0, (AMX_IN + 128 * i) | (2 * i) << 56 | 1 << 62));
    }
    for i in 0..4u64 {
        words.extend(amx(1, (AMX_IN + 512 + 128 * i) | (2 * i + 1) << 56 | 1 << 62));
    }
    words.extend(amx(15, 1 << 62 | 130 << 10 | 300 | 0x15 << 20));
    words.extend(amx(5, AMX_OUT | 5 << 56));
    words.extend(amx(15, 1 << 20 | 37 << 10 | 501));
    words.extend(amx(15, 0x3e << 20 | 1 << 27 | 64 << 10 | 4));
    for (k, row) in [3u64, 6, 63].iter().enumerate() {
        words.extend(amx(5, (AMX_OUT + 64 * (k as u64 + 1)) | row << 56));
    }
    words.extend([AMX_CLR, A64_RET]);
    let (evs, end, out) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert!(evs.is_empty() && end["stop"].is_null() && end["error"].is_null(), "{evs:?} {end}");
    let expect = "f01a3bc2e0d78341d054acc08023ea3fb08e1dbf40974c3e90c88ebd000baf3c0000c07f607f28cba078624a40b999c960ecc44820f30ac810703347005a78c65478d54229a69abff734c33ed051007ea5cf383df0fa28bd4c7ba73bcf50cbbaae82007ed13845499cd280c86f50b447007ee6c6007eda46eb7952c5c6a79044ce48007c78c20d37623cb1c4a1b52e65f92c00fc007c007c00fc4841007c75eb00fc007c007c007e00fc4dca007c515000fc88eddf76007c96f07b33086ae8d400fc007cd7dce64c007c00fc194c007e00fc5b60b1ba00fcef7117c100fc417416e1007e007cbcd45750007c007ea84474e3fee86976007c00fca54853e500fc";
    assert_eq!(out, expect);
}

#[test]
fn amx_pair_loads_check_all_128_bytes_and_returning_enabled_is_a_stop() {
    let mut p = start();
    let input = [0u8; 64];
    // AMX_IN is readable for 0x400 bytes: a pair load at +0x380 fits, at +0x388 its last 8 bytes do not.
    let ok = [vec![AMX_SET], amx(1, (AMX_IN + 0x380) | 7 << 56 | 1 << 62), vec![AMX_CLR, A64_RET]].concat();
    let (evs, end, _) = run_a64(&mut p, &ok, Some(json!(true)), &input);
    assert!(evs.is_empty() && end["stop"].is_null(), "{evs:?} {end}");
    let words = [vec![AMX_SET], amx(1, (AMX_IN + 0x388) | 1 << 62), vec![AMX_CLR, A64_RET]].concat();
    let (_, end, _) = run_a64(&mut p, &words, Some(json!(true)), &input);
    let at = 0x100000 + 4 * (words.len() as u64 - 3);
    assert_eq!(end["stop"], json!({ "kind": "access", "write": false, "addr": AMX_IN + 0x388, "size": 128, "pc": at }));
    // Returning with AMX still on: a `frozen` stop naming `amx`, at the last instruction (ret).
    let words = [vec![AMX_SET], amx(0, AMX_IN), vec![A64_RET]].concat();
    let (evs, end, _) = run_a64(&mut p, &words, Some(json!(true)), &input);
    assert!(evs.is_empty(), "{evs:?}");
    assert_eq!(end["stop"], json!({ "kind": "frozen", "name": "amx", "pc": 0x100000 + 4 * (words.len() as u64 - 1) }));
}

#[test]
fn amx_needs_a_boolean_and_aarch64() {
    let mut p = start();
    for (isa, amx) in [("aarch64", json!(1)), ("x86_64", json!(true))] {
        p.send(json!({ "op": "run", "isa": isa, "amx": amx, "entry": 0, "until": 0, "insn_limit": 1, "timeout_ms": 1 }));
        assert_eq!(p.recv()["event"], "setup_error");
    }
}

#[test]
fn an_undecodable_instruction_and_leaving_the_code_stop_the_run() {
    let mut p = start();
    let end = run_x86(&mut p, "0f0b", json!([]), 100, |_, _| "continue"); // ud2
    assert_eq!(end["stop"]["kind"], "undecodable", "{end}");
    p.send(json!({ "op": "done" }));
    p.recv();
    // mov rax, 0x7ffe0000; jmp rax (into the stack page, which is not executable)
    let end = run_x86(&mut p, "48c7c00000fe7fffe0", json!([]), 100, |_, _| "continue");
    assert_eq!(end["stop"]["kind"], "left_code", "{end}");
    assert_eq!(end["stop"]["target"], 0x7ffe0000u64);
    p.send(json!({ "op": "done" }));
    p.recv();
}

/// `d<n>` and `q<n>_hi` set the low and high 64 bits of v<n> (n = 0..31), in either order.
#[test]
fn vector_registers_are_written_as_low_and_high_halves() {
    let mut p = start();
    let sentinel = 0x0dea_d000u64;
    // str q0, [x0]; str q31, [x0, #16]; ret
    let words = [0x3D80_0000u32, 0x3D80_041F, A64_RET];
    p.send(json!({
        "op": "run", "isa": "aarch64",
        "map": [{ "addr": 0x100000, "size": 0x1000, "perm": "rwx" }, { "addr": AMX_IN, "size": 0x2000, "perm": "rw" }, { "addr": 0x7ffe0000u64, "size": 0x10000, "perm": "rw" }],
        "write": [{ "addr": 0x100000, "hex": a64(&words) }],
        "regs": [["sp", 0x7ffeff00u64], ["x30", sentinel], ["x0", AMX_OUT], ["q0_hi", 0x1122_3344_5566_7788u64], ["d0", 0x99aa_bbcc_ddee_ff01u64], ["d31", 3], ["q31_hi", 4]],
        "entry": 0x100000, "until": sentinel, "insn_limit": 100, "timeout_ms": 1000,
        "allowed": [[0x100000, 0x101000, 1, 0], [AMX_OUT, AMX_OUT + 0x100, 1, 1]],
        "code": [[0x100000, 0x101000]],
        "breaks": []
    }));
    let end = p.recv();
    assert!(end["event"] == "end" && end["stop"].is_null(), "{end}");
    p.send(json!({ "op": "mem_read", "addr": AMX_OUT, "len": 32 }));
    let out = p.recv()["hex"].as_str().unwrap().to_string();
    let want: Vec<u8> = [0x99aa_bbcc_ddee_ff01u64, 0x1122_3344_5566_7788, 3, 4].iter().flat_map(|v| v.to_le_bytes()).collect();
    assert_eq!(out, hex(&want));
    p.send(json!({ "op": "done" }));
    p.recv();
}
