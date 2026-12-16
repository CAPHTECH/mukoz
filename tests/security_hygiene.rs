//! Integration tests for `[security]` binary hygiene verification:
//! - `security.trace_oblivious` (control-flow and memory-access independence)
//! - `security.stack_secret_free` (secret-independence of stack residue below entry SP)
//! - `security.stack_zeroed` (strict zeroing of all stack bytes written below entry SP)

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn mukoz() -> &'static str {
    env!("CARGO_BIN_EXE_mukoz")
}

fn tempdir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!("mukoz-sec-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, body).unwrap();
    p
}

fn run_mukoz(args: &[&str], dir: &Path) -> (i32, Value) {
    let out = Command::new(mukoz()).args(args).current_dir(dir).output().expect("run mukoz");
    let code = out.status.code().unwrap_or(-1);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!("bad json: {e}\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    });
    (code, v)
}

fn check(suite: &Path, artifact: Option<&Path>, store: &Path, dir: &Path) -> Value {
    let mut args = vec!["check", suite.to_str().unwrap(), "--store", store.to_str().unwrap()];
    if let Some(a) = artifact {
        args.extend(["--artifact", a.to_str().unwrap()]);
    }
    let (_, v) = run_mukoz(&args, dir);
    assert_eq!(v["ok"], true, "check failed: {v:#}");
    v
}

fn claim<'a>(v: &'a Value, prop: &str) -> &'a Value {
    v["data"]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["property"] == prop)
        .unwrap_or_else(|| panic!("missing claim `{prop}`: {v:#}"))
}

fn finding<'a>(v: &'a Value, prop: &str) -> &'a Value {
    v["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["property"] == prop)
        .unwrap_or_else(|| panic!("missing finding `{prop}`: {v:#}"))
}

fn compile_rust_obj(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs = write(dir, &format!("{name}.rs"), src);
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("rustc")
        .args(["--crate-type=lib", "--edition=2024", "-C", "opt-level=3", "-C", "panic=abort", "--emit=obj", "-o"])
        .arg(&obj)
        .arg(&rs)
        .output()
        .expect("run rustc");
    assert!(out.status.success(), "rustc failed: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn compile_c_obj(dir: &Path, name: &str, src: &str) -> PathBuf {
    let c = write(dir, &format!("{name}.c"), src);
    let obj = dir.join(format!("{name}.o"));
    // These standalone ELF routines have no libc to resolve Ubuntu GCC's __stack_chk_fail.
    let out = Command::new("gcc").args(["-O3", "-fno-stack-protector", "-c", "-o"]).arg(&obj).arg(&c).output().expect("run gcc");
    assert!(out.status.success(), "gcc failed: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

const RUST_KERNELS: &str = r#"#![no_std]
#![allow(unsafe_code)]

#[unsafe(no_mangle)]
pub extern "C" fn ct_copy_naive(cond: u64, dst: *mut u8, src: *const u8, len: usize) {
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let mask = 0u8.wrapping_sub((cond != 0) as u8);
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (s & mask) | (*d & !mask);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_copy_blackbox(cond: u64, dst: *mut u8, src: *const u8, len: usize) {
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let mask = core::hint::black_box(0u8.wrapping_sub((cond != 0) as u8));
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (s & mask) | (*d & !mask);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_copy_asm_barrier(cond: u64, dst: *mut u8, src: *const u8, len: usize) {
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let mut mask = 0u8.wrapping_sub((cond != 0) as u8);
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg_byte) mask, options(pure, nomem, nostack));
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (s & mask) | (*d & !mask);
    }
}

static HEX_LUT: [u8; 16] = *b"0123456789abcdef";

#[unsafe(no_mangle)]
pub extern "C" fn hex_encode_table(src: *const u8, dst: *mut u8, len: usize) {
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len * 2) };
    for (&b, out) in src.iter().zip(dst.chunks_exact_mut(2)) {
        out[0] = HEX_LUT[(b >> 4) as usize];
        out[1] = HEX_LUT[(b & 0x0f) as usize];
    }
}

#[inline(always)]
fn nibble_ct(n: u8) -> u8 {
    let gt9 = (9u8.wrapping_sub(n)) >> 7;
    let mut mask = 0u8.wrapping_sub(gt9);
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg_byte) mask, options(pure, nomem, nostack));
    }
    b'0'.wrapping_add(n).wrapping_add(39u8 & mask)
}

#[unsafe(no_mangle)]
pub extern "C" fn hex_encode_ct_clean(src: *const u8, dst: *mut u8, len: usize) {
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len * 2) };
    for (&b, out) in src.iter().zip(dst.chunks_exact_mut(2)) {
        out[0] = nibble_ct(b >> 4);
        out[1] = nibble_ct(b & 0x0f);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn memcmp_early_exit(a: *const u8, b: *const u8, len: usize) -> u8 {
    let sa = unsafe { core::slice::from_raw_parts(a, len) };
    let sb = unsafe { core::slice::from_raw_parts(b, len) };
    for (&x, &y) in sa.iter().zip(sb.iter()) {
        if x != y {
            return 0;
        }
    }
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn memcmp_ct(a: *const u8, b: *const u8, len: usize) -> u8 {
    let sa = unsafe { core::slice::from_raw_parts(a, len) };
    let sb = unsafe { core::slice::from_raw_parts(b, len) };
    let mut diff = 0u8;
    for (&x, &y) in sa.iter().zip(sb.iter()) {
        diff |= x ^ y;
    }
    (diff == 0) as u8
}

#[unsafe(no_mangle)]
pub extern "C" fn hash_local_naive_wipe(key: *const u8, msg: *const u8, len: usize) -> u64 {
    let key = unsafe { core::slice::from_raw_parts(key, 32) };
    let msg = unsafe { core::slice::from_raw_parts(msg, len) };
    let mut local = [0u8; 32];
    for (dst, &k) in local.iter_mut().zip(key.iter()) {
        *dst = k ^ 0x5c;
    }
    let mut acc = 0xcbf2_9ce4_8422_2325u64;
    for (i, &m) in msg.iter().enumerate() {
        acc ^= (m ^ local[i & 31]) as u64;
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    for b in local.iter_mut() {
        *b = 0;
    }
    acc
}

#[unsafe(no_mangle)]
pub extern "C" fn hash_local_volatile_wipe(key: *const u8, msg: *const u8, len: usize) -> u64 {
    let key = unsafe { core::slice::from_raw_parts(key, 32) };
    let msg = unsafe { core::slice::from_raw_parts(msg, len) };
    let mut local = [0u8; 32];
    for (dst, &k) in local.iter_mut().zip(key.iter()) {
        *dst = k ^ 0x5c;
    }
    let mut acc = 0xcbf2_9ce4_8422_2325u64;
    for (i, &m) in msg.iter().enumerate() {
        acc ^= (m ^ local[i & 31]) as u64;
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    for b in local.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    acc
}

#[unsafe(no_mangle)]
pub extern "C" fn public_push_rbx(pub_val: u64) -> u64 {
    let mut out: u64;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov rbx, {x}",
            "add rbx, 42",
            "mov {out}, rbx",
            "pop rbx",
            x = in(reg) pub_val,
            out = out(reg) out,
            options(nomem)
        );
    }
    out
}
"#;

const C_KERNELS: &str = r#"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

void ct_copy_c(uint64_t cond, uint8_t *dst, const uint8_t *src, size_t len) {
    uint8_t mask = (uint8_t)-(cond != 0);
    for (size_t i = 0; i < len; i++) {
        dst[i] = (src[i] & mask) | (dst[i] & (uint8_t)~mask);
    }
}

uint64_t hash_local_memset_c(const uint8_t *key, const uint8_t *msg, size_t len) {
    uint8_t local[32];
    for (size_t i = 0; i < 32; i++) local[i] = key[i] ^ 0x5c;
    uint64_t acc = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        acc ^= (uint64_t)(msg[i] ^ local[i & 31]);
        acc *= 0x100000001b3ULL;
    }
    memset(local, 0, sizeof(local));
    return acc;
}

uint64_t hash_local_volatile_c(const uint8_t *key, const uint8_t *msg, size_t len) {
    uint8_t local[32];
    for (size_t i = 0; i < 32; i++) local[i] = key[i] ^ 0x5c;
    uint64_t acc = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        acc ^= (uint64_t)(msg[i] ^ local[i & 31]);
        acc *= 0x100000001b3ULL;
    }
    volatile uint8_t *p = local;
    for (size_t i = 0; i < 32; i++) p[i] = 0;
    return acc;
}
"#;

fn ct_copy_binding(sym: &str) -> String {
    format!(
        r#"schema = "mukoz.binding/1"
id = "sec.ct_copy@{sym}"
contract = "sec.ct_copy"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "{sym}"

[arguments]
rdi = "input.cond"
rsi = "addr(dst)"
rdx = "addr(src)"
rcx = "len(input.src)"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[completion]
kind = "return_to_sentinel"
"#
    )
}

#[test]
fn ct_copy_catches_llvm_branch_and_blackbox_redzone_spill() {
    let dir = tempdir("ct_copy");
    let rust_o = compile_rust_obj(&dir, "rust_kernels", RUST_KERNELS);
    let c_o = compile_c_obj(&dir, "c_kernels", C_KERNELS);

    write(
        &dir,
        "contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.ct_copy"
boundary = "routine"
modifies = ["dst"]

[inputs]
cond = { type = "bv64", secret = true }
src = { type = "bytes", max_len = 32 }

[state]
dst = { type = "bytes", max_len = 32 }

[[requires]]
id = "same_len"
expr = "len(before.dst) == len(input.src)"

[[ensures]]
id = "copied_when_cond"
expr = "(input.cond == bv64(0)) or (after.dst == input.src)"

[[ensures]]
id = "preserved_when_not_cond"
expr = "(input.cond != bv64(0)) or (after.dst == before.dst)"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
"#,
    );

    let mk_suite = |sym: &str, art: &Path| {
        write(&dir, &format!("binding.{sym}.toml"), &ct_copy_binding(sym));
        write(
            &dir,
            &format!("suite.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.suite/1"
id = "sec.ct_copy.{sym}"
contract = "contract.toml"
binding = "binding.{sym}.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 64

[generate.vars.dst]
len = "len(input.src)"

[limits]
instructions_per_case = 10000
wall_ms_per_case = 1000
"#,
                art.display()
            ),
        )
    };

    // 1. Naive Rust: functional ensures pass, trace_oblivious rejects (LLVM hoisted cond != 0)
    let s_naive = mk_suite("ct_copy_naive", &rust_o);
    let v_naive = check(&s_naive, None, &dir.join("st_naive"), &dir);
    assert_eq!(v_naive["data"]["assessment"]["admission"], "REJECT");
    assert_eq!(claim(&v_naive, "sec.ct_copy/copied_when_cond")["evaluation"], "SATISFIED_IN_SCOPE");
    assert_eq!(claim(&v_naive, "sec.ct_copy/preserved_when_not_cond")["evaluation"], "SATISFIED_IN_SCOPE");
    assert_eq!(claim(&v_naive, "security.trace_oblivious")["evaluation"], "VIOLATED");
    let f_naive = finding(&v_naive, "security.trace_oblivious");
    assert_eq!(f_naive["reason"], "SECRET_DEPENDENT_CONTROL_FLOW");
    let cx_naive = f_naive["counterexample_id"].as_str().unwrap().to_string();

    // Verify show --disasm populates branch_insn.asm
    let (sh_code, sh_val) = run_mukoz(&["show", &cx_naive, "--disasm", "--store", dir.join("st_naive").to_str().unwrap()], &dir);
    assert_eq!(sh_code, 0);
    assert!(sh_val["data"]["detail"]["branch_insn"]["asm"].as_str().is_some_and(|s| !s.is_empty()), "expected disasm: {sh_val:#}");

    // 2. core::hint::black_box: trace_oblivious passes, stack_secret_free rejects (-1(%rsp) spill!)
    let s_bb = mk_suite("ct_copy_blackbox", &rust_o);
    let v_bb = check(&s_bb, None, &dir.join("st_bb"), &dir);
    assert_eq!(v_bb["data"]["assessment"]["admission"], "REJECT");
    assert_eq!(claim(&v_bb, "security.trace_oblivious")["evaluation"], "SATISFIED_IN_SCOPE");
    assert_eq!(claim(&v_bb, "security.stack_secret_free")["evaluation"], "VIOLATED");
    let f_bb = finding(&v_bb, "security.stack_secret_free");
    assert_eq!(f_bb["reason"], "SECRET_STACK_RESIDUE");
    assert_eq!(f_bb["detail"]["first_sp_offset"], -1);

    let (_, shrunk) = run_mukoz(&["shrink", f_bb["counterexample_id"].as_str().unwrap(),
        "--store", dir.join("st_bb").to_str().unwrap()], &dir);
    assert_eq!(shrunk["data"]["failure_predicate"], "SECRET_STACK_RESIDUE", "{shrunk:#}");
    let (_, replay) = run_mukoz(&["replay", shrunk["data"]["counterexample_id"].as_str().unwrap(),
        "--store", dir.join("st_bb").to_str().unwrap()], &dir);
    assert_eq!(replay["data"]["property_now"], "VIOLATED");

    // 3. Register-only asm! barrier (Rust) & C (gcc -O3): both ACCEPT_WITHIN_SCOPE
    let s_asm = mk_suite("ct_copy_asm_barrier", &rust_o);
    let v_asm = check(&s_asm, None, &dir.join("st_asm"), &dir);
    assert_eq!(v_asm["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v_asm:#}");

    let s_c = mk_suite("ct_copy_c", &c_o);
    let v_c = check(&s_c, None, &dir.join("st_c"), &dir);
    assert_eq!(v_c["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v_c:#}");
}

#[test]
fn hex_encode_catches_table_lookup_with_identical_pc_trace_and_memcmp_catches_early_exit() {
    let dir = tempdir("lut_memcmp");
    let rust_o = compile_rust_obj(&dir, "rust_kernels", RUST_KERNELS);

    // hex_encode
    write(
        &dir,
        "hex_contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.hex_encode"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 32, secret = true }

[state]
dst = { type = "bytes", max_len = 64 }

[[requires]]
id = "dst_double_src"
expr = "len(before.dst) == len(input.src) * bv64(2)"

[[ensures]]
id = "lower_hex_range"
expr = "forall i in bv64(0)..len(after.dst): (uge(after.dst[i], bv8(0x30)) and ule(after.dst[i], bv8(0x39))) or (uge(after.dst[i], bv8(0x61)) and ule(after.dst[i], bv8(0x66)))"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
"#,
    );
    for sym in ["hex_encode_table", "hex_encode_ct_clean"] {
        write(
            &dir,
            &format!("binding.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.binding/1"
id = "sec.hex_encode@{sym}"
contract = "sec.hex_encode"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "{sym}"

[arguments]
rdi = "addr(src)"
rsi = "addr(dst)"
rdx = "len(input.src)"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[completion]
kind = "return_to_sentinel"
"#
            ),
        );
        write(
            &dir,
            &format!("suite.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.suite/1"
id = "sec.hex_encode.{sym}"
contract = "hex_contract.toml"
binding = "binding.{sym}.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 64

[generate.vars.dst]
len = "len(input.src) * bv64(2)"

[limits]
instructions_per_case = 10000
wall_ms_per_case = 1000
"#,
                rust_o.display()
            ),
        );
    }

    let v_lut = check(&dir.join("suite.hex_encode_table.toml"), None, &dir.join("st_lut"), &dir);
    assert_eq!(v_lut["data"]["assessment"]["admission"], "REJECT");
    let f_lut = finding(&v_lut, "security.trace_oblivious");
    assert_eq!(f_lut["reason"], "SECRET_DEPENDENT_MEMORY_ACCESS");
    assert_eq!(f_lut["detail"]["instructions_a"], f_lut["detail"]["instructions_b"]);

    let v_ct = check(&dir.join("suite.hex_encode_ct_clean.toml"), None, &dir.join("st_hex_ct"), &dir);
    assert_eq!(v_ct["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v_ct:#}");

    // memcmp
    write(
        &dir,
        "memcmp_contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.memcmp"
boundary = "routine"

[inputs]
a = { type = "bytes", max_len = 32, secret = true }
b = { type = "bytes", max_len = 32, secret = true }

[results]
eq = "bv8"

[[requires]]
id = "same_len"
expr = "len(input.a) == len(input.b)"

[[ensures]]
id = "eq_spec"
expr = "(result.eq == bv8(1)) == (input.a == input.b)"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
"#,
    );
    for sym in ["memcmp_early_exit", "memcmp_ct"] {
        write(
            &dir,
            &format!("binding.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.binding/1"
id = "sec.memcmp@{sym}"
contract = "sec.memcmp"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "{sym}"

[arguments]
rdi = "addr(a)"
rsi = "addr(b)"
rdx = "len(input.a)"

[results]
eq = "rax"

[regions.a]
size = "len(input.a)"
init = "input.a"
access = "r"

[regions.b]
size = "len(input.b)"
init = "input.b"
access = "r"

[completion]
kind = "return_to_sentinel"
"#
            ),
        );
        write(
            &dir,
            &format!("suite.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.suite/1"
id = "sec.memcmp.{sym}"
contract = "memcmp_contract.toml"
binding = "binding.{sym}.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 64

[generate.vars.b]
len = "len(input.a)"

[limits]
instructions_per_case = 10000
wall_ms_per_case = 1000
"#,
                rust_o.display()
            ),
        );
    }

    let v_early = check(&dir.join("suite.memcmp_early_exit.toml"), None, &dir.join("st_early"), &dir);
    assert_eq!(v_early["data"]["assessment"]["admission"], "REJECT");
    assert_eq!(finding(&v_early, "security.trace_oblivious")["reason"], "SECRET_DEPENDENT_CONTROL_FLOW");

    let v_mct = check(&dir.join("suite.memcmp_ct.toml"), None, &dir.join("st_mct"), &dir);
    assert_eq!(v_mct["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v_mct:#}");
}

#[test]
fn cwe14_dse_stack_residue_and_push_rbx_non_interference() {
    let dir = tempdir("cwe14");
    let rust_o = compile_rust_obj(&dir, "rust_kernels", RUST_KERNELS);
    let c_o = compile_c_obj(&dir, "c_kernels", C_KERNELS);

    write(
        &dir,
        "hash_contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.hash_local"
boundary = "routine"

[inputs]
key = { type = "bytes", max_len = 32, secret = true }
msg = { type = "bytes", max_len = 32 }

[results]
tag = "bv64"

[[requires]]
id = "key32"
expr = "len(input.key) == bv64(32)"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
stack_zeroed = true
"#,
    );

    for (sym, art) in [
        ("hash_local_naive_wipe", &rust_o),
        ("hash_local_volatile_wipe", &rust_o),
        ("hash_local_memset_c", &c_o),
        ("hash_local_volatile_c", &c_o),
    ] {
        write(
            &dir,
            &format!("binding.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.binding/1"
id = "sec.hash_local@{sym}"
contract = "sec.hash_local"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "{sym}"

[arguments]
rdi = "addr(key)"
rsi = "addr(msg)"
rdx = "len(input.msg)"

[results]
tag = "rax"

[regions.key]
size = "len(input.key)"
init = "input.key"
access = "r"

[regions.msg]
size = "len(input.msg)"
init = "input.msg"
access = "r"

[completion]
kind = "return_to_sentinel"
"#
            ),
        );
        write(
            &dir,
            &format!("suite.{sym}.toml"),
            &format!(
                r#"schema = "mukoz.suite/1"
id = "sec.hash_local.{sym}"
contract = "hash_contract.toml"
binding = "binding.{sym}.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 32

[generate.vars.key]
len = "bv64(32)"

[limits]
instructions_per_case = 10000
wall_ms_per_case = 1000
"#,
                art.display()
            ),
        );
    }

    for bad in ["hash_local_naive_wipe", "hash_local_memset_c"] {
        let v = check(&dir.join(format!("suite.{bad}.toml")), None, &dir.join(format!("st_{bad}")), &dir);
        assert_eq!(v["data"]["assessment"]["admission"], "REJECT", "{bad}");
        assert_eq!(finding(&v, "security.stack_secret_free")["reason"], "SECRET_STACK_RESIDUE");
        assert_eq!(finding(&v, "security.stack_zeroed")["reason"], "STACK_RESIDUE_NONZERO");
    }
    for good in ["hash_local_volatile_wipe", "hash_local_volatile_c"] {
        let v = check(&dir.join(format!("suite.{good}.toml")), None, &dir.join(format!("st_{good}")), &dir);
        assert_eq!(v["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{good}: {v:#}");
    }

    // Callee-saved `push rbx` with public value: stack_secret_free accepts, stack_zeroed rejects
    for (tag, zeroed) in [("secret_free", false), ("strict_zeroed", true)] {
        write(
            &dir,
            &format!("push_{tag}_contract.toml"),
            &format!(
                r#"schema = "mukoz.contract/1"
id = "sec.push_rbx.{tag}"
boundary = "routine"

[inputs]
pub_val = "bv64"
unused_secret = {{ type = "bv64", secret = true }}

[results]
out = "bv64"

[[ensures]]
id = "plus42"
expr = "result.out == input.pub_val + bv64(42)"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
stack_zeroed = {zeroed}
"#
            ),
        );
        write(
            &dir,
            &format!("push_{tag}_binding.toml"),
            &format!(
                r#"schema = "mukoz.binding/1"
id = "sec.push_rbx.{tag}@x86_64"
contract = "sec.push_rbx.{tag}"
target = "x86_64/elf/sysv-x86_64/none"

[entry]
kind = "object_symbol"
symbol = "public_push_rbx"

[arguments]
rdi = "input.pub_val"

[results]
out = "rax"

[completion]
kind = "return_to_sentinel"
"#
            ),
        );
        write(
            &dir,
            &format!("push_{tag}_suite.toml"),
            &format!(
                r#"schema = "mukoz.suite/1"
id = "sec.push_rbx.{tag}.x86_64"
contract = "push_{tag}_contract.toml"
binding = "push_{tag}_binding.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 16

[limits]
instructions_per_case = 1000
wall_ms_per_case = 1000
"#,
                rust_o.display()
            ),
        );
    }

    let v_sf = check(&dir.join("push_secret_free_suite.toml"), None, &dir.join("st_push_sf"), &dir);
    assert_eq!(v_sf["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v_sf:#}");

    let v_sz = check(&dir.join("push_strict_zeroed_suite.toml"), None, &dir.join("st_push_sz"), &dir);
    assert_eq!(v_sz["data"]["assessment"]["admission"], "REJECT");
    let f_sz = finding(&v_sz, "security.stack_zeroed");
    assert_eq!(f_sz["reason"], "STACK_RESIDUE_NONZERO");
    assert!(f_sz["detail"]["first_sp_offset"].as_i64().is_some_and(|off| off < 0), "{f_sz:#}");
}

#[test]
fn cross_isa_aarch64_and_replay_and_validation() {
    let dir = tempdir("a64_replay");

    // AArch64 raw routines: cbz branch vs csel branchless
    let mut branch_bin = Vec::new();
    for w in [0xb400_0060u32, 0xaa01_03e0, 0xd65f_03c0, 0xaa02_03e0, 0xd65f_03c0] {
        branch_bin.extend_from_slice(&w.to_le_bytes());
    }
    let branch_path = dir.join("a64_branch.bin");
    std::fs::write(&branch_path, branch_bin).unwrap();

    let mut csel_bin = Vec::new();
    for w in [0xf100_001fu32, 0x9a82_1020, 0xd65f_03c0] {
        csel_bin.extend_from_slice(&w.to_le_bytes());
    }
    let csel_path = dir.join("a64_csel.bin");
    std::fs::write(&csel_path, csel_bin).unwrap();

    write(
        &dir,
        "a64_contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.a64_select"
boundary = "routine"

[inputs]
cond = { type = "bv64", secret = true }
a = "bv64"
b = "bv64"

[results]
out = "bv64"

[[ensures]]
id = "selected"
expr = "result.out == ite(input.cond != bv64(0), input.a, input.b)"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
"#,
    );
    write(
        &dir,
        "a64_binding.toml",
        r#"schema = "mukoz.binding/1"
id = "sec.a64_select@aarch64"
contract = "sec.a64_select"
target = "aarch64/raw/aapcs64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
x0 = "input.cond"
x1 = "input.a"
x2 = "input.b"

[results]
out = "x0"

[completion]
kind = "return_to_sentinel"
"#,
    );
    let suite_a64 = write(
        &dir,
        "a64_suite.toml",
        &format!(
            r#"schema = "mukoz.suite/1"
id = "sec.a64_select.aarch64"
contract = "a64_contract.toml"
binding = "a64_binding.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 32

[limits]
instructions_per_case = 100
wall_ms_per_case = 1000
"#,
            branch_path.display()
        ),
    );

    let st_a64 = dir.join("st_a64");
    let v_a64_bad = check(&suite_a64, None, &st_a64, &dir);
    assert_eq!(v_a64_bad["data"]["assessment"]["admission"], "REJECT");
    let cx_a64 = finding(&v_a64_bad, "security.trace_oblivious")["counterexample_id"].as_str().unwrap().to_string();

    // Replay against fixed csel binary
    let (rp_code, rp_val) = run_mukoz(&["replay", &cx_a64, "--artifact", csel_path.to_str().unwrap(), "--store", st_a64.to_str().unwrap()], &dir);
    assert_eq!(rp_code, 0, "{rp_val:#}");
    assert_eq!(rp_val["data"]["property_now"], "SATISFIED_IN_SCOPE", "{rp_val:#}");

    let v_a64_good = check(&suite_a64, Some(&csel_path), &dir.join("st_a64_ok"), &dir);
    assert_eq!(v_a64_good["data"]["assessment"]["admission"], "ACCEPT_WITHIN_SCOPE", "{v_a64_good:#}");

    // Equal-length buffers must not hide an independent branch on cond.
    let contract = std::fs::read_to_string(dir.join("a64_contract.toml")).unwrap();
    write(&dir, "multi.toml", &contract.replace("[inputs]", r#"[inputs]
x = { type = "bytes", max_len = 1, secret = true }
y = { type = "bytes", max_len = 1, secret = true }"#));
    let small = std::fs::read_to_string(&suite_a64).unwrap()
        .replace("a64_contract.toml", "multi.toml")
        .replace("boundary = \"product\"", "boundary = \"none\"")
        .replace("random_cases = 32", r#"random_cases = 8
[generate.vars.x]
len = "bv64(1)"
[generate.vars.y]
len = "bv64(1)""#);
    let multi = write(&dir, "multi_suite.toml", &small);
    let bad = check(&multi, None, &dir.join("multi_check"), &dir);
    assert_eq!(bad["data"]["assessment"]["admission"], "REJECT");
    assert!(bad["data"]["assessment"]["scope"]["security_pairs_evaluated"].as_u64().unwrap() >= 24);
    let store_path = dir.join("multi_compare");
    let store = store_path.to_str().unwrap();
    let suite = multi.to_str().unwrap();
    let (_, cmp) = run_mukoz(&["compare", suite, suite, "--ref-artifact", csel_path.to_str().unwrap(), "--store", store], &dir);
    assert_eq!(cmp["data"]["assessment"]["admission"], "REJECT", "{cmp:#}");
    assert_eq!(claim(&cmp, "reference/security.trace_oblivious")["evaluation"], "SATISFIED_IN_SCOPE");
    assert_eq!(claim(&cmp, "equivalence.outputs")["evaluation"], "SATISFIED_IN_SCOPE");
    let prop = "candidate/security.trace_oblivious";
    let leak = finding(&cmp, prop);
    assert_ne!(leak["inputs"]["input.cond"], leak["paired_inputs"]["input.cond"]);
    for key in ["input.a", "input.b", "input.x", "input.y"] {
        assert_eq!(leak["inputs"][key], leak["paired_inputs"][key]);
    }
    let cx = leak["counterexample_id"].as_str().unwrap();
    let (_, replay) = run_mukoz(&["replay", cx, "--store", store], &dir);
    assert_eq!(replay["data"]["property_now"], "VIOLATED");

    // Re-run only regressions, including a legacy record with the pair on its source item.
    let mut path = store_path.join("regressions");
    for _ in 0..3 {
        path = std::fs::read_dir(path).unwrap().next().unwrap().unwrap().path();
    }
    let files: Vec<_> = std::fs::read_dir(path).unwrap().map(|e| e.unwrap().path()).collect();
    assert!(files.len() >= 2);
    let mut expected = Vec::new();
    for (i, path) in files.iter().enumerate() {
        let mut record: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(record["paired_case"]["filler_seed"], record["filler_seed"]);
        expected.push((record["values"].clone(), record["paired_case"]["values"].clone(), record["filler_seed"].clone()));
        if i == 0 {
            record.as_object_mut().unwrap().remove("paired_case");
            use sha2::{Digest, Sha256};
            let old_key = format!("{:x}", Sha256::digest(serde_json::to_vec(&record["values"]).unwrap()));
            let legacy = path.with_file_name(format!("{}.json", &old_key[..16]));
            std::fs::rename(path, &legacy).unwrap();
            std::fs::write(legacy, record.to_string()).unwrap();
        }
    }
    let reg = write(&dir, "reg.toml", &small.replace("random_cases = 8", "random_cases = 0"));
    let rerun = check(&reg, None, &store_path, &dir);
    assert_eq!(rerun["data"]["assessment"]["scope"]["new_regression_cases"], 0);
    assert_eq!(claim(&rerun, "security.trace_oblivious")["cases_violated"], files.len());
    assert_eq!(rerun["data"]["assessment"]["scope"]["security_pairs_evaluated"], files.len());

    let replayed: Vec<_> = claim(&rerun, "security.trace_oblivious")["counterexamples"]
        .as_array().unwrap().iter().map(|id| {
            let file = store_path.join("items").join(format!("{}.json", id.as_str().unwrap()));
            let item: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
            (item["case"]["values"].clone(), item["paired_case"]["values"].clone(), item["case"]["filler_seed"].clone())
        }).collect();
    assert_eq!(expected.len(), replayed.len());
    assert!(expected.iter().all(|pair| replayed.contains(pair)));

    let no_regs = write(&dir, "no_reg.toml", &format!("{}\n[regressions]\ninclude = false", std::fs::read_to_string(&reg).unwrap()));
    let (_, reversed) = run_mukoz(&["compare", no_regs.to_str().unwrap(), reg.to_str().unwrap(),
        "--artifact", csel_path.to_str().unwrap(), "--store", store], &dir);
    assert_eq!(claim(&reversed, "reference/security.trace_oblivious")["cases_violated"], files.len());
    assert_eq!(claim(&reversed, prop)["evaluation"], "SATISFIED_IN_SCOPE");

    let (_, shrunk) = run_mukoz(&["shrink", cx, "--budget", "40", "--store", store], &dir);
    let result = &shrunk["data"];
    assert_eq!(result["property"], prop, "{shrunk:#}");
    assert_eq!(result["failure_predicate"], leak["reason"]);
    assert!(!result["steps"].as_array().unwrap().is_empty());
    assert!(result["executions"].as_u64().unwrap() <= 40);
    assert_eq!(result["inputs"]["input.a"], result["paired_inputs"]["input.a"]);
    assert_ne!(result["inputs"]["input.cond"], result["paired_inputs"]["input.cond"]);
    let (_, replay) = run_mukoz(&["replay", result["counterexample_id"].as_str().unwrap(), "--store", store], &dir);
    assert_eq!(replay["data"]["property_now"], "VIOLATED");

    // Also test replay on ELF .o (ct_copy naive vs asm barrier under same symbol `ct_copy`)
    let bad_o = compile_rust_obj(
        &dir,
        "ct_bad",
        r#"#![no_std]
#![allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ct_copy(cond: u64, dst: *mut u8, src: *const u8, len: usize) {
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let mask = 0u8.wrapping_sub((cond != 0) as u8);
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (s & mask) | (*d & !mask);
    }
}
"#,
    );
    let fixed_o = compile_rust_obj(
        &dir,
        "ct_fixed",
        r#"#![no_std]
#![allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ct_copy(cond: u64, dst: *mut u8, src: *const u8, len: usize) {
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    let mut mask = 0u8.wrapping_sub((cond != 0) as u8);
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg_byte) mask, options(pure, nomem, nostack));
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (s & mask) | (*d & !mask);
    }
}
"#,
    );
    write(
        &dir,
        "ct_contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.ct_copy_rp"
boundary = "routine"
modifies = ["dst"]

[inputs]
cond = { type = "bv64", secret = true }
src = { type = "bytes", max_len = 16 }

[state]
dst = { type = "bytes", max_len = 16 }

[[requires]]
id = "same_len"
expr = "len(before.dst) == len(input.src)"

[[ensures]]
id = "ok"
expr = "(input.cond == bv64(0)) or (after.dst == input.src)"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_secret_free = true
"#,
    );
    write(&dir, "ct_binding.toml", &ct_copy_binding("ct_copy").replace("sec.ct_copy", "sec.ct_copy_rp"));
    let ct_suite = write(
        &dir,
        "ct_suite.toml",
        &format!(
            r#"schema = "mukoz.suite/1"
id = "sec.ct_copy_rp"
contract = "ct_contract.toml"
binding = "ct_binding.toml"

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 32

[generate.vars.dst]
len = "len(input.src)"

[limits]
instructions_per_case = 10000
wall_ms_per_case = 1000
"#,
            bad_o.display()
        ),
    );
    let st_ct = dir.join("st_ct_rp");
    let v_ct_bad = check(&ct_suite, None, &st_ct, &dir);
    assert_eq!(v_ct_bad["data"]["assessment"]["admission"], "REJECT");
    let cx_ct = finding(&v_ct_bad, "security.trace_oblivious")["counterexample_id"].as_str().unwrap().to_string();
    let (rp2_code, rp2_val) = run_mukoz(&["replay", &cx_ct, "--artifact", fixed_o.to_str().unwrap(), "--store", st_ct.to_str().unwrap()], &dir);
    assert_eq!(rp2_code, 0, "{rp2_val:#}");
    assert_eq!(rp2_val["data"]["property_now"], "SATISFIED_IN_SCOPE", "{rp2_val:#}");

    // native-routine-only suite with [security] must HOLD (fail-closed)
    let x86_ret = dir.join("x86_ret.bin");
    std::fs::write(&x86_ret, [0x48, 0x89, 0xf8, 0xc3]).unwrap();
    write(
        &dir,
        "native_contract.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.native_hold"
boundary = "routine"

[inputs]
x = { type = "bv64", secret = true }

[results]
out = "bv64"

[[ensures]]
id = "id"
expr = "result.out == input.x"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
stack_zeroed = true
"#,
    );
    write(
        &dir,
        "native_binding.toml",
        r#"schema = "mukoz.binding/1"
id = "sec.native_hold@x86_64"
contract = "sec.native_hold"
target = "x86_64/raw/sysv-x86_64/none"

[entry]
kind = "raw_offset"
offset = 0

[arguments]
rdi = "input.x"

[results]
out = "rax"

[completion]
kind = "return_to_sentinel"
"#,
    );
    let native_suite = write(
        &dir,
        "native_suite.toml",
        &format!(
            r#"schema = "mukoz.suite/1"
id = "sec.native_hold.x86_64"
contract = "native_contract.toml"
binding = "native_binding.toml"
executors = ["native-routine"]

[artifact]
path = "{}"

[generate]
seed = "20261217"
boundary = "product"
random_cases = 8

[limits]
instructions_per_case = 100
wall_ms_per_case = 1000
"#,
            x86_ret.display()
        ),
    );
    let v_nat = check(&native_suite, None, &dir.join("st_nat"), &dir);
    assert_eq!(v_nat["data"]["assessment"]["admission"], "HOLD", "{v_nat:#}");
    assert_eq!(claim(&v_nat, "security.trace_oblivious")["evaluation"], "NOT_EVALUATED");

    let native = native_suite.to_str().unwrap();
    let (_, cmp) = run_mukoz(&["compare", native, native, "--store", dir.join("st_nat").to_str().unwrap()], &dir);
    assert_eq!(cmp["data"]["assessment"]["admission"], "HOLD");
    for side in ["reference", "candidate"] {
        for prop in ["security.trace_oblivious", "security.stack_zeroed"] {
            let c = claim(&cmp, &format!("{side}/{prop}"));
            assert_eq!(c["evaluation"], "NOT_EVALUATED");
            assert_eq!(c["not_evaluated_reasons"]["OUTSIDE_NATIVE_ROUTINE_OBSERVATION"], c["cases_not_evaluated"]);
        }
    }

    // Contract validation errors: missing secret = true -> CONTRACT_GAP; process -> UNSUPPORTED_FEATURE
    let no_secret = write(
        &dir,
        "bad_no_secret.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.bad_no_secret"
boundary = "routine"

[inputs]
x = "bv64"

[results]
out = "bv64"

[[ensures]]
id = "id"
expr = "result.out == input.x"

[effects]
allow = []

[termination]
kind = "must_return"

[security]
trace_oblivious = true
"#,
    );
    let bad_suite = write(
        &dir,
        "bad_suite.toml",
        &format!(
            r#"schema = "mukoz.suite/1"
id = "sec.bad"
contract = "{}"
binding = "native_binding.toml"

[artifact]
path = "{}"
"#,
            no_secret.display(),
            x86_ret.display()
        ),
    );
    let (c1, v1) = run_mukoz(&["check", bad_suite.to_str().unwrap(), "--store", dir.join("st_bad1").to_str().unwrap()], &dir);
    assert_ne!(c1, 0);
    assert_eq!(v1["ok"], false);
    assert_eq!(v1["errors"][0]["code"], "CONTRACT_GAP");

    write(
        &dir,
        "bad_proc.toml",
        r#"schema = "mukoz.contract/1"
id = "sec.bad_proc"
boundary = "process"

[inputs]
x = { type = "bv64", secret = true }

[results]
code = "bv8"

[effects]
allow = []

[termination]
kind = "must_exit"

[security]
stack_zeroed = true
"#,
    );
    let bad_proc_suite = write(
        &dir,
        "bad_proc_suite.toml",
        &format!(
            r#"schema = "mukoz.suite/1"
id = "sec.bad_proc"
contract = "bad_proc.toml"
binding = "native_binding.toml"

[artifact]
path = "{}"
"#,
            x86_ret.display()
        ),
    );
    let (c2, v2) = run_mukoz(&["check", bad_proc_suite.to_str().unwrap(), "--store", dir.join("st_bad2").to_str().unwrap()], &dir);
    assert_ne!(c2, 0);
    assert_eq!(v2["ok"], false);
    assert_eq!(v2["errors"][0]["code"], "UNSUPPORTED_FEATURE");
    let proc = std::fs::read_to_string(dir.join("bad_proc.toml")).unwrap();
    for disabled in ["stack_zeroed = false", ""] {
        write(&dir, "bad_proc.toml", &proc.replace("stack_zeroed = true", disabled));
        let (_, v) = run_mukoz(&["check", bad_proc_suite.to_str().unwrap(), "--store", dir.join("st_bad2").to_str().unwrap()], &dir);
        assert_eq!(v["errors"][0]["code"], "UNSUPPORTED_FEATURE");
    }
}
