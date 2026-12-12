//! `native-routine` executor (docs/05 5.5, docs/08 8.4): the routine runs on the host CPU in a
//! sandboxed child process, at the same addresses and with the same registers and region
//! contents as the emulated executor, so that the two can be compared case by case (docs/06 6.8).
//! Hosts: x86_64 Linux (namespaces + seccomp) and aarch64 macOS (fork + Seatbelt,
//! docs/13-design-review.md §3.1).
//!
//! What it observes: registers and flags at the sentinel return, region bytes after return, and
//! crashes (signals) with the faulting address. Linux: any system call (the seccomp filter kills
//! the process). What it cannot observe: individual memory accesses (only page-granular guards)
//! and the instruction trace; on macOS also system calls (Seatbelt refuses them with EPERM and the
//! routine continues) and x18 (the kernel does not preserve it, so it is neither checked nor
//! reported).
#![cfg_attr(not(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64"))), allow(dead_code, unused_imports))] // runs on x86_64 Linux and aarch64 macOS only

use crate::emu::{Observation, RegionSetup, RoutineSetup, Stop, return_sp, routine_setup};
use crate::host::{self, Exit, Sandbox};
use crate::image::{Image, Segment, layout};
use crate::plan::Case;
use crate::spec::{Access, Binding, Isa};
use std::collections::BTreeMap;

/// The ISA native-routine runs on this host, if any.
pub const HOST_ISA: Option<&str> = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("x86_64")
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    Some("aarch64")
} else {
    None
};

/// The probe capability native-routine needs on this host (docs/08 8.4), and its name in the
/// refusal. Like `seccomp_strict`, `seatbelt_deny_default` is a gate, not a zone requirement.
#[cfg(not(target_os = "macos"))]
pub const GATE: (&str, &str) = ("seccomp_strict", "seccomp");
#[cfg(target_os = "macos")]
pub const GATE: (&str, &str) = ("seatbelt_deny_default", "the Seatbelt deny-default sandbox");

/// Does a forbidden system call stop the routine? Seatbelt returns EPERM instead.
pub const OBSERVES_SYSCALLS: bool = !cfg!(target_os = "macos");

/// The native-routine gate on top of the owner policy (`run::platform_for`, `silicon_probe`).
pub fn gate(probe: &serde_json::Value) -> Result<(), String> {
    if probe["capabilities"][GATE.0]["confirmed"].as_bool().unwrap_or(false) {
        Ok(())
    } else {
        Err(format!("NATIVE_NOT_PERMITTED: {} was not confirmed on this host (required for native-routine, docs/08 8.4)", GATE.1))
    }
}

const SHM_HEADER: usize = 4096;
// Shared header words.
const H_STATUS: usize = 0; // 0 setup, 1 entered, 2 returned, 3 signal, 4 setup failed
const H_SIG: usize = 1;
const H_ADDR: usize = 2;
const H_PC: usize = 3;
const H_ERR: usize = 4;
const H_SETUP: usize = 5;
const H_FAR: usize = 6;
/// Registers at the sentinel, one word per `SLOTS` entry, then the flags.
const H_REGS: usize = 8;

/// Can this host run `binding`'s target natively as a routine?
pub fn host_can_execute(binding: &Binding) -> Result<(), String> {
    if binding.target.is_process() {
        return Err("REQUIRED_CAPABILITY_UNAVAILABLE: native-routine runs routines; use native-process for process targets".into());
    }
    let host_isa = std::env::consts::ARCH;
    let want = match binding.target.isa {
        Isa::X86_64 => "x86_64",
        Isa::Aarch64 => "aarch64",
    };
    if host_isa != want {
        return Err(format!("HOST_CANNOT_EXECUTE_TARGET: host is {host_isa}, target ISA is {want}"));
    }
    if HOST_ISA.is_none() {
        return Err(format!("REQUIRED_CAPABILITY_UNAVAILABLE: native-routine is implemented for linux-x86_64 and macos-aarch64 only (host {}-{host_isa})", std::env::consts::OS));
    }
    // aapcs64 code may use x18 as a temporary; macOS does not preserve it across exceptions.
    if cfg!(target_os = "macos") && binding.target.abi != "apple-arm64" {
        return Err(format!("REQUIRED_CAPABILITY_UNAVAILABLE: native-routine on macOS runs apple-arm64 routines only; the kernel does not preserve x18, which {} code may use", binding.target.abi));
    }
    Ok(())
}

// ---------------------------------------------------------------- x86_64 Linux

/// Trampoline context page (child-private), next to the sentinel page. Both lie in the range
/// Mukoz reserves for itself, so no segment or region can overlap them.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const CTX: u64 = 0x0deaf000;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOTS: [&str; 16] = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SP_SLOT: usize = 7;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const EXIT_CALL: &str = "exit_group";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SIGNALS: &[i32] = &[libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
std::arch::global_asm!(
    ".globl mukoz_native_enter",
    "mukoz_native_enter:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov qword ptr [0x0deaf000], rsp",
    "mov rsp, qword ptr [0x0deaf010]",
    "push qword ptr [0x0deaf018]",
    "popfq",
    "mov rbx, qword ptr [0x0deaf030]",
    "mov rcx, qword ptr [0x0deaf038]",
    "mov rdx, qword ptr [0x0deaf040]",
    "mov rsi, qword ptr [0x0deaf048]",
    "mov rdi, qword ptr [0x0deaf050]",
    "mov rbp, qword ptr [0x0deaf058]",
    "mov r8, qword ptr [0x0deaf068]",
    "mov r9, qword ptr [0x0deaf070]",
    "mov r10, qword ptr [0x0deaf078]",
    "mov r11, qword ptr [0x0deaf080]",
    "mov r12, qword ptr [0x0deaf088]",
    "mov r13, qword ptr [0x0deaf090]",
    "mov r14, qword ptr [0x0deaf098]",
    "mov r15, qword ptr [0x0deaf0a0]",
    "mov rax, qword ptr [0x0deaf028]",
    "jmp qword ptr [0x0deaf008]",
    ".globl mukoz_native_exit",
    "mukoz_native_exit:",
    "mov qword ptr [0x0deaf0a8], rax",
    "mov qword ptr [0x0deaf0b0], rbx",
    "mov qword ptr [0x0deaf0b8], rcx",
    "mov qword ptr [0x0deaf0c0], rdx",
    "mov qword ptr [0x0deaf0c8], rsi",
    "mov qword ptr [0x0deaf0d0], rdi",
    "mov qword ptr [0x0deaf0d8], rbp",
    "mov qword ptr [0x0deaf0e0], rsp",
    "mov qword ptr [0x0deaf0e8], r8",
    "mov qword ptr [0x0deaf0f0], r9",
    "mov qword ptr [0x0deaf0f8], r10",
    "mov qword ptr [0x0deaf100], r11",
    "mov qword ptr [0x0deaf108], r12",
    "mov qword ptr [0x0deaf110], r13",
    "mov qword ptr [0x0deaf118], r14",
    "mov qword ptr [0x0deaf120], r15",
    "pushfq",
    "pop rax",
    "mov qword ptr [0x0deaf128], rax",
    "mov rsp, qword ptr [0x0deaf000]",
    "cld",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
);

// Context page layout (byte offsets).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)] // written and read by the trampoline as [0x0deaf000]
const C_HOST_RSP: u64 = 0x00;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_ENTRY: u64 = 0x08;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_ENTRY_SP: u64 = 0x10;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_FLAGS_IN: u64 = 0x18;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_EXIT: u64 = 0x20;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_REGS_IN: u64 = 0x28;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_REGS_OUT: u64 = 0xa8;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const C_FLAGS_OUT: u64 = 0x128;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "C" {
    fn mukoz_native_enter();
    fn mukoz_native_exit();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn leave(code: u64) -> ! {
    unsafe { std::arch::asm!("syscall", in("rax") 231u64, in("rdi") code, options(noreturn)) }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
extern "C" fn on_signal(sig: libc::c_int, info: *mut libc::siginfo_t, uc: *mut libc::c_void) {
    unsafe {
        let addr = (*info).si_addr() as u64;
        let ucx = uc as *const libc::ucontext_t;
        let rip = (*ucx).uc_mcontext.gregs[libc::REG_RIP as usize] as u64;
        let err = (*ucx).uc_mcontext.gregs[libc::REG_ERR as usize] as u64;
        record_signal(sig, addr, rip, err, 0);
    }
    leave(0)
}

/// Map `[lo, hi)` at exactly that address (never over an existing mapping).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn map_fixed(lo: u64, len: u64, prot: i32) -> bool {
    let p = unsafe { libc::mmap(lo as *mut _, len as usize, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE, -1, 0) };
    p as u64 == lo
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn flush_icache(_: u64, _: u64) {}

/// Allow exit_group only (x86_64 ABI); any other system call kills the process with SIGSYS.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn lock_down() -> bool {
    let f = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let prog = [
        f(0x20, 0, 0, 4),           // ld [arch]
        f(0x15, 0, 3, 0xc000_003e), // jeq AUDIT_ARCH_X86_64
        f(0x20, 0, 0, 0),           // ld [nr]
        f(0x15, 0, 1, 231),         // jeq exit_group
        f(0x06, 0, 0, 0x7fff_0000), // ret ALLOW
        f(0x06, 0, 0, 0x8000_0000), // ret KILL_PROCESS
    ];
    let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut _ };
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::syscall(libc::SYS_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, &fp as *const _) == 0
    }
}

/// The return address on the stack, the sentinel page (`jmp qword ptr [CTX + C_EXIT]`) and the
/// context page the trampoline reads.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn prepare(entry: u64, entry_sp: u64, regs_in: &BTreeMap<String, u64>) -> Result<(), u64> {
    let l = layout(Isa::X86_64);
    unsafe {
        *(entry_sp as *mut u64) = l.sentinel;
        if !map_fixed(l.sentinel, l.page, libc::PROT_READ | libc::PROT_WRITE) || !map_fixed(CTX, l.page, libc::PROT_READ | libc::PROT_WRITE) {
            return Err(6);
        }
        let d = ((CTX + C_EXIT) as u32).to_le_bytes();
        let jmp = [0xff, 0x24, 0x25, d[0], d[1], d[2], d[3]];
        std::ptr::copy_nonoverlapping(jmp.as_ptr(), l.sentinel as *mut u8, jmp.len());
        if libc::mprotect(l.sentinel as *mut _, l.page as usize, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            return Err(7);
        }
        let put = |off: u64, v: u64| std::ptr::write_volatile((CTX + off) as *mut u64, v);
        put(C_ENTRY, entry);
        put(C_ENTRY_SP, entry_sp);
        put(C_FLAGS_IN, 0x202);
        put(C_EXIT, mukoz_native_exit as *const () as u64);
        for (i, r) in SLOTS.iter().enumerate() {
            put(C_REGS_IN + 8 * i as u64, regs_in.get(*r).copied().unwrap_or(0));
        }
    }
    Ok(())
}

/// Enter; back from the sentinel, record the registers and the regions, then leave.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn enter(_: u64, _: u64, _: &BTreeMap<String, u64>, regions: &[RegionSetup]) -> ! {
    unsafe {
        mukoz_native_enter();
        for i in 0..SLOTS.len() {
            shm_put(H_REGS + i, std::ptr::read_volatile((CTX + C_REGS_OUT + 8 * i as u64) as *const u64));
        }
        shm_put(H_REGS + SLOTS.len(), std::ptr::read_volatile((CTX + C_FLAGS_OUT) as *const u64));
    }
    finish(regions)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn classify(sig: i32, addr: u64, rip: u64, err: u64, _far: u64, image: &Image) -> Stop {
    let loc = |a: u64| image.locate(a);
    match sig {
        s if s == libc::SIGSEGV || s == libc::SIGBUS => {
            if err & 0x10 != 0 || addr == rip {
                Stop::LeftCode { from_offset: None, target: loc(rip) }
            } else {
                Stop::MemoryViolation {
                    pc_offset: loc(rip),
                    access: if err & 2 != 0 { "write".into() } else { "read".into() },
                    address: format!("0x{addr:x}"),
                    size: 0,
                    detail: PAGE_DETAIL.into(),
                }
            }
        }
        s if s == libc::SIGILL => crate::emu::invalid_instruction(image, crate::spec::Isa::X86_64, rip),
        s if s == libc::SIGFPE => Stop::ForbiddenEffect { pc_offset: loc(rip), effect: "interrupt/exception 0 (#DE, divide error)".into() },
        s if s == libc::SIGTRAP => Stop::ForbiddenEffect { pc_offset: loc(rip), effect: "interrupt/exception 3 (breakpoint)".into() },
        s => Stop::EngineError { error: format!("signal {s} at {}", loc(rip)) },
    }
}

// ---------------------------------------------------------------- aarch64 macOS

/// x0..x30 (x18 is not observed: the kernel may zero it at any interrupt), sp, d8..d15; nzcv follows.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const SLOTS: [&str; 40] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "sp", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
];
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const SP_SLOT: usize = 31;
/// First input word of v0..v31 (byte offset 512 in the launch code): word V_IN + 2n is `d<n>`,
/// V_IN + 2n + 1 is `q<n>_hi`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const V_IN: usize = 64;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const V_SLOTS: [&str; 64] = [
    "d0", "q0_hi", "d1", "q1_hi", "d2", "q2_hi", "d3", "q3_hi", "d4", "q4_hi", "d5", "q5_hi", "d6", "q6_hi", "d7", "q7_hi", "d8", "q8_hi", "d9", "q9_hi", "d10", "q10_hi", "d11", "q11_hi", "d12", "q12_hi", "d13", "q13_hi", "d14", "q14_hi", "d15", "q15_hi", "d16", "q16_hi", "d17", "q17_hi", "d18", "q18_hi", "d19", "q19_hi", "d20", "q20_hi", "d21", "q21_hi", "d22", "q22_hi", "d23", "q23_hi", "d24", "q24_hi", "d25", "q25_hi", "d26", "q26_hi", "d27", "q27_hi", "d28", "q28_hi", "d29", "q29_hi", "d30", "q30_hi", "d31", "q31_hi",
];
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const EXIT_CALL: &str = "exit";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const SIGNALS: &[i32] = &[libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP, libc::SIGSYS, libc::SIGXCPU];
/// Save-area words after the slots and nzcv: 41 is the host sp (the launch code writes it), then
/// `a64_after` and its argument (byte offsets 328, 336, 344 in the stub).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const S_AFTER: usize = 42;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const S_ARG: usize = 43;

// The stub is copied to the sentinel page (RX); the save area is the next page (RW, reached with
// `adr`). x18 cannot hold anything: macOS zeroes it at interrupts. Offset 0, the sentinel: park x0
// in d16 (v16 is not observed), store the routine's registers, restore the host stack and branch to
// `a64_after(arg)`. Offset 0x100, launch(x0 = input words in SLOTS order, then nzcv, then from word
// V_IN the 32 vector registers as (low, high) pairs): save the host sp, load q0..q31, then d8..d15
// over their low halves, then everything else with x17 as the base (loaded last), then the word at
// 0x200, patched per run with `b entry` (the entry lies within ±128 MiB of the sentinel, see
// `image::Layout`).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
std::arch::global_asm!(
    ".text",
    ".globl _mukoz_a64_stub",
    ".p2align 8",
    "_mukoz_a64_stub:",
    "fmov d16, x0",
    "adr x0, _mukoz_a64_stub + 0x4000",
    "str x1, [x0, #8]",
    "stp x2, x3, [x0, #16]",
    "stp x4, x5, [x0, #32]",
    "stp x6, x7, [x0, #48]",
    "stp x8, x9, [x0, #64]",
    "stp x10, x11, [x0, #80]",
    "stp x12, x13, [x0, #96]",
    "stp x14, x15, [x0, #112]",
    "stp x16, x17, [x0, #128]",
    "str x19, [x0, #152]",
    "stp x20, x21, [x0, #160]",
    "stp x22, x23, [x0, #176]",
    "stp x24, x25, [x0, #192]",
    "stp x26, x27, [x0, #208]",
    "stp x28, x29, [x0, #224]",
    "str x30, [x0, #240]",
    "fmov x1, d16",
    "str x1, [x0, #0]",
    "mov x1, sp",
    "str x1, [x0, #248]",
    "stp d8, d9, [x0, #256]",
    "stp d10, d11, [x0, #272]",
    "stp d12, d13, [x0, #288]",
    "stp d14, d15, [x0, #304]",
    "mrs x1, nzcv",
    "str x1, [x0, #320]",
    "ldr x1, [x0, #328]",
    "mov sp, x1",
    "ldr x1, [x0, #336]",
    "ldr x0, [x0, #344]",
    "br x1",
    ".p2align 8",
    "adr x1, _mukoz_a64_stub + 0x4000",
    "mov x2, sp",
    "str x2, [x1, #328]",
    "mov x17, x0",
    "ldr x0, [x17, #320]",
    "msr nzcv, x0",
    "ldp q0, q1, [x17, #512]",
    "ldp q2, q3, [x17, #544]",
    "ldp q4, q5, [x17, #576]",
    "ldp q6, q7, [x17, #608]",
    "ldp q8, q9, [x17, #640]",
    "ldp q10, q11, [x17, #672]",
    "ldp q12, q13, [x17, #704]",
    "ldp q14, q15, [x17, #736]",
    "ldp q16, q17, [x17, #768]",
    "ldp q18, q19, [x17, #800]",
    "ldp q20, q21, [x17, #832]",
    "ldp q22, q23, [x17, #864]",
    "ldp q24, q25, [x17, #896]",
    "ldp q26, q27, [x17, #928]",
    "ldp q28, q29, [x17, #960]",
    "ldp q30, q31, [x17, #992]",
    "ldp d8, d9, [x17, #256]",
    "ldp d10, d11, [x17, #272]",
    "ldp d12, d13, [x17, #288]",
    "ldp d14, d15, [x17, #304]",
    "ldr x0, [x17, #248]",
    "mov sp, x0",
    "ldp x0, x1, [x17, #0]",
    "ldp x2, x3, [x17, #16]",
    "ldp x4, x5, [x17, #32]",
    "ldp x6, x7, [x17, #48]",
    "ldp x8, x9, [x17, #64]",
    "ldp x10, x11, [x17, #80]",
    "ldp x12, x13, [x17, #96]",
    "ldp x14, x15, [x17, #112]",
    "ldr x16, [x17, #128]",
    "ldp x18, x19, [x17, #144]",
    "ldp x20, x21, [x17, #160]",
    "ldp x22, x23, [x17, #176]",
    "ldp x24, x25, [x17, #192]",
    "ldp x26, x27, [x17, #208]",
    "ldp x28, x29, [x17, #224]",
    "ldr x30, [x17, #240]",
    "ldr x17, [x17, #136]",
    ".p2align 8",
    "brk #2",
);

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const STUB_LAUNCH: u64 = 0x100;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const STUB_BRANCH: u64 = 0x200;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe extern "C" {
    static mukoz_a64_stub: [u32; (STUB_BRANCH / 4 + 1) as usize];
    fn mach_vm_allocate(target: libc::mach_port_t, address: *mut u64, size: u64, flags: libc::c_int) -> libc::c_int;
    fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
    static mach_task_self_: libc::mach_port_t;
}

/// Back from the sentinel on the host stack: the saved registers go to the shared page.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
extern "C" fn a64_after(regions: u64) -> ! {
    let save = (layout(Isa::Aarch64).sentinel + layout(Isa::Aarch64).page) as *const u64;
    for i in 0..=SLOTS.len() {
        shm_put(H_REGS + i, unsafe { std::ptr::read_volatile(save.add(i)) });
    }
    finish(unsafe { *(regions as *const &[RegionSetup]) })
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn leave(code: u64) -> ! {
    unsafe { libc::_exit(code as i32) }
}

/// The context is read at the offsets of <sys/_structs.h> (libc has no aarch64 Darwin
/// mcontext): ucontext.uc_mcontext at 48; mcontext __es.__far at 0, __es.__esr at 8, __ss.__pc at 272.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
extern "C" fn on_signal(sig: libc::c_int, info: *mut libc::siginfo_t, uc: *mut libc::c_void) {
    unsafe {
        let mc = *((uc as *const u8).add(48) as *const *const u8);
        let far = *(mc as *const u64);
        let esr = *(mc.add(8) as *const u32) as u64;
        let pc = *(mc.add(272) as *const u64);
        record_signal(sig, (*info).si_addr as u64, pc, esr, far);
    }
    leave(0)
}

/// Map `[lo, lo+len)` at exactly that address: `mach_vm_allocate` with VM_FLAGS_FIXED refuses an
/// occupied range (macOS has no MAP_FIXED_NOREPLACE, and MAP_FIXED replaces silently).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe fn map_fixed(lo: u64, len: u64, prot: i32) -> bool {
    let mut a = lo;
    unsafe { mach_vm_allocate(mach_task_self_, &mut a, len, 0 /* VM_FLAGS_FIXED */) == 0 && a == lo && (prot == libc::PROT_READ | libc::PROT_WRITE || libc::mprotect(lo as *mut _, len as usize, prot) == 0) }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn flush_icache(addr: u64, len: u64) {
    unsafe { sys_icache_invalidate(addr as *mut _, len as usize) }
}

/// Seatbelt was entered by `host::run` before the payload.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn lock_down() -> bool {
    true
}

/// The stub in the sentinel page with this run's `b entry`, and the save area after it.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe fn prepare(entry: u64, _: u64, _: &BTreeMap<String, u64>) -> Result<(), u64> {
    let l = layout(Isa::Aarch64);
    let off = entry as i64 - (l.sentinel + STUB_BRANCH) as i64;
    if !(-(1 << 27)..1 << 27).contains(&off) {
        return Err(12);
    }
    unsafe {
        if !map_fixed(l.sentinel, 2 * l.page, libc::PROT_READ | libc::PROT_WRITE) {
            return Err(6);
        }
        let p = l.sentinel as *mut u32;
        std::ptr::copy_nonoverlapping(mukoz_a64_stub.as_ptr(), p, mukoz_a64_stub.len());
        *p.add((STUB_BRANCH / 4) as usize) = 0x1400_0000 | (off as u32 >> 2 & 0x03ff_ffff);
        flush_icache(l.sentinel, l.page);
        if libc::mprotect(l.sentinel as *mut _, l.page as usize, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            return Err(7);
        }
    }
    Ok(())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe fn enter(_: u64, entry_sp: u64, regs_in: &BTreeMap<String, u64>, regions: &[RegionSetup]) -> ! {
    let l = layout(Isa::Aarch64);
    let mut input = [0u64; V_IN + 64];
    for (i, r) in SLOTS.iter().enumerate() {
        input[i] = regs_in.get(*r).copied().unwrap_or(0);
    }
    for (i, r) in V_SLOTS.iter().enumerate() {
        input[V_IN + i] = regs_in.get(*r).copied().unwrap_or(0);
    }
    input[30] = l.sentinel;
    input[SP_SLOT] = entry_sp;
    unsafe {
        let save = (l.sentinel + l.page) as *mut u64;
        *save.add(S_AFTER) = a64_after as *const () as u64;
        *save.add(S_ARG) = &regions as *const &[RegionSetup] as u64;
        let launch: extern "C" fn(*const u64) -> ! = std::mem::transmute((l.sentinel + STUB_LAUNCH) as *const ());
        launch(input.as_ptr())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn classify(sig: i32, _addr: u64, pc: u64, esr: u64, far: u64, image: &Image) -> Stop {
    let loc = |a: u64| image.locate(a);
    let ec = esr >> 26 & 0x3f;
    match sig {
        // EC 0x20 instruction abort, 0x22 PC alignment fault: control left the code.
        s if s == libc::SIGSEGV || s == libc::SIGBUS => {
            if ec == 0x20 || ec == 0x22 || far == pc {
                Stop::LeftCode { from_offset: None, target: loc(pc) }
            } else {
                Stop::MemoryViolation {
                    pc_offset: loc(pc),
                    access: if esr & (1 << 6) != 0 { "write".into() } else { "read".into() },
                    address: format!("0x{far:x}"),
                    size: 0,
                    detail: PAGE_DETAIL.into(),
                }
            }
        }
        s if s == libc::SIGILL => crate::emu::invalid_instruction(image, crate::spec::Isa::Aarch64, pc),
        // The saved pc is past the `svc`.
        s if s == libc::SIGSYS => Stop::ForbiddenEffect { pc_offset: loc(pc.wrapping_sub(4)), effect: "system call with an invalid number (SIGSYS)".into() },
        s if s == libc::SIGTRAP => Stop::ForbiddenEffect { pc_offset: loc(pc), effect: "breakpoint (brk, SIGTRAP)".into() },
        s if s == libc::SIGFPE => Stop::ForbiddenEffect { pc_offset: loc(pc), effect: "floating-point exception (SIGFPE)".into() },
        s if s == libc::SIGXCPU => Stop::Timeout { instructions: 0 },
        s => Stop::EngineError { error: format!("signal {s} at {}", loc(pc)) },
    }
}

// ---------------------------------------------------------------- shared

const PAGE_DETAIL: &str = "native-routine: the access hit an unmapped or protected page (page granularity; the width is not observed)";

struct Shm {
    ptr: *mut u8,
    len: usize,
}

impl Shm {
    fn new(len: usize) -> Option<Shm> {
        let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0) };
        if p == libc::MAP_FAILED { None } else { Some(Shm { ptr: p as *mut u8, len }) }
    }
    fn word(&self, i: usize) -> u64 {
        unsafe { std::ptr::read_volatile((self.ptr as *const u64).add(i)) }
    }
    fn bytes(&self, off: usize, n: usize) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(self.ptr.add(off), n).to_vec() }
    }
}

impl Drop for Shm {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.ptr as *mut _, self.len) };
    }
}

/// The shared result page, for the child's signal handler and exit path. Only the child sets it
/// (in its own copy after `fork`): the parent may run several routines at once on different threads.
static SHM_ADDR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn shm_put(i: usize, v: u64) {
    let base = SHM_ADDR.load(std::sync::atomic::Ordering::Relaxed) as *mut u64;
    unsafe { std::ptr::write_volatile(base.add(i), v) };
}

fn record_signal(sig: i32, addr: u64, pc: u64, err: u64, far: u64) {
    shm_put(H_SIG, sig as u64);
    shm_put(H_ADDR, addr);
    shm_put(H_PC, pc);
    shm_put(H_ERR, err);
    shm_put(H_FAR, far);
    shm_put(H_STATUS, 3);
}

fn setup_fail(step: u64) -> i32 {
    shm_put(H_SETUP, step);
    shm_put(H_STATUS, 4);
    0
}

/// Region bytes after return into the shared page, then leave.
#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64")))]
fn finish(regions: &[RegionSetup]) -> ! {
    let mut off = SHM_HEADER;
    let base = SHM_ADDR.load(std::sync::atomic::Ordering::Relaxed) as *mut u8;
    for r in regions {
        unsafe { std::ptr::copy_nonoverlapping(r.addr as *const u8, base.add(off), r.size as usize) };
        off += r.size as usize;
    }
    shm_put(H_STATUS, 2);
    leave(0)
}

/// Per-page protection of the image (union over segments sharing a page).
fn image_pages(segments: &[Segment], page: u64) -> BTreeMap<u64, i32> {
    let mut pages: BTreeMap<u64, i32> = BTreeMap::new();
    for s in segments {
        let mut prot = 0;
        if s.read {
            prot |= libc::PROT_READ;
        }
        if s.write {
            prot |= libc::PROT_WRITE;
        }
        if s.exec {
            prot |= libc::PROT_EXEC | libc::PROT_READ;
        }
        let mut a = s.addr / page * page;
        while a < s.addr + s.mem_size.max(1) {
            *pages.entry(a).or_insert(0) |= prot;
            a += page;
        }
    }
    pages
}

/// Image (mapped writable, copied, then given its final protection: W^X), stack, and regions
/// each followed by an inaccessible guard page. Err is the failed setup step.
#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64")))]
unsafe fn map_guest(pages: &BTreeMap<u64, i32>, segments: &[Segment], stack: (u64, u64), regions: &[RegionSetup], page: u64) -> Result<(), u64> {
    let rw = libc::PROT_READ | libc::PROT_WRITE;
    unsafe {
        for &a in pages.keys() {
            if !map_fixed(a, page, rw) {
                return Err(1);
            }
        }
        for s in segments {
            std::ptr::copy_nonoverlapping(s.data.as_ptr(), s.addr as *mut u8, s.data.len());
        }
        for (&a, &prot) in pages {
            let prot = if prot & libc::PROT_EXEC != 0 { prot & !libc::PROT_WRITE } else { prot };
            if prot & libc::PROT_EXEC != 0 {
                flush_icache(a, page);
            }
            if libc::mprotect(a as *mut _, page as usize, prot) != 0 {
                return Err(2);
            }
        }
        if !map_fixed(stack.0, stack.1, rw) {
            return Err(3);
        }
        for r in regions {
            let body = r.map_size - page;
            if !map_fixed(r.map_base, body, rw) || !map_fixed(r.map_base + body, page, libc::PROT_NONE) {
                return Err(4);
            }
            std::ptr::copy_nonoverlapping(r.init.as_ptr(), r.addr as *mut u8, r.init.len());
            let prot = match r.access {
                Access::R => libc::PROT_READ,
                Access::W | Access::Rw => rw,
            };
            if libc::mprotect(r.map_base as *mut _, body as usize, prot) != 0 {
                return Err(5);
            }
        }
    }
    Ok(())
}

/// Every fault signal goes to `on_signal` on an alternate stack (no core file, no crash report).
#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64")))]
unsafe fn install_handlers() -> Result<(), u64> {
    unsafe {
        let alt = libc::mmap(std::ptr::null_mut(), 1 << 16, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
        if alt == libc::MAP_FAILED {
            return Err(8);
        }
        let ss = libc::stack_t { ss_sp: alt, ss_flags: 0, ss_size: 1 << 16 };
        if libc::sigaltstack(&ss, std::ptr::null_mut()) != 0 {
            return Err(9);
        }
        for &sig in SIGNALS {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(10);
            }
        }
    }
    Ok(())
}

pub struct NativeRun {
    pub obs: Observation,
    pub applied_isolation: Vec<&'static str>,
    /// The signal the routine raised or was killed by.
    pub signal: Option<i32>,
}

fn blank(stop: Stop) -> NativeRun {
    let obs = Observation {
        stop,
        regs_in: BTreeMap::new(),
        regs_out: BTreeMap::new(),
        flags_out: 0,
        regions_out: BTreeMap::new(),
        recent: Vec::new(),
        instructions: 0,
        visited: Vec::new(),
        process: None,
        monitors: BTreeMap::new(),
    };
    NativeRun { obs, applied_isolation: vec![], signal: None }
}

/// Run one routine case natively. `wall_ms` bounds the child's wall time.
pub fn run(image: &Image, binding: &Binding, case: &Case, vary_placement: bool, wall_ms: u64) -> NativeRun {
    if let Err(e) = host_can_execute(binding) {
        return blank(Stop::SetupError { error: e });
    }
    if !image.monitors.is_empty() {
        return blank(Stop::SetupError { error: "REQUIRED_CAPABILITY_UNAVAILABLE: boundary monitors need instruction hooks (emulated only)".into() });
    }
    // The per-case patched image (Binding [[patch]]), the same bytes the emulated executor runs.
    match routine_setup(binding, case, vary_placement).and_then(|rs| Ok((rs, crate::patch::image_for(image, binding, case)?))) {
        Ok((rs, image)) => exec(&image, binding.stack_bytes, rs, wall_ms),
        Err(e) => blank(Stop::SetupError { error: e }),
    }
}

#[cfg(not(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64"))))]
pub fn exec(_: &Image, _: u64, _: RoutineSetup, _: u64) -> NativeRun {
    blank(Stop::SetupError { error: "REQUIRED_CAPABILITY_UNAVAILABLE".into() })
}

/// Run `rs` (registers and regions as `emu::routine_setup` places them) on the host CPU; the
/// caller has checked `host_can_execute`.
#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64")))]
pub fn exec(image: &Image, stack_bytes: u64, rs: RoutineSetup, wall_ms: u64) -> NativeRun {
    let isa = if cfg!(target_arch = "x86_64") { Isa::X86_64 } else { Isa::Aarch64 };
    let l = layout(isa);
    let data_len: usize = rs.regions.iter().map(|r| r.size as usize).sum();
    let Some(shm) = Shm::new(SHM_HEADER + data_len.max(1)) else {
        return blank(Stop::SetupError { error: "mmap of the result area failed".into() });
    };
    let shm_addr = shm.ptr as usize;
    let stack = l.stack(stack_bytes);
    let entry_sp = rs.entry_sp;
    let pages = image_pages(&image.segments, l.page);
    let regs_in = rs.regs_in.clone();
    let regions = &rs.regions;
    let segments = &image.segments;
    let entry = image.entry;
    let cpu_s = wall_ms.div_ceil(1000) + 1;
    // Linux chroots into an empty directory; on macOS Seatbelt restricts the file system.
    let root = cfg!(target_os = "linux").then(|| host::make_trial_dir("routine"));
    let sb = Sandbox { as_bytes: None, ..Sandbox::trial(root.clone(), cpu_s) };
    let applied = sb.applied();
    let exit = host::run(&sb, wall_ms, &[], move || unsafe {
        SHM_ADDR.store(shm_addr, std::sync::atomic::Ordering::Relaxed);
        if let Err(step) = map_guest(&pages, segments, stack, regions, l.page).and_then(|_| prepare(entry, entry_sp, &regs_in)).and_then(|_| install_handlers()) {
            return setup_fail(step);
        }
        if !lock_down() {
            return setup_fail(11);
        }
        shm_put(H_STATUS, 1);
        enter(entry, entry_sp, &regs_in, regions)
    });
    if let Some(r) = &root {
        host::remove_dir(r);
    }

    let status = shm.word(H_STATUS);
    let signal = match exit {
        Exit::Signal(s) => Some(s),
        Exit::Code(0) if status == 3 => Some(shm.word(H_SIG) as i32),
        _ => None,
    };
    let stop = match exit {
        Exit::TimedOut | Exit::Killed => Stop::Timeout { instructions: 0 },
        Exit::Signal(s) if s == libc::SIGSYS => Stop::ForbiddenEffect { pc_offset: "unknown (native)".into(), effect: "system call (killed by the seccomp filter)".into() },
        Exit::Signal(s) if s == libc::SIGXCPU || s == libc::SIGKILL => Stop::Timeout { instructions: 0 },
        Exit::Signal(s) => Stop::EngineError { error: format!("native child killed by signal {s}") },
        Exit::Code(125) => Stop::SetupError { error: "the sandbox could not be entered".into() },
        Exit::Code(0) if status == 4 => Stop::SetupError { error: format!("native setup step {} failed", shm.word(H_SETUP)) },
        Exit::Code(0) if status == 1 => Stop::ForbiddenEffect { pc_offset: "unknown (native)".into(), effect: format!("system call {EXIT_CALL}") },
        Exit::Code(0) if status == 2 => {
            let sp = shm.word(H_REGS + SP_SLOT);
            let want = return_sp(isa, entry_sp);
            if sp == want { Stop::Returned } else { Stop::BadReturn { sp: format!("0x{sp:x}"), expected_sp: format!("0x{want:x}") } }
        }
        Exit::Code(0) if status == 3 => classify(shm.word(H_SIG) as i32, shm.word(H_ADDR), shm.word(H_PC), shm.word(H_ERR), shm.word(H_FAR), image),
        Exit::Code(c) => Stop::EngineError { error: format!("native child exited with {c} (status word {status})") },
    };
    let mut regs_out = BTreeMap::new();
    let mut flags_out = 0;
    let mut regions_out = BTreeMap::new();
    if status == 2 {
        for (i, r) in SLOTS.iter().enumerate() {
            if !r.is_empty() && i != SP_SLOT {
                regs_out.insert(r.to_string(), shm.word(H_REGS + i));
            }
        }
        flags_out = shm.word(H_REGS + SLOTS.len());
        let mut off = SHM_HEADER;
        for r in &rs.regions {
            regions_out.insert(r.name.clone(), shm.bytes(off, r.size as usize));
            off += r.size as usize;
        }
    }
    let obs = Observation { stop, regs_in: rs.regs_in, regs_out, flags_out, regions_out, recent: Vec::new(), instructions: 0, visited: Vec::new(), process: None, monitors: BTreeMap::new() };
    NativeRun { obs, applied_isolation: applied, signal }
}
