//! What gets mapped before execution (docs/12): a raw file, a static ELF, or
//! several raw modules joined by a link file, plus boundary monitors.

use crate::expr::{Expr, Ty};
use crate::spec::{Binding, Contract, Isa, Suite};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Module `i` of a link file is mapped at `code_base + i * MODULE_STRIDE`.
pub const MODULE_STRIDE: u64 = 0x0010_0000;
pub const MAX_MODULES: usize = 16;
/// Import table: 8-byte absolute addresses, read-only, one page.
pub const IMPORT_SLOTS: u64 = 512;

/// Where every executor places a guest of one ISA (docs/13-design-review.md B1, D1). Emulated and
/// native runs use the same addresses, so their results can be compared (docs/06 6.8).
pub struct Layout {
    pub page: u64,
    /// The raw image (module 0 of a link file).
    pub code_base: u64,
    pub import_table: u64,
    /// Writable zero-filled data area of a raw process.
    pub data_base: u64,
    /// [reserved_lo, reserved_hi) holds the regions, the stack, the sentinel and Mukoz's own pages.
    pub reserved_lo: u64,
    pub reserved_hi: u64,
    pub sentinel: u64,
    pub region_base: u64,
    pub region_stride: u64,
    pub stack_top: u64,
}

const X86_64_LAYOUT: Layout = Layout {
    page: 0x1000,
    code_base: 0x0010_0000,
    import_table: 0x000f_0000,
    data_base: 0x1000_0000,
    reserved_lo: 0x0dea_0000,
    reserved_hi: 0x1_0000_0000,
    sentinel: 0x0dea_d000,
    region_base: 0x2000_0000,
    region_stride: 0x0100_0000,
    stack_top: 0x7fff_0000,
};

/// macOS arm64 reserves everything below 4 GiB (__PAGEZERO), `mach_vm_allocate` places fixed
/// mappings only from 0x80_0000_0000 up, and its pages are 16 KiB. Every aarch64 target uses this
/// layout, emulated included (ELF and Mach-O processes keep their own segment addresses). The
/// sentinel page is within ±128 MiB of every linked module, so the native launch code reaches the
/// entry with a direct `b` (no register is free to hold it). The default import table stays at
/// 0xf0000 (`movz x16, #0xf, lsl #16`, docs/12 §12.3); a `mukoz.link/1` file can override it with
/// `import_table_addr` (e.g. `0x80_000f_0000`) so linked images can also be mapped natively on macOS.
const A64: u64 = 0x80_0000_0000;
const AARCH64_LAYOUT: Layout = Layout {
    page: 0x4000,
    code_base: A64 + 0x0010_0000,
    import_table: 0x000f_0000,
    data_base: A64 + 0x1000_0000,
    reserved_lo: A64 + 0x0400_0000,
    reserved_hi: A64 + 0x1_0000_0000,
    sentinel: A64 + 0x0400_0000,
    region_base: A64 + 0x2000_0000,
    region_stride: 0x0100_0000,
    stack_top: A64 + 0x7fff_0000,
};

pub fn layout(isa: Isa) -> &'static Layout {
    match isa {
        Isa::X86_64 => &X86_64_LAYOUT,
        Isa::Aarch64 => &AARCH64_LAYOUT,
    }
}

impl Layout {
    pub fn page_up(&self, n: u64) -> u64 {
        n.div_ceil(self.page) * self.page
    }
    /// The stack mapping (lowest address, size) for a binding's `stack_bytes`.
    pub fn stack(&self, stack_bytes: u64) -> (u64, u64) {
        let size = self.page_up(stack_bytes.max(self.page));
        (self.stack_top - size, size)
    }
    fn overlaps_import_table(&self, lo: u64, hi: u64) -> bool {
        lo < self.import_table + 0x1000 && hi > self.import_table
    }
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub addr: u64,
    /// Bytes at `addr`; the rest up to `mem_size` is zero.
    pub data: Vec<u8>,
    pub mem_size: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct Module {
    /// Empty for a single unnamed module (offsets are then printed as plain hex).
    pub name: String,
    pub base: u64,
    pub size: u64,
}

/// How a monitored callee's contract values are recovered from the call.
#[derive(Debug, Clone)]
pub enum ArgSrc {
    /// `input.x` / `before.x` bitvector or bool.
    Value(String, Ty),
    /// `len(input.b)`: length of a bytes variable.
    Len(String),
    /// `addr(region)`.
    Addr(String),
}

#[derive(Debug, Clone)]
pub struct RegionPlan {
    pub name: String,
    /// Contract variable initialized from this region (`input.b` / `before.b`).
    pub var: Option<String>,
    /// Size from the length of `var` (known from a `len(...)` argument), or an expression.
    pub size_from_len: Option<String>,
    pub size_expr: Option<Expr>,
    pub observe: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Monitor {
    pub symbol: String,
    pub addr: u64,
    pub contract: Contract,
    pub binding: Binding,
    pub args: Vec<(String, ArgSrc)>,
    pub regions: Vec<RegionPlan>,
}

#[derive(Debug, Clone)]
pub struct Image {
    pub segments: Vec<Segment>,
    pub entry: u64,
    pub code_ranges: Vec<(u64, u64)>,
    pub modules: Vec<Module>,
    pub monitors: Vec<Monitor>,
    /// Digests of every file that went into the image (module name, sha256).
    pub parts: Vec<(String, String)>,
    /// Explicit `import_table_addr` from `mukoz.link/1` when overridden (included in artifact digest).
    pub import_table_override: Option<u64>,
    /// Mach-O LC_MAIN: the entry is a C `main(argc, argv, envp, apple)` whose return value is
    /// the exit status (the emulator calls it with the return sentinel as its return address).
    pub main_call: bool,
}

impl Image {
    /// Label an address for diagnostics: `0x1c` (single raw module), `store+0x1c`, or `abs:0x...`.
    pub fn locate(&self, addr: u64) -> String {
        for m in &self.modules {
            // An unnamed raw module labels nearby addresses by offset too (as 0.1 did); an ELF (base 0) uses absolute addresses.
            let span = match (m.name.is_empty(), m.base) {
                (true, 0) => u64::MAX,
                (true, _) => 0x1000_0000,
                (false, _) => MODULE_STRIDE,
            };
            if addr >= m.base && addr - m.base < span {
                return if m.name.is_empty() { format!("0x{:x}", addr - m.base) } else { format!("{}+0x{:x}", m.name, addr - m.base) };
            }
        }
        format!("abs:0x{addr:x}")
    }

    /// Bytes at an executable address (for the recent-instruction listing).
    pub fn code_bytes(&self, addr: u64, n: usize) -> Option<&[u8]> {
        self.segments.iter().find(|s| s.exec && addr >= s.addr && addr + n as u64 <= s.addr + s.data.len() as u64).map(|s| {
            let o = (addr - s.addr) as usize;
            &s.data[o..o + n]
        })
    }

    pub fn raw(code: &[u8], entry_offset: u64, code_regions: &[(u64, u64)], isa: Isa) -> Result<Image> {
        let base = layout(isa).code_base;
        let len = code.len() as u64;
        if len == 0 {
            bail!("SETUP: artifact is empty");
        }
        if entry_offset >= len {
            bail!("SETUP: entry offset {entry_offset} is outside the artifact ({len} bytes)");
        }
        for (o, n) in code_regions {
            if o.checked_add(*n).is_none_or(|e| e > len) {
                bail!("BINDING_MISMATCH: code region {o}+{n} exceeds the artifact ({len} bytes)");
            }
        }
        let code_ranges = if code_regions.is_empty() {
            vec![(base, base + len)]
        } else {
            code_regions.iter().map(|(o, n)| (base + o, base + o + n)).collect()
        };
        Ok(Image {
            segments: vec![Segment { addr: base, data: code.to_vec(), mem_size: len, read: true, write: false, exec: true, label: "code (read-only)".into() }],
            entry: base + entry_offset,
            code_ranges,
            modules: vec![Module { name: String::new(), base, size: len }],
            monitors: Vec::new(),
            parts: Vec::new(),
            import_table_override: None,
            main_call: false,
        })
    }

    /// Static, non-PIE ELF64 little-endian executable.
    pub fn elf(bytes: &[u8], isa: Isa, stack_lo: u64) -> Result<Image> {
        let u16_at = |o: usize| -> Result<u64> { Ok(u16::from_le_bytes(bytes.get(o..o + 2).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF truncated"))?.try_into()?) as u64) };
        let u32_at = |o: usize| -> Result<u64> { Ok(u32::from_le_bytes(bytes.get(o..o + 4).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF truncated"))?.try_into()?) as u64) };
        let u64_at = |o: usize| -> Result<u64> { Ok(u64::from_le_bytes(bytes.get(o..o + 8).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF truncated"))?.try_into()?)) };
        elf_header_check(bytes, isa)?;
        let l = layout(isa);
        let entry = u64_at(24)?;
        let phoff = u64_at(32)? as usize;
        let phentsize = u16_at(54)? as usize;
        let phnum = u16_at(56)? as usize;
        if phentsize < 56 {
            bail!("FORMAT_MISMATCH: ELF e_phentsize {phentsize} is smaller than a 64-bit program header");
        }
        let ph = |i: usize| -> Result<usize> {
            i.checked_mul(phentsize).and_then(|x| x.checked_add(phoff)).filter(|o| o.checked_add(56).is_some_and(|e| e <= bytes.len())).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF program header {i} lies outside the file"))
        };
        // A dependency on a dynamic loader is reported first: it is not a defect of the program.
        for i in 0..phnum {
            if matches!(u32_at(ph(i)?)?, 2 | 3) {
                bail!("UNRESOLVED_DEPENDENCY: dynamic linking (PT_INTERP / PT_DYNAMIC) is not modeled; build a static executable");
            }
        }
        match u16_at(16)? {
            2 => {}
            3 => bail!("UNSUPPORTED_FEATURE: position-independent (ET_DYN) executables; link with -no-pie / -static"),
            t => bail!("UNSUPPORTED_FEATURE: ELF type {t} (only ET_EXEC)"),
        }
        let mut segments = Vec::new();
        let mut code_ranges = Vec::new();
        for i in 0..phnum {
            let o = ph(i)?;
            let ty = u32_at(o)?;
            match ty {
                1 => {}
                2 | 3 => bail!("UNRESOLVED_DEPENDENCY: dynamic linking (PT_INTERP / PT_DYNAMIC) is not modeled; build a static executable"),
                7 => bail!("UNSUPPORTED_FEATURE: thread-local storage (PT_TLS)"),
                _ => continue,
            }
            let flags = u32_at(o + 4)?;
            let off = u64_at(o + 8)? as usize;
            let vaddr = u64_at(o + 16)?;
            let filesz = u64_at(o + 32)? as usize;
            let memsz = u64_at(o + 40)?;
            if memsz == 0 {
                continue;
            }
            let data = off.checked_add(filesz).and_then(|e| bytes.get(off..e)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF segment {i} lies outside the file"))?.to_vec();
            if filesz as u64 > memsz {
                bail!("FORMAT_MISMATCH: ELF segment {i} has p_filesz > p_memsz");
            }
            let end = vaddr.checked_add(memsz).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF segment {i} wraps the address space"))?;
            if vaddr < 0x1_0000 || end > l.reserved_lo.min(stack_lo) || l.overlaps_import_table(vaddr, end) {
                bail!("UNSUPPORTED_FEATURE: ELF segment {i} at [0x{vaddr:x}, 0x{end:x}) overlaps memory Mukoz reserves (below 0x10000, the import table, or 0x{:x} and up)", l.reserved_lo);
            }
            if memsz > 64 << 20 {
                bail!("UNSUPPORTED_FEATURE: ELF segment {i} is larger than 64 MiB");
            }
            let (r, w, x) = (flags & 4 != 0, flags & 2 != 0, flags & 1 != 0);
            if x {
                code_ranges.push((vaddr, vaddr + filesz as u64));
            }
            let label = format!("ELF segment {i} ({}{}{})", if r { "r" } else { "-" }, if w { "w" } else { "-" }, if x { "x" } else { "-" });
            segments.push(Segment { addr: vaddr, data, mem_size: memsz, read: r, write: w, exec: x, label });
        }
        if code_ranges.is_empty() {
            bail!("FORMAT_MISMATCH: ELF has no executable segment");
        }
        if !code_ranges.iter().any(|(lo, hi)| entry >= *lo && entry < *hi) {
            bail!("FORMAT_MISMATCH: ELF entry 0x{entry:x} is not in an executable segment");
        }
        Ok(Image { segments, entry, code_ranges, modules: vec![Module { name: String::new(), base: 0, size: u64::MAX >> 1 }], monitors: Vec::new(), parts: Vec::new(), import_table_override: None, main_call: false })
    }
}

/// The ELF header test shared with self-check stage 3 (`mk_elf_header_check`), with Mukoz's
/// error codes.
fn elf_header_check(bytes: &[u8], isa: Isa) -> Result<()> {
    use mukoz_kernels::elf;
    let want: u64 = match isa {
        Isa::X86_64 => 62,
        Isa::Aarch64 => 183,
    };
    // Safety: the kernel reads only bytes[..len].
    let code = unsafe { mukoz_kernels::mk_elf_header_check(bytes.as_ptr(), bytes.len() as u64, want) };
    match code {
        elf::OK => Ok(()),
        elf::SHORT => bail!("FORMAT_MISMATCH: ELF truncated (header needs 64 bytes)"),
        elf::MAGIC => bail!("FORMAT_MISMATCH: not an ELF file"),
        elf::CLASS | elf::DATA => bail!("UNSUPPORTED_FEATURE: only 64-bit little-endian ELF"),
        elf::TYPE => bail!("UNSUPPORTED_FEATURE: ELF type {} (only executables)", u16::from_le_bytes([bytes[16], bytes[17]])),
        elf::MACHINE => bail!("FORMAT_MISMATCH: ELF e_machine {} does not match the target ISA", u16::from_le_bytes([bytes[18], bytes[19]])),
        elf::PHENTSIZE => bail!("FORMAT_MISMATCH: ELF e_phentsize is smaller than a 64-bit program header"),
        _ => bail!("FORMAT_MISMATCH: ELF program header table lies outside the file"),
    }
}

impl Image {
    /// An ELF executable that only the host kernel will load (native-process alone): static
    /// executables including static-pie and TLS are accepted; a program interpreter is not (the
    /// sandbox holds no dynamic loader). The image has no segments: it is never emulated.
    pub fn elf_for_native(bytes: &[u8], isa: Isa) -> Result<Image> {
        elf_header_check(bytes, isa)?;
        let u16_at = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]) as usize;
        let phoff = u64::from_le_bytes(bytes[32..40].try_into()?) as usize;
        let (phentsize, phnum) = (u16_at(54), u16_at(56));
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            if u32::from_le_bytes(bytes[o..o + 4].try_into()?) == 3 {
                bail!("UNRESOLVED_DEPENDENCY: the executable needs a program interpreter (dynamic loader); the native-process sandbox provides none: link it statically");
            }
        }
        let entry = u64::from_le_bytes(bytes[24..32].try_into()?);
        Ok(Image { segments: Vec::new(), entry, code_ranges: Vec::new(), modules: vec![Module { name: String::new(), base: 0, size: u64::MAX >> 1 }], monitors: Vec::new(), parts: Vec::new(), import_table_override: None, main_call: false })
    }

    /// 64-bit Mach-O MH_EXECUTE, loaded at its own addresses (no slide). LC_MAIN or
    /// LC_UNIXTHREAD give the entry. Imports (LC_LOAD_DYLIB, chained-fixup imports) are
    /// UNRESOLVED_DEPENDENCY: dyld is not modeled, so the program must not need it.
    pub fn macho(bytes: &[u8], isa: Isa) -> Result<Image> {
        let u32_at = |o: usize| -> Result<u32> { Ok(u32::from_le_bytes(o.checked_add(4).and_then(|e| bytes.get(o..e)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: Mach-O truncated at 0x{o:x}"))?.try_into()?)) };
        let u64_at = |o: usize| -> Result<u64> { Ok(u64::from_le_bytes(o.checked_add(8).and_then(|e| bytes.get(o..e)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: Mach-O truncated at 0x{o:x}"))?.try_into()?)) };
        match u32_at(0)? {
            0xfeedfacf => {}
            0xfeedface | 0xcefaedfe | 0xcffaedfe => bail!("UNSUPPORTED_FEATURE: only 64-bit little-endian Mach-O"),
            0xcafebabe | 0xbebafeca => bail!("UNSUPPORTED_FEATURE: universal (fat) Mach-O; extract one architecture first"),
            _ => bail!("FORMAT_MISMATCH: not a Mach-O file"),
        }
        let cpu = u32_at(4)?;
        let l = layout(isa);
        let want = match isa {
            Isa::X86_64 => 0x0100_0007,
            Isa::Aarch64 => 0x0100_000c,
        };
        if cpu != want {
            bail!("FORMAT_MISMATCH: Mach-O cputype 0x{cpu:x} does not match the target ISA");
        }
        if u32_at(12)? != 2 {
            bail!("UNSUPPORTED_FEATURE: Mach-O filetype {} (only MH_EXECUTE)", u32_at(12)?);
        }
        let ncmds = u32_at(16)? as usize;
        let sizeofcmds = u32_at(20)? as usize;
        let cmds_end = 32usize.checked_add(sizeofcmds).filter(|e| *e <= bytes.len()).ok_or_else(|| anyhow!("FORMAT_MISMATCH: Mach-O load commands ({sizeofcmds} bytes) exceed the file"))?;
        let mut off = 32usize;
        let mut segments = Vec::new();
        let mut code_ranges = Vec::new();
        let mut text: Option<(u64, u64)> = None; // (vmaddr, fileoff) of __TEXT
        let mut main_off: Option<u64> = None;
        let mut thread_pc: Option<u64> = None;
        for i in 0..ncmds {
            if off.checked_add(8).is_none_or(|e| e > cmds_end) {
                bail!("FORMAT_MISMATCH: Mach-O declares {ncmds} load commands but only {i} fit in sizeofcmds ({sizeofcmds} bytes)");
            }
            let cmd = u32_at(off)?;
            let size = u32_at(off + 4)? as usize;
            if size < 8 || size % 8 != 0 || off.checked_add(size).is_none_or(|e| e > cmds_end) {
                bail!("FORMAT_MISMATCH: Mach-O load command {i} has cmdsize {size} (must be a positive multiple of 8 within sizeofcmds)");
            }
            let here = off;
            off += size;
            let off = here;
            match cmd {
                0x19 => {
                    // LC_SEGMENT_64
                    if size < 72 {
                        bail!("FORMAT_MISMATCH: LC_SEGMENT_64 {i} is too short");
                    }
                    let name: String = bytes[off + 8..off + 24].iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
                    let vmaddr = u64_at(off + 24)?;
                    let vmsize = u64_at(off + 32)?;
                    let fileoff = u64_at(off + 40)? as usize;
                    let filesize = u64_at(off + 48)? as usize;
                    let initprot = u32_at(off + 60)?;
                    if name == "__TEXT" {
                        text = Some((vmaddr, fileoff as u64));
                    }
                    if vmsize == 0 || initprot == 0 {
                        continue; // __PAGEZERO and other inaccessible reservations
                    }
                    let data = fileoff.checked_add(filesize).and_then(|e| bytes.get(fileoff..e)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: Mach-O segment {name} lies outside the file"))?.to_vec();
                    if filesize as u64 > vmsize {
                        bail!("FORMAT_MISMATCH: Mach-O segment {name} has filesize > vmsize");
                    }
                    let end = vmaddr.checked_add(vmsize).ok_or_else(|| anyhow!("FORMAT_MISMATCH: Mach-O segment {name} wraps the address space"))?;
                    let below_stack = end <= l.reserved_lo && vmaddr >= 0x1_0000 && !l.overlaps_import_table(vmaddr, end);
                    let above_stack = vmaddr >= l.reserved_hi && end <= 0x7fff_0000_0000;
                    if !(below_stack || above_stack) {
                        bail!("UNSUPPORTED_FEATURE: Mach-O segment {name} at [0x{vmaddr:x}, 0x{end:x}) overlaps memory Mukoz reserves");
                    }
                    if vmsize > 64 << 20 {
                        bail!("UNSUPPORTED_FEATURE: Mach-O segment {name} is larger than 64 MiB");
                    }
                    let (r, w, x) = (initprot & 1 != 0, initprot & 2 != 0, initprot & 4 != 0);
                    if x {
                        code_ranges.push((vmaddr, vmaddr + filesize as u64));
                    }
                    segments.push(Segment { addr: vmaddr, data, mem_size: vmsize, read: r, write: w, exec: x, label: format!("Mach-O {name} ({}{}{})", if r { "r" } else { "-" }, if w { "w" } else { "-" }, if x { "x" } else { "-" }) });
                }
                0x8000_0028 => main_off = Some(u64_at(off + 8)?), // LC_MAIN: entryoff
                0x5 => {
                    // LC_UNIXTHREAD: flavor, count, state
                    let flavor = u32_at(off + 8)?;
                    let pc = match (isa, flavor) {
                        (Isa::Aarch64, 6) => u64_at(off + 16 + 32 * 8)?, // ARM_THREAD_STATE64: x0..x28, fp, lr, sp, pc
                        (Isa::X86_64, 4) => u64_at(off + 16 + 16 * 8)?,  // x86_THREAD_STATE64: rax..r15, rip
                        _ => bail!("UNSUPPORTED_FEATURE: LC_UNIXTHREAD flavor {flavor}"),
                    };
                    thread_pc = Some(pc);
                }
                0xc | 0x18 | 0x8000_0018 | 0x8000_001f | 0x23 => bail!("UNRESOLVED_DEPENDENCY: Mach-O links a dylib (load command 0x{cmd:x}); dyld is not modeled"),
                0x8000_0034 => {
                    // LC_DYLD_CHAINED_FIXUPS: a header with a non-zero import count needs dyld.
                    let dataoff = u32_at(off + 8)? as usize;
                    let imports = u32_at(dataoff + 16)?;
                    if imports != 0 {
                        bail!("UNRESOLVED_DEPENDENCY: Mach-O has {imports} chained-fixup imports; dyld is not modeled");
                    }
                }
                c if c & 0x8000_0000 != 0 && !matches!(c, 0x8000_0022 | 0x8000_0033) => {
                    bail!("UNSUPPORTED_FEATURE: Mach-O load command 0x{c:x} is required for loading and not modeled")
                }
                _ => {} // symbols, UUID, build version, dylinker name, code signature, ...
            }
        }
        let (entry, main_call) = match (main_off, thread_pc) {
            (Some(o), _) => {
                let (vm, fo) = text.ok_or_else(|| anyhow!("FORMAT_MISMATCH: LC_MAIN without a __TEXT segment"))?;
                (vm.checked_add(o).and_then(|a| a.checked_sub(fo)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: LC_MAIN entryoff overflows"))?, true)
            }
            (None, Some(pc)) => (pc, false),
            (None, None) => bail!("FORMAT_MISMATCH: Mach-O has neither LC_MAIN nor LC_UNIXTHREAD"),
        };
        if code_ranges.is_empty() {
            bail!("FORMAT_MISMATCH: Mach-O has no executable segment");
        }
        if !code_ranges.iter().any(|(lo, hi)| entry >= *lo && entry < *hi) {
            bail!("FORMAT_MISMATCH: Mach-O entry 0x{entry:x} is not in an executable segment");
        }
        Ok(Image { segments, entry, code_ranges, modules: vec![Module { name: String::new(), base: 0, size: u64::MAX >> 1 }], monitors: Vec::new(), parts: Vec::new(), import_table_override: None, main_call })
    }
}

impl Image {
    /// One function of an ELF64 relocatable object (ET_REL), placed at the code base as a
    /// routine. Any relocation inside the function (a call to `memcpy`, a reference to read-only
    /// data, ...) is UNRESOLVED_DEPENDENCY: Mukoz does not link.
    pub fn elf_object(bytes: &[u8], isa: Isa, symbol: &str) -> Result<Image> {
        let get = |o: usize, n: usize| -> Result<&[u8]> { o.checked_add(n).and_then(|e| bytes.get(o..e)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: ELF object truncated at 0x{o:x}")) };
        let u16_at = |o: usize| -> Result<u64> { Ok(u16::from_le_bytes(get(o, 2)?.try_into()?) as u64) };
        let u32_at = |o: usize| -> Result<u64> { Ok(u32::from_le_bytes(get(o, 4)?.try_into()?) as u64) };
        let u64_at = |o: usize| -> Result<u64> { Ok(u64::from_le_bytes(get(o, 8)?.try_into()?)) };
        if bytes.get(..4) != Some(b"\x7fELF") {
            bail!("FORMAT_MISMATCH: not an ELF file");
        }
        if get(4, 2)? != [2, 1] {
            bail!("UNSUPPORTED_FEATURE: only 64-bit little-endian ELF");
        }
        if u16_at(16)? != 1 {
            bail!("FORMAT_MISMATCH: entry kind `object_symbol` needs a relocatable object (ET_REL)");
        }
        let want = match isa {
            Isa::X86_64 => 62,
            Isa::Aarch64 => 183,
        };
        if u16_at(18)? != want {
            bail!("FORMAT_MISMATCH: ELF e_machine {} does not match the target ISA", u16_at(18)?);
        }
        let shoff = u64_at(40)? as usize;
        let shentsize = u16_at(58)? as usize;
        let shnum = u16_at(60)? as usize;
        if shentsize < 64 {
            bail!("FORMAT_MISMATCH: e_shentsize {shentsize}");
        }
        let sh = |i: usize| -> Result<(u64, u64, usize, usize, u64, u64)> {
            let o = i.checked_mul(shentsize).and_then(|x| x.checked_add(shoff)).ok_or_else(|| anyhow!("FORMAT_MISMATCH: section header {i} overflows"))?;
            // (type, flags, offset, size, link, info)
            Ok((u32_at(o + 4)?, u64_at(o + 8)?, u64_at(o + 24)? as usize, u64_at(o + 32)? as usize, u32_at(o + 40)?, u32_at(o + 44)?))
        };
        let cstr = |o: usize| -> Result<String> {
            let tail = bytes.get(o..).ok_or_else(|| anyhow!("FORMAT_MISMATCH: string offset 0x{o:x} outside the file"))?;
            let n = tail.iter().position(|b| *b == 0).ok_or_else(|| anyhow!("FORMAT_MISMATCH: unterminated string"))?;
            Ok(String::from_utf8_lossy(&tail[..n]).into_owned())
        };
        let (symtab, strtab) = (0..shnum)
            .find_map(|i| sh(i).ok().filter(|h| h.0 == 2).map(|h| (h, h.4 as usize)))
            .ok_or_else(|| anyhow!("FORMAT_MISMATCH: no symbol table"))?;
        let str_off = sh(strtab)?.2;
        let mut found = None;
        let mut names = Vec::new();
        for k in 0..symtab.3 / 24 {
            let o = symtab.2 + 24 * k;
            let name = cstr(str_off + u32_at(o)? as usize)?;
            let info = get(o + 4, 1)?[0];
            let shndx = u16_at(o + 6)? as usize;
            if info & 0xf == 2 {
                names.push(name.clone());
            }
            if name == symbol && shndx != 0 && shndx < 0xff00 {
                found = Some((k, shndx, u64_at(o + 8)?, u64_at(o + 16)?));
            }
        }
        let Some((_, shndx, value, size)) = found else {
            bail!("BINDING_MISMATCH: symbol `{symbol}` is not defined in the object (functions: {})", names.join(", "));
        };
        let sec = sh(shndx)?;
        if sec.1 & 0x4 == 0 {
            bail!("BINDING_MISMATCH: symbol `{symbol}` is not in an executable section");
        }
        let len = if size > 0 { size as usize } else { sec.3.saturating_sub(value as usize) };
        let start = value as usize;
        if start.checked_add(len).is_none_or(|e| e > sec.3) {
            bail!("FORMAT_MISMATCH: symbol `{symbol}` extends past its section");
        }
        let code = get(sec.2 + start, len)?.to_vec();
        // Relocations applying to the function's bytes.
        let mut needs = Vec::new();
        for i in 0..shnum {
            let h = sh(i)?;
            if (h.0 == 4 || h.0 == 9) && h.5 as usize == shndx {
                let ent = if h.0 == 4 { 24 } else { 16 };
                let syms = sh(h.4 as usize)?;
                let sstr = sh(syms.4 as usize)?.2;
                for r in 0..h.3 / ent {
                    let o = h.2 + ent * r;
                    let off = u64_at(o)?;
                    if off >= value && off < value + len as u64 {
                        let sym = (u64_at(o + 8)? >> 32) as usize;
                        let so = syms.2 + 24 * sym;
                        let mut n = cstr(sstr + u32_at(so)? as usize)?;
                        if n.is_empty() {
                            n = format!("section {}", u16_at(so + 6)?);
                        }
                        needs.push(n);
                    }
                }
            }
        }
        if !needs.is_empty() {
            needs.sort();
            needs.dedup();
            bail!("UNRESOLVED_DEPENDENCY: `{symbol}` refers to {} through relocations; Mukoz does not link objects", needs.join(", "));
        }
        let mut img = Image::raw(&code, 0, &[], isa)?;
        img.modules = vec![Module { name: symbol.to_string(), base: layout(isa).code_base, size: len as u64 }];
        Ok(img)
    }
}

// ---------------------------------------------------------------- link files

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct LinkFile {
    schema: String,
    #[serde(default)]
    import_table_addr: Option<u64>,
    modules: Vec<ModuleFile>,
    #[serde(default)]
    imports: BTreeMap<String, String>,
    #[serde(default)]
    monitors: BTreeMap<String, String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ModuleFile {
    name: String,
    path: String,
    #[serde(default)]
    exports: BTreeMap<String, u64>,
}

pub struct LinkOptions<'a> {
    /// Replace the file of the module that holds the entry symbol (`--artifact`).
    pub entry_override: Option<&'a Path>,
    /// Replace any module's file (`--module name=path`).
    pub module_overrides: &'a [(String, PathBuf)],
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !s.starts_with(|c: char| c.is_ascii_digit())
}

fn resolve_import_table_addr(explicit: Option<u64>, l: &Layout) -> Result<u64> {
    const USER_ADDR_MAX: u64 = 1 << 47;
    let Some(addr) = explicit else {
        return Ok(l.import_table);
    };
    if addr < 0x1_0000 {
        bail!("LINK_ERROR: import_table_addr 0x{addr:x} must be >= 0x10000");
    }
    if !addr.is_multiple_of(l.page) {
        bail!("LINK_ERROR: import_table_addr 0x{addr:x} is not a multiple of page size 0x{:x}", l.page);
    }
    let span = l.page_up(IMPORT_SLOTS * 8);
    let end = addr.checked_add(span).ok_or_else(|| anyhow!("LINK_ERROR: import_table_addr 0x{addr:x} wraps the address space"))?;
    if end > USER_ADDR_MAX {
        bail!("LINK_ERROR: import_table_addr [0x{addr:x}, 0x{end:x}) exceeds user address limit 0x{USER_ADDR_MAX:x}");
    }
    let mod_hi = l.code_base + MAX_MODULES as u64 * MODULE_STRIDE;
    if addr < mod_hi && end > l.code_base {
        bail!("LINK_ERROR: import_table_addr [0x{addr:x}, 0x{end:x}) overlaps module range [0x{:x}, 0x{mod_hi:x})", l.code_base);
    }
    if (addr < l.reserved_hi && end > l.reserved_lo) || (addr < l.data_base + l.page && end > l.data_base) {
        bail!("LINK_ERROR: import_table_addr [0x{addr:x}, 0x{end:x}) overlaps reserved runtime memory");
    }
    Ok(addr)
}

/// Load a link file: map modules, fill the import table, prepare monitors.
/// Returns the image and the path of every module file actually used.
pub fn link(path: &Path, entry_symbol: &str, isa: Isa, opts: &LinkOptions, isa_regs: &dyn Fn(Isa, &str) -> bool) -> Result<(Image, Vec<(String, PathBuf)>)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading link file {}", path.display()))?;
    let f: LinkFile = toml::from_str(&text).with_context(|| format!("validating link file {}", path.display()))?;
    if f.schema != "mukoz.link/1" {
        bail!("unsupported link schema `{}`", f.schema);
    }
    if f.modules.is_empty() || f.modules.len() > MAX_MODULES {
        bail!("LINK_ERROR: a link file needs 1..={MAX_MODULES} modules");
    }
    let import_table_addr = resolve_import_table_addr(f.import_table_addr, layout(isa))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let (entry_mod, entry_sym) = entry_symbol.split_once('.').ok_or_else(|| anyhow!("LINK_ERROR: entry symbol `{entry_symbol}` must be `module.symbol`"))?;
    let mut segments = Vec::new();
    let mut modules = Vec::new();
    let mut code_ranges = Vec::new();
    let mut symbols: BTreeMap<String, u64> = BTreeMap::new();
    let mut used = Vec::new();
    let mut parts = Vec::new();
    for (i, m) in f.modules.iter().enumerate() {
        if !valid_name(&m.name) || modules.iter().any(|x: &Module| x.name == m.name) {
            bail!("LINK_ERROR: module name `{}` is invalid or repeated (letters, digits, _)", m.name);
        }
        let file = if let Some((_, p)) = opts.module_overrides.iter().find(|(n, _)| n == &m.name) {
            p.clone()
        } else if m.name == entry_mod && opts.entry_override.is_some() {
            opts.entry_override.unwrap().to_path_buf()
        } else {
            dir.join(&m.path)
        };
        let code = std::fs::read(&file).with_context(|| format!("module `{}`: {}", m.name, file.display()))?;
        if code.is_empty() || code.len() as u64 > MODULE_STRIDE {
            bail!("LINK_ERROR: module `{}` is {} bytes (1..={} allowed)", m.name, code.len(), MODULE_STRIDE);
        }
        let base = layout(isa).code_base + i as u64 * MODULE_STRIDE;
        for (sym, off) in &m.exports {
            if !valid_name(sym) {
                bail!("LINK_ERROR: export `{sym}` of `{}` is not a valid name", m.name);
            }
            if *off >= code.len() as u64 {
                bail!("LINK_ERROR: export `{}.{sym}` at offset {off} is outside the module ({} bytes)", m.name, code.len());
            }
            symbols.insert(format!("{}.{sym}", m.name), base + off);
        }
        parts.push((m.name.clone(), crate::spec::sha256_hex(&code)));
        code_ranges.push((base, base + code.len() as u64));
        modules.push(Module { name: m.name.clone(), base, size: code.len() as u64 });
        segments.push(Segment { addr: base, mem_size: code.len() as u64, data: code, read: true, write: false, exec: true, label: format!("module `{}` (read-only)", m.name) });
        used.push((m.name.clone(), file));
    }
    let mut table = vec![0u8; (IMPORT_SLOTS * 8) as usize];
    let mut max_slot = 0;
    for (slot, sym) in &f.imports {
        let k: u64 = slot.parse().map_err(|_| anyhow!("LINK_ERROR: import slot `{slot}` is not a number"))?;
        if k >= IMPORT_SLOTS {
            bail!("LINK_ERROR: import slot {k} is beyond {}", IMPORT_SLOTS - 1);
        }
        let a = *symbols.get(sym).ok_or_else(|| anyhow!("LINK_ERROR: import slot {k} names `{sym}`, which no module exports (known: {:?})", symbols.keys().collect::<Vec<_>>()))?;
        table[(k * 8) as usize..(k * 8 + 8) as usize].copy_from_slice(&a.to_le_bytes());
        max_slot = max_slot.max(k + 1);
    }
    if !f.imports.is_empty() {
        segments.push(Segment { addr: import_table_addr, mem_size: IMPORT_SLOTS * 8, data: table, read: true, write: false, exec: false, label: "import table (read-only)".into() });
    }
    let entry = *symbols.get(entry_symbol).ok_or_else(|| anyhow!("LINK_ERROR: entry symbol `{entry_symbol}` is not exported (module `{entry_mod}`, symbol `{entry_sym}`)"))?;
    let mut monitors = Vec::new();
    for (sym, suite_path) in &f.monitors {
        let addr = *symbols.get(sym).ok_or_else(|| anyhow!("LINK_ERROR: monitor for `{sym}`, which no module exports"))?;
        let suite = Suite::load(&dir.join(suite_path)).with_context(|| format!("monitor `{sym}`"))?;
        let contract = Contract::load(&suite.contract_path).with_context(|| format!("monitor `{sym}`"))?;
        let binding = Binding::load(&suite.binding_path, &contract, isa_regs).with_context(|| format!("monitor `{sym}`"))?;
        if binding.target.isa != isa || binding.target.is_process() {
            bail!("LINK_ERROR: monitor `{sym}` must use a routine binding for the same ISA");
        }
        monitors.push(plan_monitor(sym, addr, contract, binding)?);
    }
    let _ = max_slot;
    Ok((Image { segments, entry, code_ranges, modules, monitors, parts, import_table_override: f.import_table_addr, main_call: false }, used))
}

/// Work out how to recover the callee's contract values from registers and memory at the call.
fn plan_monitor(sym: &str, addr: u64, contract: Contract, binding: Binding) -> Result<Monitor> {
    let ty_of = |key: &str| -> Option<Ty> {
        let (p, n) = key.split_once('.')?;
        match p {
            "input" => contract.inputs.get(n).map(|v| v.ty),
            "before" => contract.state.get(n).map(|v| v.ty),
            _ => None,
        }
    };
    let unsupported = |what: String| anyhow!("MONITOR_UNSUPPORTED: `{sym}`: {what}; monitors recover values only from `input.x`, `len(input.b)` and `addr(region)` arguments");
    if !binding.patches.is_empty() {
        return Err(unsupported("its binding has [[patch]] entries, which a monitored module's fixed code cannot carry".into()));
    }
    let mut args = Vec::new();
    let mut known: Vec<String> = Vec::new();
    let mut lens: Vec<String> = Vec::new();
    for (reg, e) in &binding.arguments {
        let src = match e {
            Expr::Path(p) if p.len() == 2 => {
                let key = p.join(".");
                match ty_of(&key) {
                    Some(t @ (Ty::Bv(_) | Ty::Bool)) => {
                        known.push(key.clone());
                        ArgSrc::Value(key, t)
                    }
                    _ => return Err(unsupported(format!("argument {reg} = {key}"))),
                }
            }
            Expr::Call(f, a) if f == "len" && a.len() == 1 => match &a[0] {
                Expr::Path(p) if p.len() == 2 && ty_of(&p.join(".")) == Some(Ty::Bytes) => {
                    lens.push(p.join("."));
                    ArgSrc::Len(p.join("."))
                }
                _ => return Err(unsupported(format!("argument {reg}"))),
            },
            Expr::Call(f, a) if f == "addr" && a.len() == 1 => match &a[0] {
                Expr::Path(p) if p.len() == 1 => ArgSrc::Addr(p[0].clone()),
                _ => return Err(unsupported(format!("argument {reg}"))),
            },
            other => return Err(unsupported(format!("argument {reg} = {other}"))),
        };
        args.push((reg.clone(), src));
    }
    let mut regions = Vec::new();
    for r in &binding.regions {
        if !args.iter().any(|(_, a)| matches!(a, ArgSrc::Addr(n) if n == &r.name)) {
            return Err(unsupported(format!("region `{}` is not passed as addr(...)", r.name)));
        }
        let var = match &r.init {
            None => None,
            Some(Expr::Path(p)) if p.len() == 2 && ty_of(&p.join(".")) == Some(Ty::Bytes) => Some(p.join(".")),
            Some(e) => return Err(unsupported(format!("region `{}` init = {e}", r.name))),
        };
        let size_from_len = match &r.size {
            Expr::Call(f, a) if f == "len" && a.len() == 1 => match &a[0] {
                Expr::Path(p) if lens.contains(&p.join(".")) => Some(p.join(".")),
                _ => None,
            },
            _ => None,
        };
        if size_from_len.is_none() && r.monitor_size.is_none() {
            return Err(unsupported(format!(
                "the size of region `{}` cannot be recovered from the arguments; add `monitor_size = \"<expr over the arguments>\"` to the region",
                r.name
            )));
        }
        if let Some(v) = &var {
            known.push(v.clone());
        }
        regions.push(RegionPlan { name: r.name.clone(), var, size_from_len, size_expr: if r.monitor_size.is_some() { r.monitor_size.clone() } else { None }, observe: r.observe_state.clone() });
    }
    // Regions sized by a length argument first, so monitor_size expressions can use their contents.
    regions.sort_by_key(|r| r.size_from_len.is_none());
    // Only variables the contract's conditions read must be recovered: an input that no
    // requires/ensures mentions only parameterizes the suite's generator (e.g. the parts a
    // derived, well-formed buffer is built from) and plays no part in judging a call.
    let mut used = Vec::new();
    for c in contract.requires.iter().chain(&contract.ensures) {
        crate::plan::collect_paths(&c.expr, &mut used);
    }
    for k in contract.inputs.keys().map(|k| format!("input.{k}")).chain(contract.state.keys().map(|k| format!("before.{k}"))) {
        if !known.contains(&k) && used.contains(&k) {
            return Err(unsupported(format!("`{k}` is not recovered from any argument or region")));
        }
    }
    Ok(Monitor { symbol: sym.to_string(), addr, contract, binding, args, regions })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_import_table_addr_defaults_and_validates() {
        let a64 = layout(Isa::Aarch64);
        assert_eq!(resolve_import_table_addr(None, a64).unwrap(), a64.import_table);
        assert_eq!(resolve_import_table_addr(Some(0x80_000f_0000), a64).unwrap(), 0x80_000f_0000);
        assert!(resolve_import_table_addr(Some(0), a64).is_err());
        assert!(resolve_import_table_addr(Some(0x4000), a64).is_err());
        assert!(resolve_import_table_addr(Some(0x80_000f_0004), a64).is_err());
        assert!(resolve_import_table_addr(Some(0x80_0010_0000), a64).is_err());
        assert!(resolve_import_table_addr(Some(0x80_0400_0000), a64).is_err());
        assert!(resolve_import_table_addr(Some(0x8000_0000_0000), a64).is_err());
        assert!(resolve_import_table_addr(Some(0x7000_0000_0000_0000), a64).is_err());
        assert!(resolve_import_table_addr(Some(u64::MAX - 0x3fff), a64).is_err());

        let x64 = layout(Isa::X86_64);
        assert_eq!(resolve_import_table_addr(None, x64).unwrap(), x64.import_table);
        assert_eq!(resolve_import_table_addr(Some(0x000f_0000), x64).unwrap(), 0x000f_0000);
        assert_eq!(resolve_import_table_addr(Some(0x000e_0000), x64).unwrap(), 0x000e_0000);
        assert!(resolve_import_table_addr(Some(0), x64).is_err());
        assert!(resolve_import_table_addr(Some(0x1000), x64).is_err());
        assert!(resolve_import_table_addr(Some(0x000f_0800), x64).is_err());
        assert!(resolve_import_table_addr(Some(0x0010_0000), x64).is_err());
        assert!(resolve_import_table_addr(Some(0x0dea_0000), x64).is_err());
        assert!(resolve_import_table_addr(Some(0x1000_0000), x64).is_err());
        assert!(resolve_import_table_addr(Some(0x8000_0000_0000), x64).is_err());
    }
}
