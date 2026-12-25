//! ELF64 AArch64 loader and initial Linux process stack builder.
//!
//! Supports static `ET_EXEC` images and `ET_DYN` images (used for the dynamic
//! linker / PIE executables). Every field is bounds-checked before a single
//! guest page is mapped, so malformed input cannot leave a half-loaded address
//! space behind.

#![forbid(unsafe_code)]

use dinoe_abi::{PAGE_SIZE, PAGE_SIZE_U64};
use dinoe_mem::{GuestMemory, MemError, Prot};
use thiserror::Error;

const ELF_HEADER_LEN: usize = 64;
const PROGRAM_HEADER_LEN: usize = 56;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const EM_AARCH64: u16 = 183;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const MAX_PROGRAM_HEADERS: usize = 256;
const MAX_INTERP_LEN: usize = 4096;

/// Auxiliary vector key pointing to the program headers (`AT_PHDR`).
pub const AT_PHDR: u64 = 3;
/// Auxiliary vector key giving the program header entry size (`AT_PHENT`).
pub const AT_PHENT: u64 = 4;
/// Auxiliary vector key giving the program header count (`AT_PHNUM`).
pub const AT_PHNUM: u64 = 5;
/// Auxiliary vector key for the page size (`AT_PAGESZ`).
pub const AT_PAGESZ: u64 = 6;
/// Auxiliary vector key giving the interpreter base (`AT_BASE`).
pub const AT_BASE: u64 = 7;
/// Auxiliary vector key giving the main program entry (`AT_ENTRY`).
pub const AT_ENTRY: u64 = 9;
/// Auxiliary vector key pointing to the platform string (`AT_PLATFORM`).
pub const AT_PLATFORM: u64 = 15;
/// Auxiliary vector key pointing to 16 random bytes (`AT_RANDOM`).
pub const AT_RANDOM: u64 = 25;
/// Auxiliary vector key pointing to the executable path (`AT_EXECFN`).
pub const AT_EXECFN: u64 = 31;

/// Errors produced while validating or loading an ELF image.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ElfError {
    /// File is smaller than the ELF64 header.
    #[error("ELF image is truncated")]
    TooSmall,
    /// `e_ident[0..4]` is not `\x7fELF`.
    #[error("bad ELF magic")]
    BadMagic,
    /// ELF class other than `ELFCLASS64`.
    #[error("unsupported ELF class {0}")]
    UnsupportedClass(u8),
    /// Byte order other than little-endian.
    #[error("unsupported ELF endianness {0}")]
    UnsupportedEndianness(u8),
    /// ELF version other than `EV_CURRENT`.
    #[error("unsupported ELF version {0}")]
    UnsupportedVersion(u8),
    /// `e_type` is not supported by this loader entry point.
    #[error("unsupported ELF type {0}")]
    UnsupportedType(u16),
    /// `e_machine` other than `EM_AARCH64`.
    #[error("unsupported ELF machine {0}")]
    UnsupportedMachine(u16),
    /// `e_phnum` is zero.
    #[error("ELF has no program headers")]
    NoProgramHeaders,
    /// `e_phnum` exceeds the loader's defensive limit.
    #[error("ELF has too many program headers")]
    TooManyProgramHeaders,
    /// `e_phentsize` is not 56.
    #[error("invalid program header size {0}")]
    InvalidProgramHeaderSize(u16),
    /// Program header table extends past the end of the file.
    #[error("program header table is out of bounds")]
    ProgramHeadersOutOfBounds,
    /// A `PT_LOAD` segment has inconsistent or overflowing fields.
    #[error("invalid PT_LOAD segment {0}")]
    InvalidSegment(usize),
    /// Segment file data extends past the end of the file.
    #[error("segment data is outside the ELF file")]
    SegmentOutOfFile,
    /// The declared segment alignment is invalid or inconsistent with the offset.
    #[error("segment {0} has an invalid alignment")]
    BadSegmentAlignment(usize),
    /// A segment is both writable and executable.
    #[error("segment at 0x{0:x} is writable and executable")]
    WritableExecutableSegment(u64),
    /// Two segments touch the same page.
    #[error("segment at 0x{0:x} overlaps another segment")]
    OverlappingSegments(u64),
    /// No `PT_LOAD` segment was present.
    #[error("ELF has no loadable segments")]
    NoLoadableSegment,
    /// Entry point is not inside an executable segment.
    #[error("entry point 0x{0:x} is not executable")]
    EntryNotExecutable(u64),
    /// A `PT_DYNAMIC`/`PT_INTERP` string is malformed.
    #[error("invalid PT_INTERP string")]
    InvalidInterp,
    /// A requested `ET_DYN` load base is zero, unaligned, or out of range.
    #[error("invalid ELF load base 0x{0:x}")]
    InvalidLoadBase(u64),
    /// The sum of loadable segment pages exceeds the caller's page budget.
    #[error("ELF image exceeds the page budget")]
    ImageTooLarge,
    /// Guest memory rejected a mapping or write.
    #[error("guest memory error: {0}")]
    Memory(#[from] MemError),
    /// The stack region is too small for the initial argument/environment data.
    #[error("stack region is too small")]
    StackTooSmall,
    /// A string could not be placed inside the stack region.
    #[error("initial stack overflows the stack region")]
    StackOverflow,
}

/// Result of loading an ELF image into a guest address space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedElf {
    /// Initial program counter (absolute; includes the load bias for `ET_DYN`).
    pub entry: u64,
    /// Lowest loaded byte address.
    pub image_start: u64,
    /// Highest loaded byte address (exclusive, not page-rounded).
    pub image_end: u64,
    /// First page-aligned address after the image; the initial `brk(0)`.
    pub brk_floor: u64,
    /// Load bias (0 for `ET_EXEC`, the chosen base for `ET_DYN`).
    pub base: u64,
    /// Absolute address of the program header table in memory (0 if not mapped).
    pub phdr: u64,
    /// Program header entry size (56).
    pub phentsize: u16,
    /// Number of program headers.
    pub phnum: u16,
    /// `PT_INTERP` path (without the trailing NUL) when the image is dynamic.
    pub interp: Option<Vec<u8>>,
}

/// Validate and load an `ET_EXEC` ELF64 AArch64 image into `mem`.
///
/// The load is transactional: all headers and segments are validated first,
/// and pages mapped by this call are unmapped if a later mapping fails.
pub fn load_elf(mem: &mut GuestMemory, bytes: &[u8]) -> Result<LoadedElf, ElfError> {
    load_impl(mem, bytes, None, usize::MAX)
}

/// Validate and load an `ET_EXEC` image, rejecting it before mapping anything
/// if its loadable segments need more than `max_pages` 4 KiB pages.
pub fn load_elf_bounded(
    mem: &mut GuestMemory,
    bytes: &[u8],
    max_pages: usize,
) -> Result<LoadedElf, ElfError> {
    load_impl(mem, bytes, None, max_pages)
}

/// Validate and load an `ET_DYN` ELF64 AArch64 image at `base` (a non-zero
/// page-aligned load bias). Used for the dynamic linker and PIE executables.
///
/// The load is transactional with the same guarantees as [`load_elf`].
pub fn load_elf_dyn(mem: &mut GuestMemory, bytes: &[u8], base: u64) -> Result<LoadedElf, ElfError> {
    load_elf_dyn_bounded(mem, bytes, base, usize::MAX)
}

/// Bounded variant of [`load_elf_dyn`]. Rejects an image whose loadable
/// segments need more than `max_pages` 4 KiB pages before mapping anything.
pub fn load_elf_dyn_bounded(
    mem: &mut GuestMemory,
    bytes: &[u8],
    base: u64,
    max_pages: usize,
) -> Result<LoadedElf, ElfError> {
    if base < PAGE_SIZE_U64 || !base.is_multiple_of(PAGE_SIZE_U64) || base >= (1u64 << 48) {
        return Err(ElfError::InvalidLoadBase(base));
    }
    load_impl(mem, bytes, Some(base), max_pages)
}

fn load_impl(
    mem: &mut GuestMemory,
    bytes: &[u8],
    dyn_base: Option<u64>,
    max_pages: usize,
) -> Result<LoadedElf, ElfError> {
    if bytes.len() < ELF_HEADER_LEN {
        return Err(ElfError::TooSmall);
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err(ElfError::BadMagic);
    }
    if bytes[4] != 2 {
        return Err(ElfError::UnsupportedClass(bytes[4]));
    }
    if bytes[5] != 1 {
        return Err(ElfError::UnsupportedEndianness(bytes[5]));
    }
    if bytes[6] != 1 {
        return Err(ElfError::UnsupportedVersion(bytes[6]));
    }
    let e_type = u16_at(bytes, 16)?;
    let bias = match (e_type, dyn_base) {
        (ET_EXEC, None) => 0u64,
        (ET_DYN, Some(base)) => base,
        (_, _) => return Err(ElfError::UnsupportedType(e_type)),
    };
    let e_machine = u16_at(bytes, 18)?;
    if e_machine != EM_AARCH64 {
        return Err(ElfError::UnsupportedMachine(e_machine));
    }
    if u32_at(bytes, 20)? != 1 {
        return Err(ElfError::UnsupportedVersion(0));
    }
    let entry_file = u64_at(bytes, 24)?;
    let phoff = u64_at(bytes, 32)?;
    let phentsize = u16_at(bytes, 54)?;
    let phnum = u16_at(bytes, 56)?;
    if phnum == 0 {
        return Err(ElfError::NoProgramHeaders);
    }
    if usize::from(phnum) > MAX_PROGRAM_HEADERS {
        return Err(ElfError::TooManyProgramHeaders);
    }
    if phentsize as usize != PROGRAM_HEADER_LEN {
        return Err(ElfError::InvalidProgramHeaderSize(phentsize));
    }
    let phoff_usize = usize::try_from(phoff).map_err(|_| ElfError::ProgramHeadersOutOfBounds)?;
    let table_len = usize::from(phnum)
        .checked_mul(PROGRAM_HEADER_LEN)
        .ok_or(ElfError::ProgramHeadersOutOfBounds)?;
    let table_end = phoff_usize
        .checked_add(table_len)
        .ok_or(ElfError::ProgramHeadersOutOfBounds)?;
    if table_end > bytes.len() {
        return Err(ElfError::ProgramHeadersOutOfBounds);
    }

    struct Segment {
        vaddr: u64, // absolute (bias applied)
        offset: u64,
        filesz: u64,
        memsz: u64,
        prot: Prot,
        page_start: u64,
        page_end: u64,
        file_start: usize,
        file_end: usize,
        map_len: usize,
    }

    let mut segments: Vec<Segment> = Vec::new();
    let mut load_ranges: Vec<(u64, u64)> = Vec::new();
    let mut entry_ok = false;
    let mut phdr_file: Option<u64> = None;
    let mut interp: Option<Vec<u8>> = None;
    for index in 0..usize::from(phnum) {
        let ph = phoff_usize + index * PROGRAM_HEADER_LEN;
        let p_type = u32_at(bytes, ph)?;
        let flags = u32_at(bytes, ph + 4)?;
        let offset = u64_at(bytes, ph + 8)?;
        let vaddr_file = u64_at(bytes, ph + 16)?;
        let filesz = u64_at(bytes, ph + 32)?;
        let memsz = u64_at(bytes, ph + 40)?;
        let align = u64_at(bytes, ph + 48)?;
        match p_type {
            PT_LOAD => {}
            PT_INTERP => {
                if interp.is_some() {
                    return Err(ElfError::InvalidInterp);
                }
                let filesz_usize = usize::try_from(filesz).map_err(|_| ElfError::InvalidInterp)?;
                if filesz == 0 || filesz_usize > MAX_INTERP_LEN {
                    return Err(ElfError::InvalidInterp);
                }
                let start = usize::try_from(offset).map_err(|_| ElfError::InvalidInterp)?;
                let end = start
                    .checked_add(filesz_usize)
                    .ok_or(ElfError::InvalidInterp)?;
                let raw = bytes.get(start..end).ok_or(ElfError::InvalidInterp)?;
                if raw.last() != Some(&0) {
                    return Err(ElfError::InvalidInterp);
                }
                let text = &raw[..raw.len() - 1];
                if text.is_empty() || text.contains(&0) {
                    return Err(ElfError::InvalidInterp);
                }
                interp = Some(text.to_vec());
                continue;
            }
            PT_PHDR => {
                let phdr_vaddr = u64_at(bytes, ph + 16)?;
                phdr_file = Some(phdr_vaddr);
                continue;
            }
            _ => continue,
        }

        if filesz > memsz || memsz == 0 {
            return Err(ElfError::InvalidSegment(index));
        }
        let vaddr = bias
            .checked_add(vaddr_file)
            .ok_or(ElfError::InvalidSegment(index))?;
        let vaddr_end = vaddr
            .checked_add(memsz)
            .ok_or(ElfError::InvalidSegment(index))?;
        if vaddr < PAGE_SIZE_U64 || vaddr_end > (1u64 << 48) {
            return Err(ElfError::InvalidSegment(index));
        }
        if align > 1 && (!align.is_power_of_two() || align > PAGE_SIZE_U64 * 1024) {
            return Err(ElfError::BadSegmentAlignment(index));
        }
        if align > 1 && (vaddr_file % PAGE_SIZE_U64) != (offset % PAGE_SIZE_U64) {
            return Err(ElfError::BadSegmentAlignment(index));
        }
        let file_end = offset
            .checked_add(filesz)
            .ok_or(ElfError::InvalidSegment(index))?;
        if file_end > bytes.len() as u64 {
            return Err(ElfError::SegmentOutOfFile);
        }
        let file_start = usize::try_from(offset).map_err(|_| ElfError::SegmentOutOfFile)?;
        let file_end_usize = usize::try_from(file_end).map_err(|_| ElfError::SegmentOutOfFile)?;
        if flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err(ElfError::InvalidSegment(index));
        }
        if flags & PF_W != 0 && flags & PF_X != 0 {
            return Err(ElfError::WritableExecutableSegment(vaddr));
        }
        let prot = prot_from_flags(flags);
        let page_start = vaddr & !(PAGE_SIZE_U64 - 1);
        let page_end = align_up_u64(vaddr_end)?;
        let map_len =
            usize::try_from(page_end - page_start).map_err(|_| ElfError::ImageTooLarge)?;
        if entry_file >= vaddr_file
            && entry_file < vaddr_file.saturating_add(memsz)
            && flags & PF_X != 0
        {
            entry_ok = true;
        }
        load_ranges.push((vaddr, vaddr.saturating_add(filesz)));
        segments.push(Segment {
            vaddr,
            offset,
            filesz,
            memsz,
            prot,
            page_start,
            page_end,
            file_start,
            file_end: file_end_usize,
            map_len,
        });
    }

    if segments.is_empty() {
        return Err(ElfError::NoLoadableSegment);
    }
    if !entry_ok {
        return Err(ElfError::EntryNotExecutable(entry_file));
    }
    let entry = bias
        .checked_add(entry_file)
        .ok_or(ElfError::InvalidLoadBase(bias))?;

    // Check for overlapping pages before mapping anything.
    let mut ordered: Vec<&Segment> = segments.iter().collect();
    ordered.sort_by_key(|s| s.page_start);
    for pair in ordered.windows(2) {
        if pair[1].page_start < pair[0].page_end {
            return Err(ElfError::OverlappingSegments(pair[1].page_start));
        }
    }
    let mut required_pages = 0usize;
    for seg in &ordered {
        let pages = usize::try_from((seg.page_end - seg.page_start) / PAGE_SIZE_U64)
            .map_err(|_| ElfError::ImageTooLarge)?;
        required_pages = required_pages
            .checked_add(pages)
            .ok_or(ElfError::ImageTooLarge)?;
    }
    if required_pages > max_pages {
        return Err(ElfError::ImageTooLarge);
    }

    // Locate the program header table in memory: PT_PHDR when present, else
    // the PT_LOAD segment that maps e_phoff. Validate that a declared PT_PHDR
    // actually lies inside a mapped readable segment.
    let phdr = if let Some(v) = phdr_file {
        let abs = bias.checked_add(v).ok_or(ElfError::InvalidSegment(0))?;
        let mapped = ordered.iter().any(|seg| {
            abs >= seg.vaddr
                && abs < seg.vaddr.saturating_add(seg.filesz)
                && seg.prot.contains(Prot::READ)
        });
        if !mapped {
            return Err(ElfError::InvalidSegment(0));
        }
        abs
    } else {
        let mut found = 0u64;
        for seg in &ordered {
            let file_start = seg.offset;
            let file_end = seg.offset.saturating_add(seg.filesz);
            if phoff >= file_start && (phoff + table_len as u64) <= file_end {
                let delta = phoff - file_start;
                found = seg
                    .vaddr
                    .checked_add(delta)
                    .ok_or(ElfError::InvalidSegment(0))?;
                break;
            }
        }
        found
    };

    // Map everything from page_start to page_end with the segment protection.
    // Map and copy, rolling back the whole image if any step fails.
    let mut mapped: Vec<(u64, usize)> = Vec::new();
    let mut result: Result<(), ElfError> = Ok(());
    for seg in &ordered {
        let len = seg.map_len;
        if let Err(err) = mem.map(seg.page_start, len, Prot::READ_WRITE) {
            result = Err(ElfError::Memory(err));
            break;
        }
        mapped.push((seg.page_start, len));
        if seg.filesz > 0 {
            let start = seg.file_start;
            let end = seg.file_end;
            if let Err(err) = mem.write(seg.vaddr, &bytes[start..end]) {
                result = Err(ElfError::Memory(err));
                break;
            }
        }
        if let Err(err) = mem.protect(seg.page_start, len, seg.prot) {
            result = Err(ElfError::Memory(err));
            break;
        }
    }
    if let Err(err) = result {
        for (start, len) in mapped {
            let _ = mem.unmap(start, len);
        }
        return Err(err);
    }

    let image_start = ordered.iter().map(|s| s.page_start).min().unwrap_or(entry);
    let image_end = ordered
        .iter()
        .map(|s| s.vaddr + s.memsz)
        .max()
        .unwrap_or(entry);
    let brk_floor = align_up_u64(image_end)?;
    Ok(LoadedElf {
        entry,
        image_start,
        image_end,
        brk_floor,
        base: bias,
        phdr,
        phentsize,
        phnum,
        interp,
    })
}

/// Specification for the initial Linux AArch64 process stack.
#[derive(Debug, Clone, Copy)]
pub struct StackSpec<'a> {
    /// Page-aligned bottom of the stack region.
    pub base: u64,
    /// Size of the stack region in bytes (must be a non-zero multiple of the page size).
    pub size: usize,
    /// Argument strings; `argv[0]` is the program name.
    pub argv: &'a [Vec<u8>],
    /// Environment strings in `KEY=VALUE` form.
    pub envp: &'a [Vec<u8>],
    /// Auxiliary vector pairs. Entries with `AT_RANDOM`, `AT_EXECFN`, or
    /// `AT_PLATFORM` keys and a zero value are filled in by [`setup_stack`].
    pub auxv: &'a [(u64, u64)],
    /// 16 bytes placed on the stack and referenced by `AT_RANDOM`.
    pub random: [u8; 16],
}

/// Build the Linux initial stack and return the initial stack pointer.
///
/// At entry, `sp` points to `argc`, followed by `argv` pointers, a null
/// terminator, `envp` pointers, a null terminator, and the `auxv` pairs.
/// The returned `sp` is 16-byte aligned as required by the AArch64 ABI.
pub fn setup_stack(mem: &mut GuestMemory, spec: &StackSpec<'_>) -> Result<u64, ElfError> {
    if spec.size == 0
        || !spec.size.is_multiple_of(PAGE_SIZE)
        || spec.base == 0
        || !spec.base.is_multiple_of(PAGE_SIZE_U64)
    {
        if !spec.base.is_multiple_of(PAGE_SIZE_U64) {
            return Err(ElfError::Memory(MemError::Unaligned(spec.base)));
        }
        return Err(ElfError::StackTooSmall);
    }
    let top = spec
        .base
        .checked_add(spec.size as u64)
        .ok_or(ElfError::StackTooSmall)?;

    // First pass: plan every byte before touching guest memory, so a rejected
    // stack leaves the address space untouched.
    let mut cursor = top - 16;
    let random_addr = cursor;
    cursor -= 16;
    let mut placements: Vec<(u64, &[u8])> = Vec::new();
    let mut argv_addrs = Vec::with_capacity(spec.argv.len());
    let mut env_addrs = Vec::with_capacity(spec.envp.len());
    for arg in spec.argv {
        let len = arg.len() as u64 + 1;
        cursor = cursor.checked_sub(len).ok_or(ElfError::StackTooSmall)?;
        if cursor < spec.base {
            return Err(ElfError::StackTooSmall);
        }
        argv_addrs.push((cursor, arg.as_slice()));
    }
    for env in spec.envp {
        let len = env.len() as u64 + 1;
        cursor = cursor.checked_sub(len).ok_or(ElfError::StackTooSmall)?;
        if cursor < spec.base {
            return Err(ElfError::StackTooSmall);
        }
        env_addrs.push((cursor, env.as_slice()));
    }
    placements.extend(argv_addrs.iter().map(|(addr, s)| (*addr, *s)));
    placements.extend(env_addrs.iter().map(|(addr, s)| (*addr, *s)));
    const PLATFORM: &[u8] = b"aarch64";
    let need_platform = spec
        .auxv
        .iter()
        .any(|(key, value)| *key == AT_PLATFORM && *value == 0);
    let platform_addr = if need_platform {
        let len = PLATFORM.len() as u64 + 1;
        cursor = cursor.checked_sub(len).ok_or(ElfError::StackTooSmall)?;
        if cursor < spec.base {
            return Err(ElfError::StackTooSmall);
        }
        placements.push((cursor, PLATFORM));
        cursor
    } else {
        0
    };

    let mut words: Vec<u64> = Vec::new();
    words.push(spec.argv.len() as u64);
    words.extend(argv_addrs.iter().map(|(addr, _)| *addr));
    words.push(0);
    words.extend(env_addrs.iter().map(|(addr, _)| *addr));
    words.push(0);
    let execfn_ptr = argv_addrs.first().map_or(0, |(addr, _)| *addr);
    for &(key, value) in spec.auxv {
        let value = match key {
            AT_RANDOM if value == 0 => random_addr,
            AT_EXECFN if value == 0 => execfn_ptr,
            AT_PLATFORM if value == 0 => platform_addr,
            _ => value,
        };
        words.push(key);
        words.push(value);
    }
    if !spec.auxv.iter().any(|(key, _)| *key == 0) {
        words.push(0);
        words.push(0);
    }
    let words_bytes = (words.len() as u64)
        .checked_mul(8)
        .ok_or(ElfError::StackTooSmall)?;
    let mut sp = cursor
        .checked_sub(words_bytes)
        .ok_or(ElfError::StackTooSmall)?;
    sp &= !0xF;
    if sp < spec.base {
        return Err(ElfError::StackTooSmall);
    }

    // Second pass: map and populate.
    mem.map(spec.base, spec.size, Prot::READ_WRITE)?;
    for (addr, s) in placements {
        mem.write(addr, s)?;
        mem.write(addr + s.len() as u64, &[0])?;
    }
    mem.write(random_addr, &spec.random)?;
    let mut sp_cursor = sp;
    for word in words {
        mem.write_u64(sp_cursor, word)?;
        sp_cursor += 8;
    }
    Ok(sp)
}

fn prot_from_flags(flags: u32) -> Prot {
    let mut prot = Prot::NONE;
    if flags & PF_R != 0 {
        prot = prot.union(Prot::READ);
    }
    if flags & PF_W != 0 {
        prot = prot.union(Prot::WRITE);
    }
    if flags & PF_X != 0 {
        prot = prot.union(Prot::EXEC);
    }
    prot
}

fn align_up_u64(value: u64) -> Result<u64, ElfError> {
    value
        .checked_add(PAGE_SIZE_U64 - 1)
        .map(|v| v & !(PAGE_SIZE_U64 - 1))
        .ok_or(ElfError::InvalidSegment(0))
}

fn u16_at(bytes: &[u8], off: usize) -> Result<u16, ElfError> {
    let slice = bytes.get(off..off + 2).ok_or(ElfError::TooSmall)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}
fn u32_at(bytes: &[u8], off: usize) -> Result<u32, ElfError> {
    let slice = bytes.get(off..off + 4).ok_or(ElfError::TooSmall)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
fn u64_at(bytes: &[u8], off: usize) -> Result<u64, ElfError> {
    let slice = bytes.get(off..off + 8).ok_or(ElfError::TooSmall)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
