//! Guest physical/virtual address space for Dinoe.
//!
//! Guest memory is a sparse, page-granular map owned entirely by the sandbox.
//! Every access from the CPU, the ELF loader, or a syscall handler goes through
//! this type, which validates mapping presence and page permissions before any
//! byte is read or written. There is no raw pointer into guest memory anywhere
//! in the engine; structs are decoded field by field from checked byte reads.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use dinoe_abi::PAGE_SIZE_U64;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Access permissions for a guest page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Prot(u8);

impl Prot {
    /// No access allowed.
    pub const NONE: Self = Self(0);
    /// Readable.
    pub const READ: Self = Self(1);
    /// Writable.
    pub const WRITE: Self = Self(2);
    /// Executable.
    pub const EXEC: Self = Self(4);
    /// Readable and writable.
    pub const READ_WRITE: Self = Self(3);
    /// Readable and executable.
    pub const READ_EXEC: Self = Self(5);
    /// Readable, writable, and executable (never produced for guest mappings,
    /// which enforce W^X; available for host-side tests and diagnostics).
    pub const READ_WRITE_EXEC: Self = Self(7);

    /// Build a `Prot` from Linux `PROT_*` bits. Returns `None` if unknown bits
    /// are set.
    #[must_use]
    pub const fn from_mmap_bits(bits: u64) -> Option<Self> {
        if bits & !0b111 != 0 {
            None
        } else {
            Some(Self(bits as u8))
        }
    }

    /// Linux `PROT_*` bits for this permission set.
    #[must_use]
    pub const fn mmap_bits(self) -> u64 {
        self.0 as u64
    }

    /// Raw permission bits (`0..=7`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True when only defined `PROT_*` bits are set (for snapshot validation).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 & !0b111 == 0
    }

    /// True if every permission in `other` is present in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two permission sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// True if no permission bit is set.
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Errors from guest memory operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MemError {
    /// The address is not aligned as required by the operation.
    #[error("unaligned guest address 0x{0:x}")]
    Unaligned(u64),
    /// The address range is empty or overflows the 64-bit address space.
    #[error("invalid guest address range")]
    InvalidRange,
    /// Address zero is never mapped, so null dereferences fault.
    #[error("invalid guest address 0x{0:x}")]
    InvalidAddress(u64),
    /// The requested range overlaps an existing mapping.
    #[error("guest range at 0x{0:x} is already mapped")]
    AlreadyMapped(u64),
    /// A page in the range is not mapped.
    #[error("guest page at 0x{0:x} is not mapped")]
    Unmapped(u64),
    /// A page in the range lacks the required permission.
    #[error("guest page at 0x{0:x} lacks the required permission")]
    Permission(u64),
    /// A NUL-terminated string exceeded the caller's length limit.
    #[error("guest string is too long")]
    StringTooLong,
    /// No free virtual address range exists inside the requested window.
    #[error("no free guest address space")]
    NoSpace,
    /// A deserialized page table contained an invalid page record.
    #[error("corrupt guest page at 0x{0:x}")]
    CorruptPage(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Page {
    prot: Prot,
    data: Vec<u8>,
}

/// A sparse, page-granular guest address space.
///
/// Cloning produces a fully independent address space, which is how Dinoe's
/// `fork()` gives each branch private memory. `BTreeMap` iteration order is
/// deterministic, so snapshots serialize identically on every host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuestMemory {
    pages: BTreeMap<u64, Page>,
}

impl GuestMemory {
    /// Create an empty address space.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of mapped 4 KiB pages.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Verify internal invariants after deserializing an address space from a
    /// snapshot: every key is a non-zero, page-aligned virtual address and every
    /// page stores exactly one 4 KiB frame. Restoring a malformed snapshot must
    /// fail here rather than panic on a later guest access.
    pub fn validate(&self) -> Result<(), MemError> {
        for (&addr, page) in &self.pages {
            if addr == 0 || !addr.is_multiple_of(PAGE_SIZE_U64) {
                return Err(MemError::CorruptPage(addr));
            }
            if !page.prot.is_valid() || page.data.len() != PAGE_SIZE_U64 as usize {
                return Err(MemError::CorruptPage(addr));
            }
        }
        Ok(())
    }

    /// True if no page is mapped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// Coalesced page intervals with one protection value each, in ascending
    /// address order. Adjacent pages with different protections are split so
    /// callers can render `/proc/<pid>/maps` or validate VMA metadata.
    #[must_use]
    pub fn regions(&self) -> Vec<(u64, u64, Prot)> {
        let mut out: Vec<(u64, u64, Prot)> = Vec::new();
        for (&addr, page) in &self.pages {
            let end = addr.saturating_add(PAGE_SIZE_U64);
            if let Some(last) = out.last_mut() {
                if last.1 == addr && last.2 == page.prot {
                    last.1 = end;
                    continue;
                }
            }
            out.push((addr, end, page.prot));
        }
        out
    }

    /// Map `len` bytes (rounded up to whole pages) at `addr` with `prot`.
    ///
    /// The range must not overlap any existing mapping. Address zero is
    /// rejected, mirroring `mmap_min_addr` and guaranteeing that a null guest
    /// pointer always faults.
    pub fn map(&mut self, addr: u64, len: usize, prot: Prot) -> Result<(), MemError> {
        let (addr, bytes) = check_region(addr, len, true)?;
        let end = addr.checked_add(bytes).ok_or(MemError::InvalidRange)?;
        if self.pages.range(addr..end).next().is_some() {
            return Err(MemError::AlreadyMapped(addr));
        }
        let mut page = addr;
        while page < end {
            self.pages.insert(
                page,
                Page {
                    prot,
                    data: vec![0; PAGE_SIZE_U64 as usize],
                },
            );
            page += PAGE_SIZE_U64;
        }
        Ok(())
    }

    /// Unmap every page in `[addr, addr + len)`. Pages that are not mapped are
    /// ignored, matching Linux `munmap(2)` semantics.
    pub fn unmap(&mut self, addr: u64, len: usize) -> Result<(), MemError> {
        let (addr, bytes) = check_region(addr, len, true)?;
        let end = addr.checked_add(bytes).ok_or(MemError::InvalidRange)?;
        let keys: Vec<u64> = self.pages.range(addr..end).map(|(k, _)| *k).collect();
        for key in keys {
            self.pages.remove(&key);
        }
        Ok(())
    }

    /// Change permissions for `[addr, addr + len)`. Every page in the range
    /// must already be mapped; otherwise nothing is changed and
    /// [`MemError::Unmapped`] is returned.
    pub fn protect(&mut self, addr: u64, len: usize, prot: Prot) -> Result<(), MemError> {
        let (addr, bytes) = check_region(addr, len, true)?;
        let end = addr.checked_add(bytes).ok_or(MemError::InvalidRange)?;
        let mut page = addr;
        while page < end {
            if !self.pages.contains_key(&page) {
                return Err(MemError::Unmapped(page));
            }
            page += PAGE_SIZE_U64;
        }
        let mut page = addr;
        while page < end {
            if let Some(entry) = self.pages.get_mut(&page) {
                entry.prot = prot;
            }
            page += PAGE_SIZE_U64;
        }
        Ok(())
    }

    /// Find the lowest free page-aligned range of at least `len` bytes at or
    /// after `start` whose end does not exceed `limit`.
    pub fn find_free(&self, start: u64, len: usize, limit: u64) -> Result<u64, MemError> {
        if start == 0 || !start.is_multiple_of(PAGE_SIZE_U64) {
            return Err(if start == 0 {
                MemError::InvalidAddress(0)
            } else {
                MemError::Unaligned(start)
            });
        }
        if len == 0 {
            return Err(MemError::InvalidRange);
        }
        let bytes = round_up(len)?;
        let mut candidate = start;
        loop {
            let end = candidate.checked_add(bytes).ok_or(MemError::NoSpace)?;
            if end > limit {
                return Err(MemError::NoSpace);
            }
            if let Some((&last, _)) = self.pages.range(candidate..end).next_back() {
                candidate = last.checked_add(PAGE_SIZE_U64).ok_or(MemError::NoSpace)?;
            } else {
                return Ok(candidate);
            }
        }
    }

    /// Read `len` bytes starting at `addr`. Every touched page must be mapped
    /// and readable.
    pub fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>, MemError> {
        let mut out = vec![0u8; len];
        self.read_into(addr, &mut out)?;
        Ok(out)
    }

    /// Read into `out`, with the same checks as [`GuestMemory::read`].
    pub fn read_into(&self, addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        if out.is_empty() {
            return Ok(());
        }
        let end = addr
            .checked_add(out.len() as u64)
            .ok_or(MemError::InvalidRange)?;
        self.check_range(addr, end, Prot::READ)?;
        let mut done = 0usize;
        let mut cursor = addr;
        while done < out.len() {
            let page_base = page_base(cursor);
            let offset = (cursor - page_base) as usize;
            let take = (PAGE_SIZE_U64 as usize - offset).min(out.len() - done);
            let page = self
                .pages
                .get(&page_base)
                .ok_or(MemError::Unmapped(page_base))?;
            out[done..done + take].copy_from_slice(&page.data[offset..offset + take]);
            done += take;
            cursor += take as u64;
        }
        Ok(())
    }

    /// Validate that `addr..addr + len` is writable without modifying memory.
    pub fn check_write(&self, addr: u64, len: usize) -> Result<(), MemError> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len as u64).ok_or(MemError::InvalidRange)?;
        self.check_range(addr, end, Prot::WRITE)
    }

    /// Write `data` at `addr`. All touched pages are validated before any byte
    /// is modified, so a fault cannot leave a partial write behind.
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = addr
            .checked_add(data.len() as u64)
            .ok_or(MemError::InvalidRange)?;
        self.check_range(addr, end, Prot::WRITE)?;
        let mut done = 0usize;
        let mut cursor = addr;
        while done < data.len() {
            let page_base = page_base(cursor);
            let offset = (cursor - page_base) as usize;
            let take = (PAGE_SIZE_U64 as usize - offset).min(data.len() - done);
            let page = self
                .pages
                .get_mut(&page_base)
                .ok_or(MemError::Unmapped(page_base))?;
            page.data[offset..offset + take].copy_from_slice(&data[done..done + take]);
            done += take;
            cursor += take as u64;
        }
        Ok(())
    }

    /// Read a little-endian `u32`.
    pub fn read_u32(&self, addr: u64) -> Result<u32, MemError> {
        let bytes = self.read(addr, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64(&self, addr: u64) -> Result<u64, MemError> {
        let bytes = self.read(addr, 8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Write a little-endian `u32`.
    pub fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), MemError> {
        self.write(addr, &value.to_le_bytes())
    }

    /// Write a little-endian `u64`.
    pub fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), MemError> {
        self.write(addr, &value.to_le_bytes())
    }

    /// Fetch a little-endian instruction word. The address must be 4-byte
    /// aligned and every touched page must have `EXEC` permission.
    pub fn fetch_u32(&self, addr: u64) -> Result<u32, MemError> {
        if !addr.is_multiple_of(4) {
            return Err(MemError::Unaligned(addr));
        }
        let end = addr.checked_add(4).ok_or(MemError::InvalidRange)?;
        let first = page_base(addr);
        let last = page_base(end - 1);
        for page in [first, last] {
            let entry = self.pages.get(&page).ok_or(MemError::Unmapped(page))?;
            if !entry.prot.contains(Prot::EXEC) {
                return Err(MemError::Permission(page));
            }
        }
        let mut bytes = [0u8; 4];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let cursor = addr + i as u64;
            let page = page_base(cursor);
            let entry = self.pages.get(&page).ok_or(MemError::Unmapped(page))?;
            *slot = entry.data[(cursor - page) as usize];
        }
        Ok(u32::from_le_bytes(bytes))
    }

    /// Read a NUL-terminated byte string of at most `max` bytes (excluding the
    /// NUL). Fails with [`MemError::StringTooLong`] if no NUL is found within
    /// `max` bytes, and with the page error if the string runs into an
    /// unmapped or unreadable page.
    pub fn read_cstr(&self, addr: u64, max: usize) -> Result<Vec<u8>, MemError> {
        let mut out = Vec::new();
        for i in 0..max {
            let cursor = addr.checked_add(i as u64).ok_or(MemError::InvalidRange)?;
            let page = page_base(cursor);
            let entry = self.pages.get(&page).ok_or(MemError::Unmapped(page))?;
            if !entry.prot.contains(Prot::READ) {
                return Err(MemError::Permission(page));
            }
            let byte = entry.data[(cursor - page) as usize];
            if byte == 0 {
                return Ok(out);
            }
            out.push(byte);
        }
        Err(MemError::StringTooLong)
    }

    fn check_range(&self, addr: u64, end: u64, need: Prot) -> Result<(), MemError> {
        let mut page = page_base(addr);
        let last = page_base(end - 1);
        loop {
            let entry = self.pages.get(&page).ok_or(MemError::Unmapped(page))?;
            if !entry.prot.contains(need) {
                return Err(MemError::Permission(page));
            }
            if page == last {
                return Ok(());
            }
            page = page
                .checked_add(PAGE_SIZE_U64)
                .ok_or(MemError::InvalidRange)?;
        }
    }
}

fn page_base(addr: u64) -> u64 {
    addr & !(PAGE_SIZE_U64 - 1)
}

fn round_up(len: usize) -> Result<u64, MemError> {
    let len = u64::try_from(len).map_err(|_| MemError::InvalidRange)?;
    len.checked_add(PAGE_SIZE_U64 - 1)
        .map(|v| v & !(PAGE_SIZE_U64 - 1))
        .ok_or(MemError::InvalidRange)
}

fn check_region(addr: u64, len: usize, require_aligned: bool) -> Result<(u64, u64), MemError> {
    if require_aligned && !addr.is_multiple_of(PAGE_SIZE_U64) {
        return Err(MemError::Unaligned(addr));
    }
    if addr == 0 {
        return Err(MemError::InvalidAddress(0));
    }
    if len == 0 {
        return Err(MemError::InvalidRange);
    }
    let bytes = round_up(len)?;
    if addr.checked_add(bytes).is_none() {
        return Err(MemError::InvalidRange);
    }
    Ok((addr, bytes))
}
