//! Guest physical/virtual address space for Dinoe.
//!
//! Guest memory is a sparse, page-granular map owned entirely by the sandbox.
//! Every access from the CPU, the ELF loader, or a syscall handler goes through
//! this type, which validates mapping presence and page permissions before any
//! byte is read or written. There is no raw pointer into guest memory anywhere
//! in the engine; structs are decoded field by field from checked byte reads.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use dinoe_abi::{PAGE_SIZE, PAGE_SIZE_U64};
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

/// Identity of the persistent object backing a shared mapping page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SharedBacking {
    /// A regular file identified by its stable MemFs inode id. `detached`
    /// records that the last path link was removed while mappings remained.
    File {
        /// Stable regular-file inode id (`>= 1`).
        inode: u64,
        /// True once the inode is no longer present in the filesystem.
        detached: bool,
    },
    /// An anonymous shared object (from `MAP_SHARED|MAP_ANONYMOUS` or shared
    /// `/dev/zero`); shared across `fork` only.
    Anonymous {
        /// Deterministic per-kernel anonymous object id (`>= 1`).
        id: u64,
    },
}

impl SharedBacking {
    /// True when the backing identifier is non-zero and well formed.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        match self {
            Self::File { inode, .. } => inode != 0,
            Self::Anonymous { id } => id != 0,
        }
    }
}

/// Per-page metadata for a `MAP_SHARED` mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPage {
    /// Backing object identity.
    pub backing: SharedBacking,
    /// Page-aligned byte offset within the backing object.
    pub offset: u64,
    /// True when guest writes have not yet been propagated/written back.
    pub dirty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Page {
    prot: Prot,
    data: Vec<u8>,
    shared: Option<SharedPage>,
}

/// A sparse, page-granular guest address space.
///
/// Cloning produces a fully independent address space, which is how Dinoe's
/// `fork()` gives each branch private memory. Shared mappings carry plain
/// serializable metadata and are reconciled across address spaces by core at
/// instruction/syscall boundaries. `BTreeMap` iteration order is
/// deterministic, so snapshots serialize identically on every host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuestMemory {
    pages: BTreeMap<u64, Page>,
    shared_count: usize,
    dirty_shared_count: usize,
    /// Monotonic host-side write/mapping generation used to invalidate
    /// exclusive reservations; not part of snapshot serialization.
    #[serde(skip)]
    write_generation: u64,
    /// Monotonic host-side generation bumped when executable code or page
    /// mappings/permissions may change; not serialized.
    #[serde(skip)]
    exec_generation: u64,
    /// Cached copy of the most recently fetched executable page. Invalidated
    /// by `exec_generation` (self-modifying writes, maps, protects, unmaps);
    /// never serialized and cloned with the address space.
    #[serde(skip)]
    fetch_cache: RefCell<Option<FetchCache>>,
}

#[derive(Debug, Clone)]
struct FetchCache {
    page: u64,
    exec_generation: u64,
    data: Box<[u8; PAGE_SIZE]>,
}

impl GuestMemory {
    /// Create an empty address space.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Monotonic generation incremented on guest-visible memory mutations.
    #[must_use]
    pub fn write_generation(&self) -> u64 {
        self.write_generation
    }

    fn bump_write_generation(&mut self) {
        self.write_generation = self.write_generation.wrapping_add(1);
    }

    fn bump_exec_generation(&mut self) {
        self.exec_generation = self.exec_generation.wrapping_add(1);
    }

    /// Number of mapped 4 KiB pages.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Number of pages carrying shared-mapping metadata.
    #[must_use]
    pub fn shared_page_count(&self) -> usize {
        self.shared_count
    }

    /// Number of dirty shared-mapping pages.
    #[must_use]
    pub fn dirty_shared_page_count(&self) -> usize {
        self.dirty_shared_count
    }

    /// True when at least one mapped page has shared metadata.
    #[must_use]
    pub fn has_shared_pages(&self) -> bool {
        self.shared_count != 0
    }

    /// True when at least one shared page has unpropagated writes.
    #[must_use]
    pub fn has_dirty_shared_pages(&self) -> bool {
        self.dirty_shared_count != 0
    }

    /// Verify internal invariants after deserializing an address space from a
    /// snapshot: every key is a non-zero, page-aligned virtual address, every
    /// page stores exactly one 4 KiB frame, shared metadata is canonical and
    /// cached shared/dirty counters match the pages. Restoring a malformed
    /// snapshot must fail here rather than panic on a later guest access.
    pub fn validate(&self) -> Result<(), MemError> {
        let mut shared = 0usize;
        let mut dirty = 0usize;
        for (&addr, page) in &self.pages {
            if addr == 0
                || !addr.is_multiple_of(PAGE_SIZE_U64)
                || addr.checked_add(PAGE_SIZE_U64).is_none()
            {
                return Err(MemError::CorruptPage(addr));
            }
            if !page.prot.is_valid()
                || (page.prot.contains(Prot::WRITE) && page.prot.contains(Prot::EXEC))
                || page.data.len() != PAGE_SIZE_U64 as usize
            {
                return Err(MemError::CorruptPage(addr));
            }
            if let Some(meta) = page.shared {
                if !meta.backing.is_valid() || !meta.offset.is_multiple_of(PAGE_SIZE_U64) {
                    return Err(MemError::CorruptPage(addr));
                }
                shared += 1;
                if meta.dirty {
                    dirty += 1;
                }
            }
        }
        if shared != self.shared_count || dirty != self.dirty_shared_count {
            return Err(MemError::CorruptPage(0));
        }
        Ok(())
    }

    /// True if no page is mapped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// Coalesced page intervals with one protection and shared-mapping flag
    /// each, in ascending address order. Adjacent pages with different
    /// protections or shared/private status are split so callers can render
    /// `/proc/<pid>/maps` or validate VMA metadata.
    #[must_use]
    pub fn regions(&self) -> Vec<(u64, u64, Prot, bool)> {
        let mut out: Vec<(u64, u64, Prot, bool)> = Vec::new();
        for (&addr, page) in &self.pages {
            let end = addr.saturating_add(PAGE_SIZE_U64);
            let shared = page.shared.is_some();
            if let Some(last) = out.last_mut() {
                if last.1 == addr && last.2 == page.prot && last.3 == shared {
                    last.1 = end;
                    continue;
                }
            }
            out.push((addr, end, page.prot, shared));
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
                    shared: None,
                },
            );
            page += PAGE_SIZE_U64;
        }
        self.bump_write_generation();
        self.bump_exec_generation();
        Ok(())
    }

    /// Map `len` bytes (rounded up to whole pages) as a shared mapping backed
    /// by `backing` starting at page-aligned `offset`. Pages start zeroed and
    /// clean; callers load initial file data with [`GuestMemory::refresh_shared_page`].
    pub fn map_shared(
        &mut self,
        addr: u64,
        len: usize,
        prot: Prot,
        backing: SharedBacking,
        offset: u64,
    ) -> Result<(), MemError> {
        if !backing.is_valid() || !offset.is_multiple_of(PAGE_SIZE_U64) {
            return Err(MemError::InvalidRange);
        }
        let (addr, bytes) = check_region(addr, len, true)?;
        let end = addr.checked_add(bytes).ok_or(MemError::InvalidRange)?;
        let end_offset = offset.checked_add(bytes).ok_or(MemError::InvalidRange)?;
        if end_offset < offset {
            return Err(MemError::InvalidRange);
        }
        if self.pages.range(addr..end).next().is_some() {
            return Err(MemError::AlreadyMapped(addr));
        }
        let mut page = addr;
        let mut page_offset = offset;
        while page < end {
            self.pages.insert(
                page,
                Page {
                    prot,
                    data: vec![0; PAGE_SIZE_U64 as usize],
                    shared: Some(SharedPage {
                        backing,
                        offset: page_offset,
                        dirty: false,
                    }),
                },
            );
            self.shared_count = self.shared_count.saturating_add(1);
            page += PAGE_SIZE_U64;
            page_offset = page_offset.saturating_add(PAGE_SIZE_U64);
        }
        self.bump_write_generation();
        self.bump_exec_generation();
        Ok(())
    }

    /// Metadata for the shared mapping page containing `addr`, if any.
    #[must_use]
    pub fn shared_page_at(&self, addr: u64) -> Option<SharedPage> {
        self.pages
            .get(&page_base(addr))
            .and_then(|page| page.shared)
    }

    /// Copy the full 4 KiB data frame of a shared mapping page containing
    /// `addr`, bypassing page permissions (host-side reconciliation only).
    #[must_use]
    pub fn shared_page_copy(&self, addr: u64) -> Option<Vec<u8>> {
        let page = self.pages.get(&page_base(addr))?;
        page.shared?;
        Some(page.data.clone())
    }

    /// All shared mapping pages as `(page_address, metadata)` in ascending
    /// deterministic address order.
    #[must_use]
    pub fn shared_entries(&self) -> Vec<(u64, SharedPage)> {
        self.pages
            .iter()
            .filter_map(|(&addr, page)| page.shared.map(|meta| (addr, meta)))
            .collect()
    }

    /// All dirty shared mapping pages as `(page_address, metadata)`.
    #[must_use]
    pub fn dirty_shared_entries(&self) -> Vec<(u64, SharedPage)> {
        self.pages
            .iter()
            .filter_map(|(&addr, page)| {
                page.shared
                    .filter(|meta| meta.dirty)
                    .map(|meta| (addr, meta))
            })
            .collect()
    }

    /// Host-side refresh of one shared page: replace its data, keep its
    /// mapping permissions and offset, update the backing metadata and clear
    /// the dirty flag. Fails if the page is not mapped/shared or the frame or
    /// backing is malformed.
    pub fn refresh_shared_page(
        &mut self,
        addr: u64,
        data: &[u8],
        backing: SharedBacking,
    ) -> Result<(), MemError> {
        if !addr.is_multiple_of(PAGE_SIZE_U64)
            || data.len() != PAGE_SIZE_U64 as usize
            || !backing.is_valid()
        {
            return Err(MemError::InvalidRange);
        }
        let (offset, was_dirty) = {
            let page = self.pages.get(&addr).ok_or(MemError::Unmapped(addr))?;
            let meta = page.shared.ok_or(MemError::InvalidRange)?;
            (meta.offset, meta.dirty)
        };
        let page = self.pages.get_mut(&addr).ok_or(MemError::Unmapped(addr))?;
        page.data.copy_from_slice(data);
        page.shared = Some(SharedPage {
            backing,
            offset,
            dirty: false,
        });
        if was_dirty {
            self.dirty_shared_count = self.dirty_shared_count.saturating_sub(1);
        }
        self.bump_write_generation();
        self.bump_exec_generation();
        Ok(())
    }

    /// Clear the dirty flag of one shared page after successful file
    /// write-back.
    pub fn clear_shared_dirty(&mut self, addr: u64) {
        let mut cleared = false;
        if let Some(page) = self.pages.get_mut(&page_base(addr)) {
            if let Some(meta) = page.shared.as_mut() {
                if meta.dirty {
                    meta.dirty = false;
                    cleared = true;
                }
            }
        }
        if cleared {
            self.dirty_shared_count = self.dirty_shared_count.saturating_sub(1);
        }
    }

    /// Unmap every page in `[addr, addr + len)`. Pages that are not mapped are
    /// ignored, matching Linux `munmap(2)` semantics.
    pub fn unmap(&mut self, addr: u64, len: usize) -> Result<(), MemError> {
        let (addr, bytes) = check_region(addr, len, true)?;
        let end = addr.checked_add(bytes).ok_or(MemError::InvalidRange)?;
        let keys: Vec<u64> = self.pages.range(addr..end).map(|(k, _)| *k).collect();
        for key in keys {
            if let Some(page) = self.pages.remove(&key) {
                if let Some(meta) = page.shared {
                    self.shared_count = self.shared_count.saturating_sub(1);
                    if meta.dirty {
                        self.dirty_shared_count = self.dirty_shared_count.saturating_sub(1);
                    }
                }
            }
        }
        self.bump_write_generation();
        self.bump_exec_generation();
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
        self.bump_write_generation();
        self.bump_exec_generation();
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
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = addr.checked_add(len as u64).ok_or(MemError::InvalidRange)?;
        // Validate before allocating so a huge invalid read cannot OOM-abort.
        self.check_range(addr, end, Prot::READ)?;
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
        let mut newly_dirty = 0usize;
        let mut touched_exec = false;
        while done < data.len() {
            let page_base = page_base(cursor);
            let offset = (cursor - page_base) as usize;
            let take = (PAGE_SIZE_U64 as usize - offset).min(data.len() - done);
            let page = self
                .pages
                .get_mut(&page_base)
                .ok_or(MemError::Unmapped(page_base))?;
            touched_exec |= page.prot.contains(Prot::EXEC);
            page.data[offset..offset + take].copy_from_slice(&data[done..done + take]);
            if let Some(meta) = page.shared.as_mut() {
                if !meta.dirty {
                    meta.dirty = true;
                    newly_dirty += 1;
                }
            }
            done += take;
            cursor += take as u64;
        }
        self.dirty_shared_count = self.dirty_shared_count.saturating_add(newly_dirty);
        self.bump_write_generation();
        if touched_exec {
            self.bump_exec_generation();
        }
        Ok(())
    }

    /// Read a little-endian `u32`.
    pub fn read_u32(&self, addr: u64) -> Result<u32, MemError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>(addr)?))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64(&self, addr: u64) -> Result<u64, MemError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>(addr)?))
    }

    /// Read a little-endian `u16`.
    pub fn read_u16(&self, addr: u64) -> Result<u16, MemError> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>(addr)?))
    }

    /// Read a single byte.
    pub fn read_u8(&self, addr: u64) -> Result<u8, MemError> {
        Ok(self.read_fixed::<1>(addr)?[0])
    }

    /// Write a little-endian `u32`.
    pub fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), MemError> {
        self.write_fixed(addr, value.to_le_bytes())
    }

    /// Write a little-endian `u64`.
    pub fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), MemError> {
        self.write_fixed(addr, value.to_le_bytes())
    }

    /// Write a little-endian `u16`.
    pub fn write_u16(&mut self, addr: u64, value: u16) -> Result<(), MemError> {
        self.write_fixed(addr, value.to_le_bytes())
    }

    /// Write a single byte.
    pub fn write_u8(&mut self, addr: u64, value: u8) -> Result<(), MemError> {
        self.write_fixed(addr, [value])
    }

    /// Fetch a little-endian instruction word. The address must be 4-byte
    /// aligned and every touched page must have `EXEC` permission.
    pub fn fetch_u32(&self, addr: u64) -> Result<u32, MemError> {
        if !addr.is_multiple_of(4) {
            return Err(MemError::Unaligned(addr));
        }
        let _ = addr.checked_add(4).ok_or(MemError::InvalidRange)?;
        // A 4-byte aligned read can never cross a 4 KiB page boundary.
        let page = page_base(addr);
        let offset = (addr - page) as usize;
        let mut cache = self.fetch_cache.borrow_mut();
        if let Some(cached) = cache.as_ref() {
            if cached.page == page && cached.exec_generation == self.exec_generation {
                return Ok(u32::from_le_bytes([
                    cached.data[offset],
                    cached.data[offset + 1],
                    cached.data[offset + 2],
                    cached.data[offset + 3],
                ]));
            }
        }
        let entry = self.pages.get(&page).ok_or(MemError::Unmapped(page))?;
        if !entry.prot.contains(Prot::EXEC) {
            return Err(MemError::Permission(page));
        }
        if cache.is_none() {
            *cache = Some(FetchCache {
                page,
                exec_generation: self.exec_generation,
                data: Box::new([0u8; PAGE_SIZE]),
            });
        }
        let cached = cache.as_mut().ok_or(MemError::Unmapped(page))?;
        cached.page = page;
        cached.exec_generation = self.exec_generation;
        cached.data.copy_from_slice(&entry.data);
        Ok(u32::from_le_bytes([
            cached.data[offset],
            cached.data[offset + 1],
            cached.data[offset + 2],
            cached.data[offset + 3],
        ]))
    }

    fn read_fixed<const N: usize>(&self, addr: u64) -> Result<[u8; N], MemError> {
        let _ = addr.checked_add(N as u64).ok_or(MemError::InvalidRange)?;
        let first = page_base(addr);
        let offset = (addr - first) as usize;
        let mut out = [0u8; N];
        if offset + N <= PAGE_SIZE_U64 as usize {
            let page = self.pages.get(&first).ok_or(MemError::Unmapped(first))?;
            if !page.prot.contains(Prot::READ) {
                return Err(MemError::Permission(first));
            }
            out.copy_from_slice(&page.data[offset..offset + N]);
            return Ok(out);
        }
        let second = first
            .checked_add(PAGE_SIZE_U64)
            .ok_or(MemError::InvalidRange)?;
        let split = PAGE_SIZE_U64 as usize - offset;
        let page = self.pages.get(&first).ok_or(MemError::Unmapped(first))?;
        if !page.prot.contains(Prot::READ) {
            return Err(MemError::Permission(first));
        }
        out[..split].copy_from_slice(&page.data[offset..]);
        let page = self.pages.get(&second).ok_or(MemError::Unmapped(second))?;
        if !page.prot.contains(Prot::READ) {
            return Err(MemError::Permission(second));
        }
        out[split..].copy_from_slice(&page.data[..N - split]);
        Ok(out)
    }

    fn write_fixed<const N: usize>(&mut self, addr: u64, bytes: [u8; N]) -> Result<(), MemError> {
        let _ = addr.checked_add(N as u64).ok_or(MemError::InvalidRange)?;
        let first = page_base(addr);
        let offset = (addr - first) as usize;
        if offset + N <= PAGE_SIZE_U64 as usize {
            let touched_exec;
            {
                let page = self
                    .pages
                    .get_mut(&first)
                    .ok_or(MemError::Unmapped(first))?;
                if !page.prot.contains(Prot::WRITE) {
                    return Err(MemError::Permission(first));
                }
                touched_exec = page.prot.contains(Prot::EXEC);
                page.data[offset..offset + N].copy_from_slice(&bytes);
                let newly_dirty = mark_shared_dirty(page);
                if newly_dirty {
                    self.dirty_shared_count = self.dirty_shared_count.saturating_add(1);
                }
            }
            self.bump_write_generation();
            if touched_exec {
                self.bump_exec_generation();
            }
            return Ok(());
        }
        let second = first
            .checked_add(PAGE_SIZE_U64)
            .ok_or(MemError::InvalidRange)?;
        // Validate both pages before mutating so a fault leaves memory untouched.
        {
            let page = self.pages.get(&first).ok_or(MemError::Unmapped(first))?;
            if !page.prot.contains(Prot::WRITE) {
                return Err(MemError::Permission(first));
            }
        }
        {
            let page = self.pages.get(&second).ok_or(MemError::Unmapped(second))?;
            if !page.prot.contains(Prot::WRITE) {
                return Err(MemError::Permission(second));
            }
        }
        let split = PAGE_SIZE_U64 as usize - offset;
        let mut newly_dirty = 0usize;
        let mut touched_exec = false;
        {
            let page = self
                .pages
                .get_mut(&first)
                .ok_or(MemError::Unmapped(first))?;
            touched_exec |= page.prot.contains(Prot::EXEC);
            page.data[offset..].copy_from_slice(&bytes[..split]);
            if mark_shared_dirty(page) {
                newly_dirty += 1;
            }
        }
        {
            let page = self
                .pages
                .get_mut(&second)
                .ok_or(MemError::Unmapped(second))?;
            touched_exec |= page.prot.contains(Prot::EXEC);
            page.data[..N - split].copy_from_slice(&bytes[split..]);
            if mark_shared_dirty(page) {
                newly_dirty += 1;
            }
        }
        self.dirty_shared_count = self.dirty_shared_count.saturating_add(newly_dirty);
        self.bump_write_generation();
        if touched_exec {
            self.bump_exec_generation();
        }
        Ok(())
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

fn mark_shared_dirty(page: &mut Page) -> bool {
    if let Some(meta) = page.shared.as_mut() {
        if !meta.dirty {
            meta.dirty = true;
            return true;
        }
    }
    false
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
