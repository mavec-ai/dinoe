use dinoe_abi::PAGE_SIZE;
use dinoe_mem::{GuestMemory, MemError, Prot};

const BASE: u64 = 0x10_0000;

#[test]
fn map_write_read_and_roundtrip() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, 2 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(mem.page_count(), 2);

    mem.write(BASE + 10, b"hello").unwrap();
    assert_eq!(mem.read(BASE + 10, 5).unwrap(), b"hello");
    mem.write_u64(BASE + 0x800, 0x1122_3344_5566_7788).unwrap();
    assert_eq!(mem.read_u64(BASE + 0x800).unwrap(), 0x1122_3344_5566_7788);
    mem.write_u32(BASE + 0x804, 0xAABB_CCDD).unwrap();
    assert_eq!(mem.read_u32(BASE + 0x804).unwrap(), 0xAABB_CCDD);

    // A read that crosses the page boundary works when both pages are mapped.
    mem.write(BASE + PAGE_SIZE as u64 - 2, b"ABCD").unwrap();
    assert_eq!(mem.read(BASE + PAGE_SIZE as u64 - 2, 4).unwrap(), b"ABCD");

    // Zero-length accesses touch no memory, even at an unmapped address.
    assert!(mem.read(0xdead_0000, 0).unwrap().is_empty());
    mem.write(0xdead_0000, b"").unwrap();
}

#[test]
fn permissions_are_enforced_for_data_and_instruction_fetch() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ).unwrap();

    assert_eq!(mem.write(BASE, b"x"), Err(MemError::Permission(BASE)));
    mem.read(BASE, 1).unwrap();
    assert_eq!(mem.fetch_u32(BASE), Err(MemError::Permission(BASE)));

    mem.protect(BASE, PAGE_SIZE, Prot::READ_EXEC).unwrap();
    // READ_EXEC lacks WRITE, so even a 4-byte write must fail.
    assert_eq!(
        mem.write_u32(BASE, 0x1234_5678),
        Err(MemError::Permission(BASE))
    );

    // Re-map with write permission to place an instruction, then check fetch.
    mem.protect(BASE, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    mem.write_u32(BASE, 0xAA00_0001).unwrap();
    mem.protect(BASE, PAGE_SIZE, Prot::READ_EXEC).unwrap();
    assert_eq!(mem.fetch_u32(BASE).unwrap(), 0xAA00_0001);
}

#[test]
fn fetch_requires_execute_and_four_byte_alignment() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, 2 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    mem.write_u32(BASE + PAGE_SIZE as u64, 0xDEAD_BEEF).unwrap();
    mem.protect(BASE, 2 * PAGE_SIZE, Prot::READ_EXEC).unwrap();
    assert_eq!(mem.fetch_u32(BASE + PAGE_SIZE as u64).unwrap(), 0xDEAD_BEEF);

    // Fetching from a page without EXEC is denied, and misaligned fetch is rejected.
    mem.protect(BASE, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(mem.fetch_u32(BASE), Err(MemError::Permission(BASE)));
    mem.protect(BASE, PAGE_SIZE, Prot::READ_EXEC).unwrap();
    assert_eq!(mem.fetch_u32(BASE + 2), Err(MemError::Unaligned(BASE + 2)));
    assert_eq!(
        mem.fetch_u32(BASE + 2 * PAGE_SIZE as u64),
        Err(MemError::Unmapped(BASE + 2 * PAGE_SIZE as u64))
    );
}

#[test]
fn failed_multi_page_write_is_atomic() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    let err = mem.write(BASE + PAGE_SIZE as u64 - 2, b"WXYZ").unwrap_err();
    assert_eq!(err, MemError::Unmapped(BASE + PAGE_SIZE as u64));
    assert_eq!(mem.read(BASE + PAGE_SIZE as u64 - 2, 2).unwrap(), [0, 0]);
}

#[test]
fn map_protect_unmap_and_overlap() {
    let mut mem = GuestMemory::new();
    assert_eq!(
        mem.map(BASE + 1, PAGE_SIZE, Prot::READ),
        Err(MemError::Unaligned(BASE + 1))
    );
    assert_eq!(mem.map(BASE, 0, Prot::READ), Err(MemError::InvalidRange));
    assert_eq!(
        mem.map(0, PAGE_SIZE, Prot::READ),
        Err(MemError::InvalidAddress(0))
    );
    mem.map(BASE, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(
        mem.map(BASE, PAGE_SIZE, Prot::READ),
        Err(MemError::AlreadyMapped(BASE))
    );
    assert_eq!(
        mem.map(BASE + 0x800, PAGE_SIZE, Prot::READ),
        Err(MemError::Unaligned(BASE + 0x800))
    );
    mem.map(BASE + 2 * PAGE_SIZE as u64, PAGE_SIZE, Prot::READ)
        .unwrap();
    assert_eq!(
        mem.map(BASE + PAGE_SIZE as u64, 2 * PAGE_SIZE, Prot::READ),
        Err(MemError::AlreadyMapped(BASE + PAGE_SIZE as u64))
    );

    // protect requires every page in range to be mapped.
    assert_eq!(
        mem.protect(BASE, 2 * PAGE_SIZE, Prot::READ),
        Err(MemError::Unmapped(BASE + PAGE_SIZE as u64))
    );
    mem.protect(BASE, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(mem.write(BASE, b"z"), Err(MemError::Permission(BASE)));

    // unmap is idempotent for already-unmapped pages inside the range.
    mem.unmap(BASE, 3 * PAGE_SIZE).unwrap();
    assert_eq!(mem.page_count(), 0);
    assert_eq!(mem.read(BASE, 1), Err(MemError::Unmapped(BASE)));
    assert_eq!(mem.unmap(BASE, 0), Err(MemError::InvalidRange));
}

#[test]
fn find_free_returns_first_gap_within_limit() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ).unwrap();
    mem.map(BASE + 3 * PAGE_SIZE as u64, PAGE_SIZE, Prot::READ)
        .unwrap();

    assert_eq!(
        mem.find_free(BASE, 2 * PAGE_SIZE, BASE + 8 * PAGE_SIZE as u64)
            .unwrap(),
        BASE + PAGE_SIZE as u64
    );
    // A 3-page request starting at the first gap collides with the page at BASE+3p
    // and must skip past it to BASE+4p.
    assert_eq!(
        mem.find_free(
            BASE + PAGE_SIZE as u64,
            3 * PAGE_SIZE,
            BASE + 8 * PAGE_SIZE as u64
        )
        .unwrap(),
        BASE + 4 * PAGE_SIZE as u64
    );
    assert_eq!(
        mem.find_free(
            BASE + 4 * PAGE_SIZE as u64,
            5 * PAGE_SIZE,
            BASE + 8 * PAGE_SIZE as u64
        ),
        Err(MemError::NoSpace)
    );
    assert_eq!(
        mem.find_free(BASE + 1, PAGE_SIZE, BASE + 8 * PAGE_SIZE as u64),
        Err(MemError::Unaligned(BASE + 1))
    );
}

#[test]
fn read_cstr_handles_limits_and_unmapped_pages() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    mem.write(BASE, b"dinoe\0rest").unwrap();
    assert_eq!(mem.read_cstr(BASE, 16).unwrap(), b"dinoe");
    assert_eq!(mem.read_cstr(BASE, 5), Err(MemError::StringTooLong));

    // A string running into an unmapped page must stop at the boundary and
    // report the missing page, never read past the guest's address space.
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    mem.write(BASE, &vec![b'x'; PAGE_SIZE]).unwrap();
    assert_eq!(
        mem.read_cstr(BASE, 2 * PAGE_SIZE),
        Err(MemError::Unmapped(BASE + PAGE_SIZE as u64))
    );
    assert_eq!(mem.read_cstr(BASE, PAGE_SIZE), Err(MemError::StringTooLong));
}

#[test]
fn clone_is_independent_and_cow_style_fork_does_not_share_writes() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    mem.write(BASE, b"parent").unwrap();
    let mut fork = mem.clone();
    fork.write(BASE, b"child!").unwrap();
    assert_eq!(mem.read(BASE, 6).unwrap(), b"parent");
    assert_eq!(fork.read(BASE, 6).unwrap(), b"child!");
}

#[test]
fn prot_bit_helpers() {
    let rw = Prot::READ.union(Prot::WRITE);
    assert_eq!(rw, Prot::READ_WRITE);
    assert!(rw.contains(Prot::READ));
    assert!(!rw.contains(Prot::EXEC));
    assert_eq!(Prot::from_mmap_bits(0), Some(Prot::NONE));
    assert_eq!(Prot::from_mmap_bits(7), Some(Prot::READ_WRITE_EXEC));
    assert_eq!(Prot::from_mmap_bits(8), None);
    assert_eq!(Prot::READ_WRITE_EXEC.mmap_bits(), 7);
}

#[test]
fn validate_accepts_well_formed_pages_and_rejects_corrupt_snapshots() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, 2 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(mem.validate(), Ok(()));

    let mut value = serde_json::to_value(&mem).unwrap();
    let key = BASE.to_string();
    // Truncate one serialized page frame: validate must flag it as corrupt.
    value["pages"][&key]["data"].as_array_mut().unwrap().pop();
    let corrupt: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(corrupt.validate(), Err(MemError::CorruptPage(BASE)));

    let mut value = serde_json::to_value(&mem).unwrap();
    let pages = value["pages"].as_object_mut().unwrap();
    let page = pages.remove(&key).unwrap();
    pages.insert((BASE + 1).to_string(), page);
    let corrupt: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(corrupt.validate(), Err(MemError::CorruptPage(BASE + 1)));
}
