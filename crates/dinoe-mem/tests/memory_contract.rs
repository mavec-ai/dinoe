use dinoe_abi::PAGE_SIZE;
use dinoe_mem::{GuestMemory, MemError, Prot, SharedBacking};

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

    // A page whose end would overflow u64 is corrupt, not a valid mapping.
    let mut value = serde_json::to_value(&mem).unwrap();
    let pages = value["pages"].as_object_mut().unwrap();
    let page = pages.remove(&key).unwrap();
    let overflowing = u64::MAX - (PAGE_SIZE as u64) + 1; // 0xffff_ffff_ffff_f000
    pages.insert(overflowing.to_string(), page);
    let corrupt: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(corrupt.validate(), Err(MemError::CorruptPage(overflowing)));

    // Writable+executable pages are never valid in a restorable snapshot.
    let mut rwx = GuestMemory::new();
    rwx.map(BASE, PAGE_SIZE, Prot::READ_WRITE_EXEC).unwrap();
    assert_eq!(rwx.validate(), Err(MemError::CorruptPage(BASE)));
}

#[test]
fn read_validates_range_and_permissions_before_allocating() {
    let mut mem = GuestMemory::new();
    mem.map(BASE, PAGE_SIZE, Prot::READ).unwrap();
    // A huge length on a mapped page must fail range/unmapped validation
    // without attempting a huge allocation.
    assert!(matches!(
        mem.read(BASE, usize::MAX),
        Err(MemError::InvalidRange | MemError::Unmapped(_))
    ));
    assert!(matches!(
        mem.read(BASE, 2 * PAGE_SIZE),
        Err(MemError::Unmapped(_))
    ));
    assert_eq!(mem.read(BASE, 8).unwrap(), vec![0u8; 8]);
    assert_eq!(mem.read(BASE, 0).unwrap(), Vec::<u8>::new());
}

#[test]
fn shared_pages_track_dirty_alias_refresh_and_unmap() {
    let backing = SharedBacking::File {
        inode: 7,
        detached: false,
    };
    let mut mem = GuestMemory::new();
    mem.map_shared(BASE, 2 * PAGE_SIZE, Prot::READ_WRITE, backing, 0x1000)
        .unwrap();
    assert_eq!(mem.shared_page_count(), 2);
    assert!(!mem.has_dirty_shared_pages());
    assert_eq!(
        mem.regions(),
        vec![(BASE, BASE + 2 * PAGE_SIZE as u64, Prot::READ_WRITE, true)]
    );
    assert_eq!(
        mem.shared_page_at(BASE + 10),
        Some(dinoe_mem::SharedPage {
            backing,
            offset: 0x1000,
            dirty: false,
        })
    );
    assert_eq!(
        mem.shared_page_at(BASE + PAGE_SIZE as u64).unwrap().offset,
        0x2000
    );
    assert!(mem.shared_page_at(BASE - PAGE_SIZE as u64).is_none());
    assert!(mem.shared_page_copy(BASE).is_some());

    mem.write(BASE + 3, b"abc").unwrap();
    assert_eq!(mem.dirty_shared_page_count(), 1);
    assert!(mem.has_dirty_shared_pages());
    assert_eq!(mem.dirty_shared_entries().len(), 1);
    assert_eq!(mem.shared_entries().len(), 2);

    let frame = vec![0x5au8; PAGE_SIZE];
    mem.refresh_shared_page(BASE + PAGE_SIZE as u64, &frame, backing)
        .unwrap();
    assert_eq!(mem.read(BASE + PAGE_SIZE as u64, PAGE_SIZE).unwrap(), frame);
    assert_eq!(mem.dirty_shared_page_count(), 1);
    mem.clear_shared_dirty(BASE);
    assert_eq!(mem.dirty_shared_page_count(), 0);

    // Refreshing a read-only mapping bypasses PTE permissions while keeping
    // the page's own protection bits.
    let mut ro = GuestMemory::new();
    let anon = SharedBacking::Anonymous { id: 3 };
    ro.map_shared(BASE, PAGE_SIZE, Prot::READ, anon, 0).unwrap();
    assert!(ro.write(BASE, b"x").is_err());
    ro.refresh_shared_page(BASE, &frame, anon).unwrap();
    assert_eq!(ro.read(BASE, 4).unwrap(), [0x5a; 4]);
    assert!(ro.write(BASE, b"x").is_err());

    mem.unmap(BASE, PAGE_SIZE).unwrap();
    assert_eq!(mem.shared_page_count(), 1);
    assert_eq!(mem.page_count(), 1);
    mem.unmap(BASE + PAGE_SIZE as u64, PAGE_SIZE).unwrap();
    assert_eq!(mem.shared_page_count(), 0);
    assert_eq!(mem.dirty_shared_page_count(), 0);
    assert!(mem.shared_page_copy(BASE).is_none());
}

#[test]
fn shared_pages_split_regions_and_validate_metadata() {
    let mut mem = GuestMemory::new();
    let file = SharedBacking::File {
        inode: 9,
        detached: false,
    };
    mem.map_shared(BASE, PAGE_SIZE, Prot::READ_WRITE, file, 0)
        .unwrap();
    mem.map(BASE + PAGE_SIZE as u64, PAGE_SIZE, Prot::READ)
        .unwrap();
    assert_eq!(
        mem.regions(),
        vec![
            (BASE, BASE + PAGE_SIZE as u64, Prot::READ_WRITE, true),
            (
                BASE + PAGE_SIZE as u64,
                BASE + 2 * PAGE_SIZE as u64,
                Prot::READ,
                false
            ),
        ]
    );
    assert_eq!(mem.validate(), Ok(()));

    // Invalid map_shared arguments.
    let mut fresh = GuestMemory::new();
    assert_eq!(
        fresh.map_shared(BASE, PAGE_SIZE, Prot::READ, file, 1),
        Err(MemError::InvalidRange)
    );
    assert_eq!(
        fresh.map_shared(
            BASE,
            PAGE_SIZE,
            Prot::READ,
            SharedBacking::Anonymous { id: 0 },
            0
        ),
        Err(MemError::InvalidRange)
    );
    assert_eq!(
        fresh.map_shared(
            BASE,
            PAGE_SIZE,
            Prot::READ,
            SharedBacking::File {
                inode: 0,
                detached: false
            },
            0
        ),
        Err(MemError::InvalidRange)
    );
    assert_eq!(
        fresh.map_shared(BASE, PAGE_SIZE, Prot::READ, file, u64::MAX - 1),
        Err(MemError::InvalidRange)
    );
    fresh
        .map_shared(BASE, PAGE_SIZE, Prot::READ_WRITE, file, 0)
        .unwrap();
    assert_eq!(
        fresh.map_shared(BASE, PAGE_SIZE, Prot::READ, file, 0),
        Err(MemError::AlreadyMapped(BASE))
    );
    assert_eq!(
        fresh.refresh_shared_page(BASE, &[0u8; 4], file),
        Err(MemError::InvalidRange)
    );
    assert_eq!(
        fresh.refresh_shared_page(
            BASE,
            &vec![0u8; PAGE_SIZE],
            SharedBacking::Anonymous { id: 0 }
        ),
        Err(MemError::InvalidRange)
    );
    assert_eq!(
        fresh.refresh_shared_page(BASE + 1, &vec![0u8; PAGE_SIZE], file),
        Err(MemError::InvalidRange)
    );
    assert_eq!(
        fresh.refresh_shared_page(BASE + 2 * PAGE_SIZE as u64, &vec![0u8; PAGE_SIZE], file),
        Err(MemError::Unmapped(BASE + 2 * PAGE_SIZE as u64))
    );

    // Clone copies shared metadata and dirty counts independently.
    let mut clone = fresh.clone();
    clone.write(BASE, b"c").unwrap();
    assert_eq!(fresh.dirty_shared_page_count(), 0);
    assert_eq!(clone.dirty_shared_page_count(), 1);
    assert_eq!(clone.validate(), Ok(()));

    // Corrupt shared metadata and counter mismatches are rejected.
    let key = BASE.to_string();
    let mut value = serde_json::to_value(&fresh).unwrap();
    value["pages"][&key]["shared"]["offset"] = serde_json::json!(PAGE_SIZE + 1);
    let bad: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(bad.validate(), Err(MemError::CorruptPage(BASE)));

    let mut value = serde_json::to_value(&fresh).unwrap();
    value["pages"][&key]["shared"]["backing"]["File"]["inode"] = serde_json::json!(0);
    let bad: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(bad.validate(), Err(MemError::CorruptPage(BASE)));

    let mut value = serde_json::to_value(&fresh).unwrap();
    value["shared_count"] = serde_json::json!(0);
    let bad: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(bad.validate(), Err(MemError::CorruptPage(0)));

    let mut value = serde_json::to_value(&clone).unwrap();
    value["dirty_shared_count"] = serde_json::json!(0);
    let bad: GuestMemory = serde_json::from_value(value).unwrap();
    assert_eq!(bad.validate(), Err(MemError::CorruptPage(0)));
}
