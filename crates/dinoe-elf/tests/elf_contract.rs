use dinoe_abi::PAGE_SIZE;
use dinoe_elf::{ElfError, StackSpec, load_elf, setup_stack};
use dinoe_mem::GuestMemory;

const BASE: u64 = 0x1_0000;

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn phdr(
    ph: &mut [u8],
    p_type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    put_u32(ph, 0, p_type);
    put_u32(ph, 4, flags);
    put_u64(ph, 8, offset);
    put_u64(ph, 16, vaddr);
    put_u64(ph, 24, vaddr);
    put_u64(ph, 32, filesz);
    put_u64(ph, 40, memsz);
    put_u64(ph, 48, align);
}

/// Build a minimal ET_EXEC AArch64 ELF with one RX PT_LOAD at 0x10000.
fn valid_elf() -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000 + 8];
    buf[..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // little-endian
    buf[6] = 1; // EV_CURRENT
    put_u16(&mut buf, 16, 2); // ET_EXEC
    put_u16(&mut buf, 18, 183); // EM_AARCH64
    put_u32(&mut buf, 20, 1);
    put_u64(&mut buf, 24, BASE); // entry
    put_u64(&mut buf, 32, 64); // phoff
    put_u16(&mut buf, 52, 64); // ehsize
    put_u16(&mut buf, 54, 56); // phentsize
    put_u16(&mut buf, 56, 1); // phnum
    phdr(&mut buf[64..120], 1, 5, 0x1000, BASE, 8, 0x20, 0x1000);
    buf[0x1000..0x1008].copy_from_slice(&[0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22]);
    buf
}

#[test]
fn loads_an_executable_segment_with_rx_permissions_and_zeroed_bss() {
    let elf = valid_elf();
    let mut mem = GuestMemory::new();
    let loaded = load_elf(&mut mem, &elf).unwrap();
    assert_eq!(loaded.entry, BASE);
    assert_eq!(loaded.image_end, BASE + 0x20);
    assert_eq!(loaded.brk_floor, BASE + PAGE_SIZE as u64);
    assert_eq!(
        mem.read(BASE, 8).unwrap(),
        [0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22]
    );
    assert_eq!(mem.read(BASE + 8, 8).unwrap(), [0; 8]);
    assert_eq!(
        mem.write(BASE, b"x"),
        Err(dinoe_mem::MemError::Permission(BASE))
    );
    assert_eq!(mem.fetch_u32(BASE).unwrap(), 0x1111_1111);
}

#[test]
fn rejects_malformed_headers() {
    let mut mem = GuestMemory::new();
    assert!(matches!(load_elf(&mut mem, &[]), Err(ElfError::TooSmall)));
    let elf = valid_elf();
    assert!(matches!(
        load_elf(&mut mem, &elf[..32]),
        Err(ElfError::TooSmall)
    ));

    let mut bad = elf.clone();
    bad[0] = 0;
    assert!(matches!(load_elf(&mut mem, &bad), Err(ElfError::BadMagic)));

    let mut bad = elf.clone();
    bad[4] = 1;
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::UnsupportedClass(1))
    ));

    let mut bad = elf.clone();
    bad[5] = 2;
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::UnsupportedEndianness(2))
    ));

    let mut bad = elf.clone();
    put_u16(&mut bad, 18, 62);
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::UnsupportedMachine(62))
    ));

    let mut bad = elf.clone();
    put_u16(&mut bad, 16, 3);
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::UnsupportedType(3))
    ));
}

#[test]
fn rejects_invalid_program_headers_and_segments() {
    let mut mem = GuestMemory::new();
    let elf = valid_elf();

    let mut bad = elf.clone();
    put_u16(&mut bad, 56, 0);
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::NoProgramHeaders)
    ));

    let mut bad = elf.clone();
    put_u16(&mut bad, 56, 0xffff);
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::TooManyProgramHeaders)
    ));

    let mut bad = elf.clone();
    put_u16(&mut bad, 54, 55);
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::InvalidProgramHeaderSize(55))
    ));

    let mut bad = elf.clone();
    put_u64(&mut bad, 64 + 32, 0x40); // filesz
    put_u64(&mut bad, 64 + 40, 0x20); // memsz < filesz
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::InvalidSegment(..))
    ));

    let mut bad = elf.clone();
    put_u64(&mut bad, 64 + 8, 0x2000); // offset outside file
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::SegmentOutOfFile)
    ));
    // The failed load must not leave partial mappings behind.
    assert_eq!(mem.page_count(), 0);

    let mut bad = elf.clone();
    put_u32(&mut bad, 64 + 4, 7); // W+X
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::WritableExecutableSegment(BASE))
    ));

    let mut bad = elf.clone();
    put_u64(&mut bad, 64 + 8, 0x1001); // vaddr % page != offset % page
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::BadSegmentAlignment(..))
    ));

    let mut bad = elf.clone();
    put_u64(&mut bad, 24, BASE + PAGE_SIZE as u64); // entry outside executable segment
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::EntryNotExecutable(..))
    ));
}

#[test]
fn rejects_overlapping_segment_pages_and_csv_overflow() {
    let mut buf = valid_elf();
    buf.resize(0x2000, 0);
    put_u16(&mut buf, 56, 2);
    put_u64(&mut buf, 24, BASE); // entry
    phdr(&mut buf[64..120], 1, 5, 0x1000, BASE, 8, 0x20, 0x1000);
    // Second RX segment starts inside the first segment's mapped page
    // (offset and vaddr stay congruent modulo the page size).
    phdr(
        &mut buf[120..176],
        1,
        5,
        0x1010,
        BASE + 0x10,
        8,
        0x10,
        0x1000,
    );
    let mut mem = GuestMemory::new();
    assert!(matches!(
        load_elf(&mut mem, &buf),
        Err(ElfError::OverlappingSegments(..))
    ));
    assert_eq!(mem.page_count(), 0);

    let mut bad = valid_elf();
    put_u64(&mut bad, 64 + 16, u64::MAX - 0x10);
    let mut mem = GuestMemory::new();
    assert!(matches!(
        load_elf(&mut mem, &bad),
        Err(ElfError::InvalidSegment(..))
    ));
}

#[test]
fn ignores_non_load_segments_and_requires_at_least_one_load() {
    let mut buf = vec![0u8; 64 + 56 + 16];
    buf[..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    put_u16(&mut buf, 16, 2);
    put_u16(&mut buf, 18, 183);
    put_u32(&mut buf, 20, 1);
    put_u64(&mut buf, 24, BASE);
    put_u64(&mut buf, 32, 64);
    put_u16(&mut buf, 52, 64);
    put_u16(&mut buf, 54, 56);
    put_u16(&mut buf, 56, 1);
    phdr(&mut buf[64..120], 4, 0, 0, 0, 0, 0, 0); // PT_NOTE only
    let mut mem = GuestMemory::new();
    assert!(matches!(
        load_elf(&mut mem, &buf),
        Err(ElfError::NoLoadableSegment)
    ));
}

#[test]
fn stack_layout_is_aligned_and_matches_the_linux_aarch64_abi() {
    let mut mem = GuestMemory::new();
    let stack_base = 0x7000_0000u64;
    let stack_size = 0x4000usize;
    let argv = vec![b"prog".to_vec(), b"alpha".to_vec()];
    let envp = vec![b"K=V".to_vec()];
    let auxv = vec![(6u64, 4096u64), (3, 0), (31, 0), (0, 0)];
    let random = [7u8; 16];
    let sp = setup_stack(
        &mut mem,
        &StackSpec {
            base: stack_base,
            size: stack_size,
            argv: &argv,
            envp: &envp,
            auxv: &auxv,
            random,
        },
    )
    .unwrap();
    assert_eq!(sp % 16, 0);

    let argc = mem.read_u64(sp).unwrap();
    assert_eq!(argc, 2);
    let p_argv0 = mem.read_u64(sp + 8).unwrap();
    let p_argv1 = mem.read_u64(sp + 16).unwrap();
    assert_eq!(mem.read_cstr(p_argv0, 64).unwrap(), b"prog");
    assert_eq!(mem.read_cstr(p_argv1, 64).unwrap(), b"alpha");
    assert_eq!(mem.read_u64(sp + 24).unwrap(), 0);
    let p_env0 = mem.read_u64(sp + 32).unwrap();
    assert_eq!(mem.read_cstr(p_env0, 64).unwrap(), b"K=V");
    assert_eq!(mem.read_u64(sp + 40).unwrap(), 0);

    // auxv starts at sp + 48: pairs (key, value), terminated by AT_NULL.
    let mut cur = sp + 48;
    let mut seen = Vec::new();
    loop {
        let key = mem.read_u64(cur).unwrap();
        let value = mem.read_u64(cur + 8).unwrap();
        seen.push((key, value));
        cur += 16;
        if key == 0 {
            break;
        }
    }
    assert_eq!(seen[0], (6, 4096));
    let random_ptr = seen[1].1;
    assert_eq!(seen[1].0, 3);
    assert!(random_ptr >= stack_base && random_ptr + 16 <= stack_base + stack_size as u64);
    assert_eq!(mem.read(random_ptr, 16).unwrap(), random);
    let execfn_ptr = seen[2].1;
    assert_eq!(seen[2].0, 31);
    assert_eq!(mem.read_cstr(execfn_ptr, 64).unwrap(), b"prog");
    assert_eq!(seen[3], (0, 0));
}

#[test]
fn stack_rejects_undersized_region_and_bad_alignment() {
    let mut mem = GuestMemory::new();
    let big_argv = vec![vec![b'a'; PAGE_SIZE + 1]];
    let auxv = vec![(0u64, 0u64)];
    let err = setup_stack(
        &mut mem,
        &StackSpec {
            base: 0x7000_0000,
            size: PAGE_SIZE,
            argv: &big_argv,
            envp: &[],
            auxv: &auxv,
            random: [0; 16],
        },
    );
    assert_eq!(err, Err(ElfError::StackTooSmall));
    let argv = vec![b"x".to_vec()];
    assert_eq!(mem.page_count(), 0);
    assert!(matches!(
        setup_stack(
            &mut mem,
            &StackSpec {
                base: 0x7000_0001,
                size: 2 * PAGE_SIZE,
                argv: &argv,
                envp: &[],
                auxv: &auxv,
                random: [0; 16]
            }
        ),
        Err(ElfError::Memory(dinoe_mem::MemError::Unaligned(..)))
    ));
}

#[test]
fn protections_map_from_p_flags_and_non_exec_segments_can_be_written() {
    let mut buf = valid_elf();
    buf.resize(0x3000, 0);
    put_u16(&mut buf, 56, 2);
    put_u64(&mut buf, 24, BASE);
    phdr(&mut buf[64..120], 1, 5, 0x1000, BASE, 8, 0x1000, 0x1000);
    phdr(
        &mut buf[120..176],
        1,
        6,
        0x2000,
        BASE + 0x2000,
        8,
        0x10,
        0x1000,
    );
    buf[0x2000..0x2008].copy_from_slice(b"data1234");
    let mut mem = GuestMemory::new();
    let loaded = load_elf(&mut mem, &buf).unwrap();
    assert_eq!(loaded.image_end, BASE + 0x2010);
    assert_eq!(mem.read(BASE + 0x2000, 8).unwrap(), b"data1234");
    mem.write(BASE + 0x2008, b"ok").unwrap();
    assert_eq!(
        mem.fetch_u32(BASE + 0x2000),
        Err(dinoe_mem::MemError::Permission(BASE + 0x2000))
    );
}
