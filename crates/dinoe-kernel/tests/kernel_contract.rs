use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_APPEND, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::time::{CLOCK_MONOTONIC, CLOCK_REALTIME, REALTIME_EPOCH_NS};
use dinoe_abi::{AT_FDCWD, PAGE_SIZE, UTSNAME_LEN};
use dinoe_cpu::CpuState;
use dinoe_kernel::vfs::{FileKind, FsError, MemFs};
use dinoe_kernel::{Access, FdEntry, Kernel, Limits, MMAP_BASE, OpenFile};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const HEAP: u64 = 0x4_0000;

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
}

fn setup_with(limits: Limits, stdin: &[u8], seed: u64) -> H {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"welcome\n").unwrap();
    let mut mem = GuestMemory::new();
    mem.map(DATA, 4 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new(fs, stdin.to_vec(), HEAP, limits, seed),
        cpu: CpuState::new(CODE, DATA + 0x3000),
        mem,
    }
}

fn setup() -> H {
    setup_with(Limits::default(), b"stdin-data", 7)
}

impl H {
    fn sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        self.sys_raw(nr.as_u64(), args)
    }
    fn sys_raw(&mut self, nr: u64, args: [u64; 6]) -> i64 {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr);
        for (i, a) in args.iter().enumerate() {
            self.cpu.set_reg(i, *a);
        }
        self.k.handle_syscall(&mut self.cpu, &mut self.mem);
        assert_eq!(self.cpu.pc(), CODE + 4, "syscall must advance PC by 4");
        self.cpu.reg(0) as i64
    }
    fn cstr(&mut self, s: &str) -> u64 {
        let addr = SCRATCH + 0x100;
        self.mem.write(addr, s.as_bytes()).unwrap();
        self.mem.write(addr + s.len() as u64, &[0]).unwrap();
        addr
    }
    fn open(&mut self, path: &str, flags: u32) -> i64 {
        let ptr = self.cstr(path);
        self.sys(
            Sysno::Openat,
            [AT_FDCWD as u64, ptr, u64::from(flags), 0, 0, 0],
        )
    }
    fn write_fd(&mut self, fd: i64, buf: u64, len: u64) -> i64 {
        self.sys(Sysno::Write, [fd as u64, buf, len, 0, 0, 0])
    }
    fn read_fd(&mut self, fd: i64, buf: u64, len: u64) -> i64 {
        self.sys(Sysno::Read, [fd as u64, buf, len, 0, 0, 0])
    }
}

fn neg(e: Errno) -> i64 {
    e.return_value()
}

#[test]
fn vfs_normalizes_paths_and_contains_dotdot_at_root() {
    assert_eq!(MemFs::normalize("/", "/etc/../etc/motd"), "/etc/motd");
    assert_eq!(MemFs::normalize("/a/b", "../../../../x"), "/x");
    assert_eq!(MemFs::normalize("/", "."), "/");
    assert_eq!(MemFs::normalize("/", "///a//b/./c/"), "/a/b/c");

    let mut fs = MemFs::new();
    fs.add_file("/a/b/c.txt", b"abc").unwrap();
    assert_eq!(fs.kind("/a"), Some(FileKind::Dir));
    assert_eq!(fs.kind("/a/b/c.txt"), Some(FileKind::File));
    assert_eq!(fs.kind("/missing"), None);
    assert_eq!(fs.kind("/"), Some(FileKind::Dir));
    assert_eq!(fs.read_at("/a/b/c.txt", 1, 10).unwrap(), b"bc");
    assert_eq!(fs.read_at("/a/b/c.txt", 3, 10).unwrap(), b"");
    assert_eq!(fs.add_file("/a/b/c.txt/x", b"x"), Err(FsError::NotDir));
    assert_eq!(fs.add_file("/", b"x"), Err(FsError::IsDir));
    assert_eq!(fs.add_file("/a/b", b"x"), Err(FsError::IsDir));
    assert_eq!(fs.create_file("/a/b/c.txt"), Err(FsError::Exists));
    assert_eq!(fs.create_file("/missing/file"), Err(FsError::NotFound));
    assert_eq!(fs.create_file("/a/new"), Ok(()));
    assert_eq!(fs.total_bytes(), 3);
    // Entries: /tmp, /a, /a/b, /a/b/c.txt, /a/new
    assert_eq!(fs.entry_count(), 5);
}

#[test]
fn open_write_lseek_read_and_append_roundtrip() {
    let mut h = setup();
    assert_eq!(h.open("/work.txt", O_CREAT | O_RDWR), 3);
    assert_eq!(h.open("/work.txt", O_RDONLY), 4);

    h.mem.write(SCRATCH, b"hello").unwrap();
    assert_eq!(h.write_fd(3, SCRATCH, 5), 5);
    assert_eq!(h.k.fs().read_at("/work.txt", 0, 100), Some(&b"hello"[..]));

    // lseek(fd, 1, SEEK_SET) then read -> "ello"
    assert_eq!(h.sys(Sysno::Lseek, [3, 1, 0, 0, 0, 0]), 1);
    assert_eq!(h.read_fd(3, SCRATCH + 0x200, 16), 4);
    assert_eq!(h.mem.read(SCRATCH + 0x200, 4).unwrap(), b"ello");
    // read at EOF returns 0
    assert_eq!(h.read_fd(3, SCRATCH + 0x200, 16), 0);
    // SEEK_END and write in the middle
    assert_eq!(h.sys(Sysno::Lseek, [3, (-2i64) as u64, 2, 0, 0, 0]), 3);
    h.mem.write(SCRATCH, b"LLO").unwrap();
    assert_eq!(h.write_fd(3, SCRATCH, 3), 3);
    assert_eq!(h.k.fs().read_at("/work.txt", 0, 100), Some(&b"helLLO"[..]));
    // second descriptor has its own offset at 0
    assert_eq!(h.read_fd(4, SCRATCH + 0x200, 100), 6);
    assert_eq!(h.mem.read(SCRATCH + 0x200, 6).unwrap(), b"helLLO");
    // close then reuse
    assert_eq!(h.sys(Sysno::Close, [3, 0, 0, 0, 0, 0]), 0);
    assert_eq!(neg(Errno::BadF), h.sys(Sysno::Close, [3, 0, 0, 0, 0, 0]));
    assert_eq!(neg(Errno::BadF), h.write_fd(3, SCRATCH, 1));
    assert_eq!(h.open("/new.txt", O_CREAT | O_WRONLY), 3);

    // O_APPEND ignores the file offset and writes at EOF.
    let fd = h.open("/work.txt", O_WRONLY | O_APPEND);
    h.mem.write(SCRATCH, b"!").unwrap();
    assert_eq!(h.write_fd(fd, SCRATCH, 1), 1);
    assert_eq!(h.k.fs().read_at("/work.txt", 0, 100), Some(&b"helLLO!"[..]));
}

#[test]
fn open_flags_permissions_and_errors() {
    let mut h = setup();
    assert_eq!(neg(Errno::NoEnt), h.open("/missing", O_RDONLY));
    assert_eq!(neg(Errno::NoEnt), h.open("", O_RDONLY));
    assert_eq!(neg(Errno::IsDir), h.open("/etc", O_RDONLY));
    assert_eq!(neg(Errno::IsDir), h.open("/", O_RDONLY));
    assert_eq!(neg(Errno::NotDir), h.open("/etc/motd", O_RDONLY | 0o200000));
    assert_eq!(h.open("/etc/motd", O_RDONLY), 3);
    assert_eq!(
        neg(Errno::Exists),
        h.open("/etc/motd", O_CREAT | O_EXCL | O_RDONLY)
    );
    assert_eq!(neg(Errno::Acces), h.open("/etc/motd", O_RDONLY | O_TRUNC));
    assert_eq!(neg(Errno::NoEnt), h.open("/etc/../nope", O_RDONLY));
    assert_eq!(h.open("/etc/../etc/./motd", O_RDONLY), 4);

    // Write-only descriptor cannot read; read-only cannot write.
    let fd = h.open("/wo", O_CREAT | O_WRONLY);
    assert_eq!(neg(Errno::BadF), h.read_fd(fd, SCRATCH, 1));
    let ro = h.open("/etc/motd", O_RDONLY);
    assert_eq!(neg(Errno::BadF), h.write_fd(ro, SCRATCH, 1));

    assert_eq!(neg(Errno::Inval), h.open("/x", 0o10000000)); // O_PATH is not implemented
    // Bad dirfd (not AT_FDCWD and not an open dir fd).
    let ptr = h.cstr("/etc/motd");
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Openat, [5, ptr, u64::from(O_RDONLY), 0, 0, 0])
    );
    // Unmapped path pointer -> EFAULT.
    assert_eq!(
        neg(Errno::Fault),
        h.sys(
            Sysno::Openat,
            [AT_FDCWD as u64, 0xdead_0000, u64::from(O_RDONLY), 0, 0, 0]
        )
    );
    // Path without NUL within PATH_MAX -> ENAMETOOLONG.
    let len = 4096usize;
    let scratch = DATA;
    h.mem.write(scratch, &vec![b'a'; len]).unwrap();
    assert_eq!(
        neg(Errno::NameTooLong),
        h.sys(
            Sysno::Openat,
            [AT_FDCWD as u64, scratch, u64::from(O_RDONLY), 0, 0, 0]
        )
    );
}

#[test]
fn stdio_stdin_eof_close_and_lseek() {
    let mut h = setup(); // stdin = "stdin-data"
    assert_eq!(h.read_fd(0, SCRATCH, 5), 5);
    assert_eq!(h.mem.read(SCRATCH, 5).unwrap(), b"stdin");
    assert_eq!(h.read_fd(0, SCRATCH, 100), 5);
    assert_eq!(h.mem.read(SCRATCH, 5).unwrap(), b"-data");
    assert_eq!(h.read_fd(0, SCRATCH, 100), 0);
    assert_eq!(neg(Errno::BadF), h.write_fd(0, SCRATCH, 1));
    assert_eq!(neg(Errno::BadF), h.read_fd(1, SCRATCH, 1));

    h.mem.write(SCRATCH, b"out").unwrap();
    h.mem.write(SCRATCH + 8, b"err").unwrap();
    assert_eq!(h.write_fd(1, SCRATCH, 3), 3);
    assert_eq!(h.write_fd(2, SCRATCH + 8, 3), 3);
    assert_eq!(h.k.stdout(), b"out");
    assert_eq!(h.k.stderr(), b"err");
    assert_eq!(neg(Errno::SPipe), h.sys(Sysno::Lseek, [1, 0, 0, 0, 0, 0]));

    // count == 0 succeeds even with an invalid buffer.
    assert_eq!(h.write_fd(1, 0xdead_0000, 0), 0);
    assert_eq!(h.read_fd(0, 0xdead_0000, 0), 0);

    // Closing stdout makes later writes fail with EBADF.
    assert_eq!(h.sys(Sysno::Close, [1, 0, 0, 0, 0, 0]), 0);
    assert_eq!(neg(Errno::BadF), h.write_fd(1, SCRATCH, 3));
    // Replacing stdin rewinds the buffer.
    h.k.replace_stdin(b"xy".to_vec());
    assert_eq!(h.read_fd(0, SCRATCH, 10), 2);
    assert_eq!(h.k.stdin_remaining(), b"");
}

#[test]
fn readv_and_writev_scatter_gather_with_validation() {
    let mut h = setup_with(Limits::default(), b"abcdef", 1);
    // iovec at SCRATCH: [ptr, len] pairs.
    let b1 = SCRATCH + 0x200;
    let b2 = SCRATCH + 0x300;
    h.mem.write_u64(SCRATCH, b1).unwrap();
    h.mem.write_u64(SCRATCH + 8, 2).unwrap();
    h.mem.write_u64(SCRATCH + 16, b2).unwrap();
    h.mem.write_u64(SCRATCH + 24, 3).unwrap();
    assert_eq!(h.sys(Sysno::Readv, [0, SCRATCH, 2, 0, 0, 0]), 5);
    assert_eq!(h.mem.read(b1, 2).unwrap(), b"ab");
    assert_eq!(h.mem.read(b2, 3).unwrap(), b"cde");

    let out1 = SCRATCH + 0x400;
    let out2 = SCRATCH + 0x500;
    h.mem.write(out1, b"HI").unwrap();
    h.mem.write(out2, b"THERE").unwrap();
    h.mem.write_u64(SCRATCH, out1).unwrap();
    h.mem.write_u64(SCRATCH + 8, 2).unwrap();
    h.mem.write_u64(SCRATCH + 16, out2).unwrap();
    h.mem.write_u64(SCRATCH + 24, 5).unwrap();
    assert_eq!(h.sys(Sysno::Writev, [1, SCRATCH, 2, 0, 0, 0]), 7);
    assert_eq!(h.k.stdout(), b"HITHERE");

    // Negative and oversized iovcnt are rejected.
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Writev, [1, SCRATCH, u32::MAX as u64, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Readv, [0, SCRATCH, 1025, 0, 0, 0])
    );
    // Bad iovec pointer.
    assert_eq!(
        neg(Errno::Fault),
        h.sys(Sysno::Readv, [0, 0xdead_0000, 1, 0, 0, 0])
    );
    // Zero iovecs returns 0 without touching the pointer, but still validates the fd.
    assert_eq!(h.sys(Sysno::Writev, [1, 0xdead_0000, 0, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Readv, [1, 0xdead_0000, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Writev, [99, 0xdead_0000, 0, 0, 0, 0])
    );
    // Zero iovecs on a readable fd returns 0 without dereferencing the pointer.
    assert_eq!(h.sys(Sysno::Readv, [0, 0xdead_0000, 0, 0, 0, 0]), 0);
    // A fault on the second iovec returns the partial byte count.
    h.mem.write_u64(SCRATCH + 8, 2).unwrap();
    h.mem.write_u64(SCRATCH + 16, 0xdead_0000).unwrap();
    h.mem.write_u64(SCRATCH + 24, 3).unwrap();
    h.mem.write(out1, b"ZZ").unwrap();
    assert_eq!(h.sys(Sysno::Writev, [1, SCRATCH, 2, 0, 0, 0]), 2);
    assert_eq!(h.k.stdout(), b"HITHEREZZ");
}

#[test]
fn output_budget_shared_between_stdout_and_stderr() {
    let limits = Limits {
        max_output_bytes: 8,
        ..Limits::default()
    };
    let mut h = setup_with(limits, b"", 1);
    h.mem.write(SCRATCH, b"0123456789AB").unwrap();
    assert_eq!(h.write_fd(1, SCRATCH, 12), 8, "short write fills budget");
    assert_eq!(h.k.stdout(), b"01234567");
    assert_eq!(neg(Errno::NoSpc), h.write_fd(1, SCRATCH, 1));
    assert_eq!(neg(Errno::NoSpc), h.write_fd(2, SCRATCH, 1));
    assert_eq!(h.write_fd(1, SCRATCH, 0), 0);
}

#[test]
fn file_size_and_total_filesystem_limits() {
    let limits = Limits {
        max_file_bytes: 8,
        max_fs_bytes: 20, // 8 bytes preloaded /etc/motd + 8 for /a + 4 for /b
        ..Limits::default()
    };
    let mut h = setup_with(limits, b"", 1);
    let fd = h.open("/a", O_CREAT | O_RDWR);
    h.mem.write(SCRATCH, b"123456789").unwrap();
    assert_eq!(neg(Errno::FBig), h.write_fd(fd, SCRATCH, 9));
    assert_eq!(h.k.fs().read_at("/a", 0, 100), Some(&b""[..]));
    assert_eq!(h.write_fd(fd, SCRATCH, 8), 8);
    let fd2 = h.open("/b", O_CREAT | O_RDWR);
    h.mem.write(SCRATCH, b"12345").unwrap();
    assert_eq!(neg(Errno::NoSpc), h.write_fd(fd2, SCRATCH, 5));
    assert_eq!(h.write_fd(fd2, SCRATCH, 4), 4);
    // Sparse write beyond the file cap fails without resizing.
    assert_eq!(h.sys(Sysno::Lseek, [fd2 as u64, 7, 0, 0, 0, 0]), 7);
    assert_eq!(neg(Errno::FBig), h.write_fd(fd2, SCRATCH, 2));
    assert_eq!(h.k.fs().total_bytes(), 20);
}

#[test]
fn empty_file_flood_is_capped_by_max_files() {
    let limits = Limits {
        max_files: 6, // /tmp + /etc + /etc/motd = 3 pre-existing entries
        ..Limits::default()
    };
    let mut h = setup_with(limits, b"", 1);
    assert_eq!(h.open("/f1", O_CREAT | O_RDWR), 3);
    assert_eq!(h.open("/f2", O_CREAT | O_RDWR), 4);
    assert_eq!(h.open("/f3", O_CREAT | O_RDWR), 5);
    assert_eq!(neg(Errno::NoSpc), h.open("/f4", O_CREAT | O_RDWR));
    assert_eq!(neg(Errno::NoEnt), h.open("/f4", O_RDONLY));
    // Existing files can still be opened when the entry budget is full.
    assert_eq!(h.open("/f1", O_RDONLY), 6);
}

#[test]
fn getrandom_is_deterministic_per_seed_and_handles_faults() {
    let mut a = setup_with(Limits::default(), b"", 42);
    let mut b = setup_with(Limits::default(), b"", 42);
    let mut c = setup_with(Limits::default(), b"", 43);
    assert_eq!(a.sys(Sysno::Getrandom, [SCRATCH, 32, 0, 0, 0, 0]), 32);
    assert_eq!(b.sys(Sysno::Getrandom, [SCRATCH, 32, 0, 0, 0, 0]), 32);
    assert_eq!(c.sys(Sysno::Getrandom, [SCRATCH, 32, 0, 0, 0, 0]), 32);
    let first = a.mem.read(SCRATCH, 32).unwrap();
    assert_eq!(first, b.mem.read(SCRATCH, 32).unwrap());
    assert_ne!(first, c.mem.read(SCRATCH, 32).unwrap());
    assert_ne!(first, vec![0u8; 32]);

    // The second call continues the stream instead of repeating it.
    assert_eq!(
        a.sys(Sysno::Getrandom, [SCRATCH + 0x200, 16, 0, 0, 0, 0]),
        16
    );
    let second = a.mem.read(SCRATCH + 0x200, 16).unwrap();
    // A faulting call returns EFAULT and must not advance the RNG state.
    assert_eq!(
        neg(Errno::Fault),
        a.sys(Sysno::Getrandom, [0xdead_0000, 8, 0, 0, 0, 0])
    );
    assert_eq!(
        a.sys(Sysno::Getrandom, [SCRATCH + 0x400, 16, 0, 0, 0, 0]),
        16
    );
    let third = a.mem.read(SCRATCH + 0x400, 16).unwrap();

    // A fresh sandbox with the same seed produces the exact same 64-byte stream.
    let mut fresh = setup_with(Limits::default(), b"", 42);
    assert_eq!(fresh.sys(Sysno::Getrandom, [SCRATCH, 64, 0, 0, 0, 0]), 64);
    let all = fresh.mem.read(SCRATCH, 64).unwrap();
    assert_eq!(&all[..32], &first[..]);
    assert_eq!(&all[32..48], &second[..]);
    assert_eq!(&all[48..64], &third[..]);

    assert_eq!(
        neg(Errno::Inval),
        a.sys(Sysno::Getrandom, [SCRATCH, 8, 8, 0, 0, 0])
    );
    assert_eq!(a.sys(Sysno::Getrandom, [0xdead_0000, 0, 0, 0, 0, 0]), 0);
    // Very large requests are chunked to MAX_RANDOM_CHUNK (65536).
    let big = 0x5_0000;
    a.mem.map(big, 65536, Prot::READ_WRITE).unwrap();
    assert_eq!(a.sys(Sysno::Getrandom, [big, 100_000, 0, 0, 0, 0]), 65536);
}

#[test]
fn virtual_clock_nanosleep_and_resolution() {
    let mut h = setup();
    let ts = SCRATCH + 0x100;
    assert_eq!(
        h.sys(Sysno::ClockGettime, [CLOCK_MONOTONIC, ts, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.mem.read_u64(ts).unwrap(), 0);
    assert_eq!(h.mem.read_u64(ts + 8).unwrap(), 0);

    assert_eq!(
        h.sys(Sysno::ClockGettime, [CLOCK_REALTIME, ts, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.mem.read_u64(ts).unwrap(),
        REALTIME_EPOCH_NS / 1_000_000_000
    );
    assert_eq!(
        h.mem.read_u64(ts + 8).unwrap(),
        REALTIME_EPOCH_NS % 1_000_000_000
    );

    // Sleep 2 s + 500 ms; remaining-time pointer gets zeroed.
    let req = SCRATCH + 0x200;
    let rem = SCRATCH + 0x220;
    h.mem.write_u64(req, 2).unwrap();
    h.mem.write_u64(req + 8, 500_000_000).unwrap();
    h.mem.write_u64(rem, 99).unwrap();
    assert_eq!(h.sys(Sysno::Nanosleep, [req, rem, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(rem).unwrap(), 0);
    assert_eq!(h.mem.read_u64(rem + 8).unwrap(), 0);
    assert_eq!(
        h.sys(Sysno::ClockGettime, [CLOCK_MONOTONIC, ts, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.mem.read_u64(ts).unwrap(), 2);
    assert_eq!(h.mem.read_u64(ts + 8).unwrap(), 500_000_000);
    assert_eq!(h.sys(Sysno::ClockGettime, [7, ts, 0, 0, 0, 0]), 0); // BOOTTIME

    // Invalid clock ids and timespecs.
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::ClockGettime, [99, ts, 0, 0, 0, 0])
    );
    h.mem.write_u64(req, 1).unwrap();
    h.mem.write_u64(req + 8, 1_000_000_000).unwrap();
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0])
    );
    h.mem.write_u64(req, (-1i64) as u64).unwrap();
    h.mem.write_u64(req + 8, 0).unwrap();
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0])
    );
    // Bad rem pointer fails before advancing the clock.
    h.mem.write_u64(req, 0).unwrap();
    h.mem.write_u64(req + 8, 10).unwrap();
    assert_eq!(
        neg(Errno::Fault),
        h.sys(Sysno::Nanosleep, [req, 0xdead_0000, 0, 0, 0, 0])
    );
    assert_eq!(
        h.sys(Sysno::ClockGettime, [CLOCK_MONOTONIC, ts, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.mem.read_u64(ts + 8).unwrap(),
        500_000_000,
        "clock unchanged after EFAULT"
    );
    // clock_getres reports 1 ns; NULL res pointer is allowed.
    assert_eq!(
        h.sys(Sysno::ClockGetres, [CLOCK_MONOTONIC, ts, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.mem.read_u64(ts).unwrap(), 0);
    assert_eq!(h.mem.read_u64(ts + 8).unwrap(), 1);
    assert_eq!(
        h.sys(Sysno::ClockGetres, [CLOCK_MONOTONIC, 0, 0, 0, 0, 0]),
        0
    );
}

#[test]
fn uname_and_credentials_and_exit_status() {
    let mut h = setup();
    assert_eq!(h.sys(Sysno::Uname, [SCRATCH, 0, 0, 0, 0, 0]), 0);
    let raw = h.mem.read(SCRATCH, 6 * UTSNAME_LEN).unwrap();
    let field = |i: usize| -> String {
        let slice = &raw[i * UTSNAME_LEN..(i + 1) * UTSNAME_LEN];
        let end = slice.iter().position(|b| *b == 0).unwrap();
        String::from_utf8(slice[..end].to_vec()).unwrap()
    };
    assert_eq!(field(0), "Linux");
    assert_eq!(field(1), "dinoe");
    assert_eq!(field(4), "aarch64");
    assert_eq!(
        neg(Errno::Fault),
        h.sys(Sysno::Uname, [0xdead_0000, 0, 0, 0, 0, 0])
    );

    assert_eq!(h.sys(Sysno::Getpid, [0; 6]), 1);
    assert_eq!(h.sys(Sysno::Gettid, [0; 6]), 1);
    assert_eq!(h.sys(Sysno::Getppid, [0; 6]), 0);
    assert_eq!(h.sys(Sysno::Getuid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::Geteuid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::Getgid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::Getegid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::SetTidAddress, [0xdead_0000, 0, 0, 0, 0, 0]), 1);
    assert_eq!(h.sys(Sysno::SetRobustList, [SCRATCH, 24, 0, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::SetRobustList, [SCRATCH, 8, 0, 0, 0, 0])
    );

    assert_eq!(h.sys(Sysno::ExitGroup, [300, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.exit_code(), Some(44));
    assert_eq!(h.k.limits(), &Limits::default());
}

#[test]
fn heap_brk_grows_shrinks_and_respects_limits() {
    let limits = Limits {
        max_guest_pages: 16,
        ..Limits::default()
    };
    let mut h = setup_with(limits, b"", 1);
    let base_pages = h.mem.page_count(); // pre-mapped test-data pages
    assert_eq!(h.sys(Sysno::Brk, [0, 0, 0, 0, 0, 0]), HEAP as i64);
    // Grow by two pages + 1 byte -> three pages mapped.
    let grown = HEAP + 8193;
    assert_eq!(h.sys(Sysno::Brk, [grown, 0, 0, 0, 0, 0]), grown as i64);
    assert_eq!(h.mem.page_count(), base_pages + 3);
    h.mem.write(HEAP + 8192, b"z").unwrap();
    // Request below heap_start is ignored (returns current break).
    assert_eq!(h.sys(Sysno::Brk, [HEAP - 1, 0, 0, 0, 0, 0]), grown as i64);
    // Shrink back to heap_start releases all three heap pages.
    assert_eq!(h.sys(Sysno::Brk, [HEAP, 0, 0, 0, 0, 0]), HEAP as i64);
    assert_eq!(h.mem.page_count(), base_pages);
    // Exceeding the page limit returns the old break and maps nothing.
    assert_eq!(
        h.sys(Sysno::Brk, [HEAP + 20 * PAGE_SIZE as u64, 0, 0, 0, 0, 0]),
        HEAP as i64
    );
    assert_eq!(h.mem.page_count(), base_pages);
}

#[test]
fn mmap_mprotect_munmap_and_wx_enforcement() {
    let mut h = setup_with(
        Limits {
            max_guest_pages: 16,
            ..Limits::default()
        },
        b"",
        1,
    );
    let rw = 1 | 2; // PROT_READ | PROT_WRITE
    let anon = 0x2 | 0x20; // MAP_PRIVATE | MAP_ANONYMOUS
    let addr = h.sys(Sysno::Mmap, [0, 5000, rw, anon, u64::MAX, 0]);
    assert_eq!(addr, MMAP_BASE as i64);
    assert_eq!(h.mem.page_count(), 6);
    h.mem.write(MMAP_BASE, b"ok").unwrap();
    let addr2 = h.sys(Sysno::Mmap, [0, 4096, rw, anon, u64::MAX, 0]);
    assert_eq!(addr2, (MMAP_BASE + 0x2000) as i64);

    // W^X: writable + executable is refused; so is mprotect to RWX.
    assert_eq!(
        neg(Errno::Acces),
        h.sys(Sysno::Mmap, [0, 4096, (2 | 4) as u64, 0x22, u64::MAX, 0])
    );
    assert_eq!(
        neg(Errno::Acces),
        h.sys(Sysno::Mprotect, [MMAP_BASE, 4096, (2 | 4) as u64, 0, 0, 0])
    );
    // mprotect read-only then write fails.
    assert_eq!(h.sys(Sysno::Mprotect, [MMAP_BASE, 4096, 1, 0, 0, 0]), 0);
    assert!(h.mem.write(MMAP_BASE, b"x").is_err());
    assert_eq!(h.mem.read(MMAP_BASE, 2).unwrap(), b"ok");
    // mprotect over an unmapped page -> ENOMEM.
    let big = MMAP_BASE + 0x2000;
    assert_eq!(
        neg(Errno::NoMem),
        h.sys(Sysno::Mprotect, [big, 2 * 4096, 1, 0, 0, 0])
    );

    // Invalid arguments.
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Mmap, [0, 0, rw, 0x22, u64::MAX, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Mmap, [0, 4096, rw, 0x02, 3, 0])
    ); // missing MAP_ANONYMOUS
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Mmap, [0, 4096, 8, 0x22, u64::MAX, 0])
    ); // bad PROT bit
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Munmap, [MMAP_BASE + 1, 4096, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Munmap, [MMAP_BASE, 0, 0, 0, 0, 0])
    );
    // Exceeding the page limit.
    assert_eq!(
        neg(Errno::NoMem),
        h.sys(Sysno::Mmap, [0, 20 * 4096, rw, 0x22, u64::MAX, 0])
    );

    // munmap removes both mappings; mapping again reuses the space.
    assert_eq!(h.sys(Sysno::Munmap, [MMAP_BASE, 3 * 4096, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.page_count(), 4);
    assert_eq!(
        h.sys(Sysno::Mmap, [0, 4096, rw, anon, u64::MAX, 0]),
        MMAP_BASE as i64
    );

    // MAP_FIXED replaces an existing mapping at the fixed address.
    let fixed = MMAP_BASE + 0x10000;
    let flags = 0x22 | 0x10; // PRIVATE | ANON | FIXED
    assert_eq!(
        h.sys(Sysno::Mmap, [fixed, 4096, 2, flags, u64::MAX, 0]),
        fixed as i64
    );
    assert_eq!(h.mem.page_count(), 6);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Mmap, [fixed + 1, 4096, 2, flags, u64::MAX, 0])
    );
}

#[test]
fn unknown_syscalls_return_enosys_and_are_recorded_once() {
    let mut h = setup();
    assert_eq!(neg(Errno::NoSys), h.sys_raw(221, [0; 6])); // execve not in M0
    assert_eq!(neg(Errno::NoSys), h.sys_raw(221, [0; 6]));
    assert_eq!(neg(Errno::NoSys), h.sys_raw(9999, [0; 6]));
    assert_eq!(h.k.unsupported_syscalls(), vec![221, 9999]);
}

#[test]
fn state_is_cloneable_and_independent_for_fork_snapshots() {
    let mut a = setup();
    let fd = a.open("/log", O_CREAT | O_RDWR);
    a.mem.write(SCRATCH, b"parent").unwrap();
    assert_eq!(a.write_fd(fd, SCRATCH, 6), 6);
    let mut b = setup();
    b.cpu = a.cpu.clone();
    b.mem = a.mem.clone();
    b.k = a.k.clone();
    // Fork state is fully independent.
    b.mem.write(SCRATCH, b"child!").unwrap();
    assert_eq!(b.write_fd(fd, SCRATCH, 6), 6);
    assert_eq!(b.sys(Sysno::Lseek, [fd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(b.read_fd(fd, SCRATCH + 0x200, 32), 12);
    assert_eq!(b.mem.read(SCRATCH + 0x200, 12).unwrap(), b"parentchild!");
    assert_eq!(a.k.fs().read_at("/log", 0, 100), Some(&b"parent"[..]));
    assert_eq!(b.mem.read(SCRATCH, 6).unwrap(), b"child!");
}

#[test]
fn fd_entry_types_are_serializable_shapes() {
    // Compile-time guard that fork/snapshot state exposes plain data types.
    let entry = FdEntry::File(OpenFile {
        path: "/x".into(),
        offset: 0,
        access: Access::ReadOnly,
        append: false,
    });
    assert!(matches!(entry, FdEntry::File(_)));
}
