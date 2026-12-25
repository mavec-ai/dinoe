use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{
    O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::time::{CLOCK_MONOTONIC, CLOCK_REALTIME, REALTIME_EPOCH_NS};
use dinoe_abi::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, PAGE_SIZE,
    UTIME_NOW, UTIME_OMIT, UTSNAME_LEN,
};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::vfs::{FileKind, FsError, MemFs, NodeMeta, Timestamp};
use dinoe_kernel::{Access, FdEntry, Kernel, Limits, MAX_IO_CHUNK, MMAP_BASE, OpenFile, VmRegion};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const T_DATA: u64 = DATA + 0x3000;
const HEAP: u64 = 0x4_0000;

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    cstr_next: usize,
}

fn setup_with(limits: Limits, stdin: &[u8], seed: u64) -> H {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"welcome\n").unwrap();
    setup_fs_with(fs, limits, stdin, seed)
}

fn setup_fs(fs: MemFs) -> H {
    setup_fs_with(fs, Limits::default(), b"", 7)
}

fn setup_fs_with(fs: MemFs, limits: Limits, stdin: &[u8], seed: u64) -> H {
    setup_fs_with_credentials(fs, limits, stdin, seed, Credentials::default())
}

fn setup_fs_with_credentials(
    fs: MemFs,
    limits: Limits,
    stdin: &[u8],
    seed: u64,
    credentials: Credentials,
) -> H {
    let mut mem = GuestMemory::new();
    mem.map(DATA, 4 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new_with_credentials(fs, stdin.to_vec(), HEAP, limits, seed, credentials),
        cpu: CpuState::new(CODE, DATA + 0x3000),
        mem,
        cstr_next: 0,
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
    /// Drive a syscall that may block on a virtual deadline until it completes.
    fn sleep_sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, a) in args.iter().enumerate() {
            self.cpu.set_reg(i, *a);
        }
        let pages = self.mem.page_count();
        let outcome = self
            .k
            .service_syscall(1, &mut self.cpu, &mut self.mem, pages);
        if outcome == dinoe_kernel::SyscallOutcome::Blocked {
            while self.k.thread(1).unwrap().blocked.is_some() {
                assert!(self.k.advance_next_deadline(), "sleep must have a deadline");
                self.k.poll_wakeups();
            }
            let outcome = self
                .k
                .service_syscall(1, &mut self.cpu, &mut self.mem, pages);
            assert_eq!(outcome, dinoe_kernel::SyscallOutcome::Completed);
        } else {
            assert_eq!(outcome, dinoe_kernel::SyscallOutcome::Completed);
        }
        assert_eq!(self.cpu.pc(), CODE + 4, "syscall must advance PC by 4");
        self.cpu.reg(0) as i64
    }
    fn cstr(&mut self, s: &str) -> u64 {
        // Rotate through 24 slots so tests that keep several path pointers
        // alive at once do not overwrite each other.
        let addr = SCRATCH + 0x100 + (self.cstr_next % 24) as u64 * 0x100;
        self.cstr_next += 1;
        self.mem.write(addr, s.as_bytes()).unwrap();
        self.mem.write(addr + s.len() as u64, &[0]).unwrap();
        addr
    }
    fn open(&mut self, path: &str, flags: u32) -> i64 {
        self.open_with_mode(path, flags, 0o644)
    }
    fn open_with_mode(&mut self, path: &str, flags: u32, mode: u32) -> i64 {
        let ptr = self.cstr(path);
        self.sys(
            Sysno::Openat,
            [
                AT_FDCWD as u64,
                ptr,
                u64::from(flags),
                u64::from(mode),
                0,
                0,
            ],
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
    // Read-only directory opens return a directory descriptor.
    assert_eq!(h.open("/etc", O_RDONLY), 3);
    assert_eq!(h.open("/", O_RDONLY), 4);
    assert_eq!(h.sys(Sysno::Close, [3, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Close, [4, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::NotDir),
        h.open("/etc/motd", O_RDONLY | O_DIRECTORY)
    );
    assert_eq!(h.open("/etc/motd", O_RDONLY), 3);
    assert_eq!(
        neg(Errno::Exists),
        h.open("/etc/motd", O_CREAT | O_EXCL | O_RDONLY)
    );
    let trunc_fd = h.open("/etc/motd", O_RDONLY | O_TRUNC);
    assert!(trunc_fd >= 3);
    assert_eq!(h.sys(Sysno::Close, [trunc_fd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.fs().file_len("/etc/motd"), Some(0));
    assert_eq!(neg(Errno::NoEnt), h.open("/etc/../nope", O_RDONLY));
    assert_eq!(h.open("/etc/../etc/./motd", O_RDONLY), 4);

    // Write-only descriptor cannot read; read-only cannot write.
    let fd = h.open("/wo", O_CREAT | O_WRONLY);
    assert_eq!(neg(Errno::BadF), h.read_fd(fd, SCRATCH, 1));
    let ro = h.open("/etc/motd", O_RDONLY);
    assert_eq!(neg(Errno::BadF), h.write_fd(ro, SCRATCH, 1));

    assert_eq!(neg(Errno::Inval), h.open("/x", 0o10000000)); // O_PATH is not implemented
    // Bad dirfd (not AT_FDCWD and not an open dir fd).
    let ptr = h.cstr("etc/motd");
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Openat, [77, ptr, u64::from(O_RDONLY), 0, 0, 0])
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

    // Sleep 2 s + 500 ms; Linux leaves the remaining-time pointer untouched on
    // successful completion (it is only written when a signal interrupts).
    let req = SCRATCH + 0x200;
    let rem = SCRATCH + 0x220;
    h.mem.write_u64(req, 2).unwrap();
    h.mem.write_u64(req + 8, 500_000_000).unwrap();
    h.mem.write_u64(rem, 99).unwrap();
    assert_eq!(h.sleep_sys(Sysno::Nanosleep, [req, rem, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(rem).unwrap(), 99);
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
        h.sleep_sys(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0])
    );
    h.mem.write_u64(req, (-1i64) as u64).unwrap();
    h.mem.write_u64(req + 8, 0).unwrap();
    assert_eq!(
        neg(Errno::Inval),
        h.sleep_sys(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0])
    );
    // An invalid rem pointer is not validated or written on a successful sleep.
    h.mem.write_u64(req, 0).unwrap();
    h.mem.write_u64(req + 8, 10).unwrap();
    assert_eq!(
        h.sleep_sys(Sysno::Nanosleep, [req, 0xdead_0000, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.sys(Sysno::ClockGettime, [CLOCK_MONOTONIC, ts, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.mem.read_u64(ts).unwrap(),
        2,
        "clock advanced by the 10ns sleep"
    );
    assert_eq!(h.mem.read_u64(ts + 8).unwrap(), 500_000_010);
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
        neg(Errno::BadF),
        h.sys(Sysno::Mmap, [0, 4096, rw, 0x02, 3, 0])
    ); // file-backed mapping with a closed fd
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Mmap, [0, 4096, rw, 0x01, 3, 0])
    ); // MAP_SHARED with a closed fd is still EBADF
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
    assert_eq!(neg(Errno::NoSys), h.sys_raw(435, [0; 6])); // clone3 is not implemented
    assert_eq!(neg(Errno::NoSys), h.sys_raw(435, [0; 6]));
    assert_eq!(neg(Errno::NoSys), h.sys_raw(9999, [0; 6]));
    assert_eq!(h.k.unsupported_syscalls(), vec![435, 9999]);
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

fn parse_dirents(bytes: &[u8]) -> Vec<(String, u8, u64)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let reclen = u16::from_le_bytes([bytes[off + 16], bytes[off + 17]]) as usize;
        assert!(reclen >= 24 && reclen.is_multiple_of(8));
        let ino = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        let dtype = bytes[off + 18];
        let name_end = bytes[off + 19..off + reclen]
            .iter()
            .position(|&b| b == 0)
            .unwrap()
            + 19;
        let name = String::from_utf8(bytes[off + 19..off + name_end].to_vec()).unwrap();
        out.push((name, dtype, ino));
        off += reclen;
    }
    out
}

#[test]
fn symlink_expansion_cannot_exceed_path_max() {
    let mut fs = MemFs::new();
    let component = "a".repeat(150);
    let parts: Vec<&str> = (0..27).map(|_| component.as_str()).collect();
    let deep_dir = format!("/{}", parts.join("/"));
    assert!(deep_dir.len() < dinoe_kernel::PATH_MAX);
    fs.add_dir(&deep_dir).unwrap();
    fs.add_symlink("/link", &deep_dir).unwrap();

    // Raw path is tiny, but symlink expansion plus the final component exceeds
    // PATH_MAX and must be rejected rather than producing an unencodable path.
    let raw = format!("/link/{}", "b".repeat(20));
    assert_eq!(fs.resolve_path("/", &raw, true), Err(FsError::NameTooLong));
    // Exactly at PATH_MAX is still accepted lexically.
    let fits = format!(
        "/link/{}",
        "b".repeat(dinoe_kernel::PATH_MAX - deep_dir.len() - 1)
    );
    assert_eq!(
        fs.resolve_path("/", &fits, true).unwrap().len(),
        dinoe_kernel::PATH_MAX
    );
}

#[test]
fn symlinks_are_resolved_read_and_created_inside_the_tree() {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"hello\n").unwrap();
    fs.add_dir("/etc/sub").unwrap();
    fs.add_symlink("/etc/alias", "motd").unwrap();
    fs.add_symlink("/etc/abs", "/etc/motd").unwrap();
    fs.add_symlink("/etc/dead", "missing").unwrap();
    fs.add_symlink("/etc/loop1", "loop2").unwrap();
    fs.add_symlink("/etc/loop2", "loop1").unwrap();
    fs.add_symlink("/etc/up", "../etc").unwrap();
    let mut h = setup_fs(fs);

    // readlinkat returns the stored target without following it.
    let path = h.cstr("/etc/alias");
    assert_eq!(
        h.sys(
            Sysno::Readlinkat,
            [AT_FDCWD as u64, path, SCRATCH, 64, 0, 0]
        ),
        4
    );
    assert_eq!(h.mem.read(SCRATCH, 4).unwrap(), b"motd");
    let path = h.cstr("/etc/up");
    assert_eq!(
        h.sys(
            Sysno::Readlinkat,
            [AT_FDCWD as u64, path, SCRATCH, 64, 0, 0]
        ),
        6
    );
    assert_eq!(h.mem.read(SCRATCH, 6).unwrap(), b"../etc");
    let path = h.cstr("/etc/motd");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Readlinkat,
            [AT_FDCWD as u64, path, SCRATCH, 64, 0, 0]
        )
    );
    // Buffer truncation without NUL and bufsiz == 0 rejected.
    let path = h.cstr("/etc/abs");
    assert_eq!(
        h.sys(Sysno::Readlinkat, [AT_FDCWD as u64, path, SCRATCH, 4, 0, 0]),
        4
    );
    assert_eq!(h.mem.read(SCRATCH, 4).unwrap(), b"/etc");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Readlinkat, [AT_FDCWD as u64, path, SCRATCH, 0, 0, 0])
    );
    let path = h.cstr("/etc/loop1");
    assert_eq!(
        h.sys(
            Sysno::Readlinkat,
            [AT_FDCWD as u64, path, SCRATCH, 64, 0, 0]
        ),
        5
    );
    assert_eq!(h.mem.read(SCRATCH, 5).unwrap(), b"loop2");

    // open follows symlinks (relative, absolute, through "..").
    let fd = h.open("/etc/alias", O_RDONLY);
    assert!(fd >= 3);
    assert_eq!(h.read_fd(fd, SCRATCH, 64), 6);
    assert_eq!(h.mem.read(SCRATCH, 6).unwrap(), b"hello\n");
    let fd_abs = h.open("/etc/abs", O_RDONLY);
    assert!(fd_abs >= 3);
    let fd_up = h.open("/etc/sub/../alias", O_RDONLY);
    assert!(fd_up >= 3);
    let fd_via = h.open("/etc/up/alias", O_RDONLY);
    assert!(fd_via >= 3);

    // O_NOFOLLOW returns ELOOP for a final symlink; dangling links fail open
    // unless O_CREAT creates the target.
    assert_eq!(
        neg(Errno::Loop),
        h.open("/etc/alias", O_RDONLY | O_NOFOLLOW)
    );
    assert_eq!(neg(Errno::NoEnt), h.open("/etc/dead", O_RDONLY));
    assert_eq!(neg(Errno::Loop), h.open("/etc/loop1", O_RDONLY));
    let fd = h.open("/etc/dead", O_CREAT | O_RDWR);
    assert!(fd >= 3);
    h.mem.write(SCRATCH + 0x100, b"x").unwrap();
    assert_eq!(h.write_fd(fd, SCRATCH + 0x100, 1), 1);
    assert_eq!(h.k.fs().read_at("/etc/missing", 0, 10), Some(&b"x"[..]));

    // symlinkat creates links relative to dirfd/cwd.
    let target = h.cstr("/etc/motd");
    let link = h.cstr("newlink");
    assert_eq!(
        h.sys(Sysno::Symlinkat, [target, AT_FDCWD as u64, link, 0, 0, 0]),
        0
    );
    assert_eq!(
        neg(Errno::Exists),
        h.sys(Sysno::Symlinkat, [target, AT_FDCWD as u64, link, 0, 0, 0])
    );
    assert_eq!(
        h.k.fs().read_link("/newlink").unwrap(),
        "/etc/motd".to_string()
    );
}

#[test]
fn directory_fds_getdents_stat_and_chdir() {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"hello\n").unwrap();
    fs.add_dir("/etc/sub").unwrap();
    fs.add_symlink("/etc/alias", "motd").unwrap();
    let mut h = setup_fs(fs);

    let dirfd = h.open("/etc", O_RDONLY | O_DIRECTORY);
    assert!(dirfd >= 3);
    assert_eq!(neg(Errno::IsDir), h.open("/etc", O_WRONLY));
    assert_eq!(neg(Errno::IsDir), h.open("/etc", O_RDONLY | O_TRUNC));
    assert_eq!(
        neg(Errno::NotDir),
        h.open("/etc/motd", O_RDONLY | O_DIRECTORY)
    );
    assert_eq!(neg(Errno::IsDir), h.read_fd(dirfd, SCRATCH, 16));
    assert_eq!(neg(Errno::BadF), h.write_fd(dirfd, SCRATCH, 1));

    let n = h.sys(Sysno::Getdents64, [dirfd as u64, SCRATCH, 256, 0, 0, 0]);
    assert!(n > 0);
    let entries = parse_dirents(&h.mem.read(SCRATCH, n as usize).unwrap());
    let names: Vec<(&str, u8)> = entries
        .iter()
        .map(|(name, dtype, ino)| {
            assert_ne!(*ino, 0);
            (name.as_str(), *dtype)
        })
        .collect();
    assert_eq!(
        names,
        vec![(".", 4), ("..", 4), ("alias", 10), ("motd", 8), ("sub", 4),]
    );
    assert_eq!(
        h.sys(Sysno::Getdents64, [dirfd as u64, SCRATCH, 256, 0, 0, 0]),
        0
    );

    // Rewind through lseek on a directory visits entries again.
    assert_eq!(h.sys(Sysno::Lseek, [dirfd as u64, 0, 0, 0, 0, 0]), 0);
    assert!(h.sys(Sysno::Getdents64, [dirfd as u64, SCRATCH, 256, 0, 0, 0]) > 0);
    // Tiny buffer cannot hold even the first entry.
    assert_eq!(h.sys(Sysno::Lseek, [dirfd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Getdents64, [dirfd as u64, SCRATCH, 8, 0, 0, 0])
    );

    // newfstatat / fstat / lstat layouts (aarch64 struct stat).
    let path = h.cstr("/etc/motd");
    assert_eq!(
        h.sys(Sysno::Newfstatat, [AT_FDCWD as u64, path, SCRATCH, 0, 0, 0]),
        0
    );
    let st = h.mem.read(SCRATCH, 128).unwrap();
    let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
    assert_eq!(mode, 0o100644);
    assert_eq!(u32::from_le_bytes(st[20..24].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(st[24..28].try_into().unwrap()), 1000);
    assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 6);
    assert_eq!(
        i64::from_le_bytes(st[72..80].try_into().unwrap()),
        1_700_000_000
    );
    let file_ino = u64::from_le_bytes(st[8..16].try_into().unwrap());
    assert_ne!(file_ino, 0);

    let path = h.cstr("/etc/alias");
    assert_eq!(
        h.sys(
            Sysno::Newfstatat,
            [AT_FDCWD as u64, path, SCRATCH, AT_SYMLINK_NOFOLLOW, 0, 0]
        ),
        0
    );
    let st = h.mem.read(SCRATCH, 128).unwrap();
    let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
    assert_eq!(mode & 0o170000, 0o120000);
    assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 4);

    let fd = h.open("/etc/motd", O_RDONLY);
    assert_eq!(h.sys(Sysno::Fstat, [fd as u64, SCRATCH, 0, 0, 0, 0]), 0);
    let st2 = h.mem.read(SCRATCH, 128).unwrap();
    assert_eq!(u64::from_le_bytes(st2[8..16].try_into().unwrap()), file_ino);
    assert_eq!(
        u32::from_le_bytes(st2[16..20].try_into().unwrap()),
        0o100644
    );
    let empty = h.cstr("");
    assert_eq!(
        h.sys(
            Sysno::Newfstatat,
            [fd as u64, empty, SCRATCH, AT_EMPTY_PATH, 0, 0]
        ),
        0
    );
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Newfstatat,
            [AT_FDCWD as u64, empty, SCRATCH, 0, 0, 0]
        )
    );
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Fstat, [99, SCRATCH, 0, 0, 0, 0])
    );

    // chdir/getcwd/fchdir and relative openat.
    let path = h.cstr("/etc");
    assert_eq!(h.sys(Sysno::Chdir, [path, 0, 0, 0, 0, 0]), 0);
    let cwd_buf = SCRATCH;
    assert_eq!(
        h.sys(Sysno::Getcwd, [cwd_buf, 64, 0, 0, 0, 0]),
        cwd_buf as i64
    );
    assert_eq!(h.mem.read_cstr(cwd_buf, 64).unwrap(), b"/etc");
    assert_eq!(
        neg(Errno::Range),
        h.sys(Sysno::Getcwd, [cwd_buf, 2, 0, 0, 0, 0])
    );
    let rel = h.cstr("motd");
    let fd = h.sys(
        Sysno::Openat,
        [AT_FDCWD as u64, rel, u64::from(O_RDONLY), 0, 0, 0],
    );
    assert!(fd >= 3);
    let file_path = h.cstr("/etc/motd");
    assert_eq!(
        neg(Errno::NotDir),
        h.sys(Sysno::Chdir, [file_path, 0, 0, 0, 0, 0])
    );
    assert_eq!(h.sys(Sysno::Fchdir, [dirfd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        h.sys(Sysno::Getcwd, [cwd_buf, 64, 0, 0, 0, 0]),
        cwd_buf as i64
    );
    assert_eq!(h.mem.read_cstr(cwd_buf, 64).unwrap(), b"/etc");

    // Relative path through a directory fd.
    let fd = h.sys(
        Sysno::Openat,
        [dirfd as u64, rel, u64::from(O_RDONLY), 0, 0, 0],
    );
    assert!(fd >= 3);
}

#[test]
fn mkdir_symlink_rename_unlink_faccessat_dup_and_ftruncate() {
    let mut fs = MemFs::new();
    fs.add_file("/a.txt", b"abc").unwrap();
    fs.add_dir("/dir").unwrap();
    let mut h = setup_fs(fs);

    // mkdirat / unlinkat.
    let sub = h.cstr("/dir/sub");
    assert_eq!(
        h.sys(Sysno::Mkdirat, [AT_FDCWD as u64, sub, 0o755, 0, 0, 0]),
        0
    );
    assert_eq!(
        neg(Errno::Exists),
        h.sys(Sysno::Mkdirat, [AT_FDCWD as u64, sub, 0o755, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::IsDir),
        h.sys(Sysno::Unlinkat, [AT_FDCWD as u64, sub, 0, 0, 0, 0])
    );
    let leaf_fd = h.open("/dir/sub/leaf", O_CREAT | O_WRONLY);
    assert!(leaf_fd >= 3);
    let sub = h.cstr("/dir/sub");
    assert_eq!(
        neg(Errno::NotEmpty),
        h.sys(
            Sysno::Unlinkat,
            [AT_FDCWD as u64, sub, AT_REMOVEDIR, 0, 0, 0]
        )
    );
    let nested = h.cstr("/dir/sub/leaf");
    assert_eq!(
        h.sys(Sysno::Unlinkat, [AT_FDCWD as u64, nested, 0, 0, 0, 0]),
        0
    );
    let sub = h.cstr("/dir/sub");
    assert_eq!(
        h.sys(
            Sysno::Unlinkat,
            [AT_FDCWD as u64, sub, AT_REMOVEDIR, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Unlinkat,
            [AT_FDCWD as u64, sub, AT_REMOVEDIR, 0, 0, 0]
        )
    );

    // renameat / renameat2.
    let old = h.cstr("/a.txt");
    let new = h.cstr("/b.txt");
    assert_eq!(
        h.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, new, 0, 0]
        ),
        0
    );
    assert_eq!(h.k.fs().read_at("/b.txt", 0, 10), Some(&b"abc"[..]));
    assert_eq!(h.k.fs().read_at("/a.txt", 0, 10), None);
    let c = h.cstr("/c.txt");
    let fd = h.open("/c.txt", O_CREAT | O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(
        neg(Errno::Exists),
        h.sys(
            Sysno::Renameat2,
            [AT_FDCWD as u64, new, AT_FDCWD as u64, c, 1, 0]
        )
    );
    // Renaming a directory into its own subtree is rejected.
    let dir = h.cstr("/dir");
    let inside = h.cstr("/dir/inside");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, dir, AT_FDCWD as u64, inside, 0, 0]
        )
    );
    // Unsupported rename flags (RENAME_EXCHANGE) are rejected.
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Renameat2,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, new, 2, 0]
        )
    );

    // faccessat / faccessat2.
    let path = h.cstr("/b.txt");
    assert_eq!(
        h.sys(Sysno::Faccessat, [AT_FDCWD as u64, path, 4, 0, 0, 0]),
        0
    );
    assert_eq!(
        neg(Errno::Acces),
        h.sys(Sysno::Faccessat2, [AT_FDCWD as u64, path, 7, 0, 0, 0])
    );
    assert_eq!(
        h.sys(Sysno::Faccessat2, [AT_FDCWD as u64, path, 6, 0, 0, 0]),
        0
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(Sysno::Faccessat, [AT_FDCWD as u64, missing, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Faccessat, [AT_FDCWD as u64, path, 8, 0, 0, 0])
    );

    // dup / dup3 / fcntl F_DUPFD.
    let fd = h.open("/b.txt", O_RDONLY);
    let dup_fd = h.sys(Sysno::Dup, [fd as u64, 0, 0, 0, 0, 0]);
    assert!(dup_fd >= 3 && dup_fd != fd);
    assert_eq!(h.read_fd(dup_fd, SCRATCH, 2), 2);
    assert_eq!(h.mem.read(SCRATCH, 2).unwrap(), b"ab");
    let dup3_fd = h.sys(Sysno::Dup3, [fd as u64, 20, 0, 0, 0, 0]);
    assert_eq!(dup3_fd, 20);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Dup3, [fd as u64, 21, 1, 0, 0, 0])
    );
    assert_eq!(h.sys(Sysno::Dup3, [fd as u64, 21, 0o2000000, 0, 0, 0]), 21);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Dup3, [fd as u64, fd as u64, 0, 0, 0, 0])
    );
    assert_eq!(neg(Errno::BadF), h.sys(Sysno::Dup, [99, 0, 0, 0, 0, 0]));
    let fdup = h.sys(Sysno::Fcntl, [fd as u64, 0, 10, 0, 0, 0]);
    assert_eq!(fdup, 10);

    // ftruncate shrinks and zero-extends.
    let rw = h.open("/b.txt", O_RDWR);
    assert_eq!(h.sys(Sysno::Ftruncate, [rw as u64, 1, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.fs().read_at("/b.txt", 0, 10), Some(&b"a"[..]));
    assert_eq!(h.sys(Sysno::Ftruncate, [rw as u64, 5, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.fs().read_at("/b.txt", 0, 10), Some(&b"a\0\0\0\0"[..]));
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Ftruncate, [rw as u64, (-1i64) as u64, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Ftruncate, [fd as u64, 1, 0, 0, 0, 0])
    );
}

#[test]
fn file_backed_mmap_sendfile_limits_and_groups() {
    use dinoe_abi::mman::{MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED};
    let mut fs = MemFs::new();
    fs.add_file("/f.bin", b"abcdef").unwrap();
    let mut h = setup_fs(fs);

    // File-backed private mmap copies the initial contents.
    let fd = h.open("/f.bin", O_RDONLY);
    let addr = h.sys(Sysno::Mmap, [0, 8192, 1, MAP_PRIVATE, fd as u64, 0]);
    assert_eq!(addr, MMAP_BASE as i64);
    assert_eq!(h.mem.read(MMAP_BASE, 6).unwrap(), b"abcdef");
    assert_eq!(h.mem.read(MMAP_BASE + 6, 2).unwrap(), [0, 0]);
    assert!(h.mem.write(MMAP_BASE, b"X").is_err());
    assert_eq!(h.sys(Sysno::Mprotect, [MMAP_BASE, 8192, 3, 0, 0, 0]), 0);
    h.mem.write(MMAP_BASE, b"ZZ").unwrap();
    assert_eq!(h.k.fs().read_at("/f.bin", 0, 10), Some(&b"abcdef"[..]));
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Mmap, [0, 4096, 1, MAP_PRIVATE, fd as u64, 1])
    );
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Mmap, [0, 4096, 1, MAP_PRIVATE, 99, 0])
    );
    let shared_addr = h.sys(Sysno::Mmap, [0, 4096, 1, MAP_SHARED, fd as u64, 0]);
    assert_eq!(shared_addr, (MMAP_BASE + 0x2000) as i64);
    assert_eq!(h.mem.read(shared_addr as u64, 6).unwrap(), b"abcdef");
    assert_eq!(h.mem.shared_page_count(), 1);
    assert_eq!(
        h.sys(Sysno::Munmap, [shared_addr as u64, 4096, 0, 0, 0, 0]),
        0
    );
    // Anonymous mappings ignore fd, so a non-(-1) fd still succeeds (offset
    // must still be page-aligned).
    assert_eq!(
        h.sys(
            Sysno::Mmap,
            [0, 4096, 1, MAP_PRIVATE | MAP_ANONYMOUS, fd as u64, 0]
        ),
        (MMAP_BASE + 0x2000) as i64
    );

    // sendfile between files, with explicit offset, and to stdout.
    let fd_in = h.open("/f.bin", O_RDONLY);
    let fd_out = h.open("/dst", O_CREAT | O_WRONLY);
    assert_eq!(
        h.sys(Sysno::Sendfile, [fd_out as u64, fd_in as u64, 0, 3, 0, 0]),
        3
    );
    assert_eq!(h.k.fs().read_at("/dst", 0, 10), Some(&b"abc"[..]));
    // fd_in advanced to 3, so the next copy from the current offset is "def".
    assert_eq!(
        h.sys(Sysno::Sendfile, [fd_out as u64, fd_in as u64, 0, 10, 0, 0]),
        3
    );
    assert_eq!(h.k.fs().read_at("/dst", 0, 10), Some(&b"abcdef"[..]));
    // Explicit offset pointer does not advance the input fd, and writes back
    // the new offset.
    h.mem.write_u64(SCRATCH, 1).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Sendfile,
            [fd_out as u64, fd_in as u64, SCRATCH, 2, 0, 0]
        ),
        2
    );
    assert_eq!(h.mem.read_u64(SCRATCH).unwrap(), 3);
    assert_eq!(h.sys(Sysno::Sendfile, [1, fd_in as u64, 0, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Sendfile, [fd_in as u64, fd_out as u64, 0, 1, 0, 0])
    );

    // prlimit64 / getrlimit and prctl/umask/getgroups.
    assert_eq!(h.sys(Sysno::Prlimit64, [0, 7, 0, SCRATCH, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(SCRATCH).unwrap(), 1024);
    assert_eq!(h.mem.read_u64(SCRATCH + 8).unwrap(), 1024);
    assert_eq!(h.sys(Sysno::Getrlimit, [7, SCRATCH, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(SCRATCH).unwrap(), 1024);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Prlimit64, [0, 99, 0, SCRATCH, 0, 0])
    );
    assert_eq!(h.sys(Sysno::Getgroups, [0, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getgroups, [4, SCRATCH, 0, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Getgroups, [(-1i64) as u64, 0, 0, 0, 0, 0])
    );
    assert_eq!(h.sys(Sysno::Umask, [0o077, 0, 0, 0, 0, 0]), 0o022);
    assert_eq!(h.sys(Sysno::Umask, [0o022, 0, 0, 0, 0, 0]), 0o077);
    assert_eq!(h.sys(Sysno::Getuid, [0, 0, 0, 0, 0, 0]), 1000);
    assert_eq!(h.sys(Sysno::Setfsuid, [0, 0, 0, 0, 0, 0]), 1000);

    // gettimeofday and clock_nanosleep advance the virtual clock.
    assert_eq!(h.sys(Sysno::Gettimeofday, [SCRATCH, 0, 0, 0, 0, 0]), 0);
    let sec = i64::from_le_bytes(h.mem.read(SCRATCH, 8).unwrap().try_into().unwrap());
    assert_eq!(sec, 1_700_000_000);
    let mut req = [0u8; 16];
    req[0..8].copy_from_slice(&1i64.to_le_bytes());
    h.mem.write(SCRATCH + 0x100, &req).unwrap();
    let req_addr = SCRATCH + 0x100;
    assert_eq!(
        h.sleep_sys(Sysno::ClockNanosleep, [1, 0, req_addr, 0, 0, 0]),
        0
    );
    // A second call with an absolute monotonic deadline in the past returns immediately.
    let mut abs_req = [0u8; 16];
    abs_req[0..8].copy_from_slice(&0i64.to_le_bytes());
    h.mem.write(SCRATCH + 0x200, &abs_req).unwrap();
    let abs_addr = SCRATCH + 0x200;
    assert_eq!(h.sys(Sysno::ClockNanosleep, [1, 1, abs_addr, 0, 0, 0]), 0);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::ClockNanosleep, [99, 0, req_addr, 0, 0, 0])
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: i64,
    atime_sec: i64,
    atime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

fn read_stat(mem: &GuestMemory, addr: u64) -> Stat {
    let st = mem.read(addr, 128).unwrap();
    Stat {
        ino: u64::from_le_bytes(st[8..16].try_into().unwrap()),
        mode: u32::from_le_bytes(st[16..20].try_into().unwrap()),
        nlink: u32::from_le_bytes(st[20..24].try_into().unwrap()),
        uid: u32::from_le_bytes(st[24..28].try_into().unwrap()),
        gid: u32::from_le_bytes(st[28..32].try_into().unwrap()),
        size: i64::from_le_bytes(st[48..56].try_into().unwrap()),
        atime_sec: i64::from_le_bytes(st[72..80].try_into().unwrap()),
        atime_nsec: i64::from_le_bytes(st[80..88].try_into().unwrap()),
        mtime_sec: i64::from_le_bytes(st[88..96].try_into().unwrap()),
        mtime_nsec: i64::from_le_bytes(st[96..104].try_into().unwrap()),
        ctime_sec: i64::from_le_bytes(st[104..112].try_into().unwrap()),
        ctime_nsec: i64::from_le_bytes(st[112..120].try_into().unwrap()),
    }
}

fn stat_path(h: &mut H, path: &str, flags: u64) -> Stat {
    let ptr = h.cstr(path);
    assert_eq!(
        h.sys(
            Sysno::Newfstatat,
            [AT_FDCWD as u64, ptr, SCRATCH, flags, 0, 0]
        ),
        0
    );
    read_stat(&h.mem, SCRATCH)
}

fn stat_fd(h: &mut H, fd: i64) -> Stat {
    assert_eq!(h.sys(Sysno::Fstat, [fd as u64, SCRATCH, 0, 0, 0, 0]), 0);
    read_stat(&h.mem, SCRATCH)
}

fn sleep_seconds(h: &mut H, seconds: u64) {
    let mut req = [0u8; 16];
    req[0..8].copy_from_slice(&(seconds as i64).to_le_bytes());
    h.mem.write(T_DATA, &req).unwrap();
    assert_eq!(
        h.sleep_sys(Sysno::ClockNanosleep, [CLOCK_MONOTONIC, 0, T_DATA, 0, 0, 0],),
        0
    );
}

fn write_timespec(h: &mut H, addr: u64, sec: i64, nsec: i64) {
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&sec.to_le_bytes());
    raw[8..16].copy_from_slice(&nsec.to_le_bytes());
    h.mem.write(addr, &raw).unwrap();
}

#[test]
fn memfs_metadata_hardlinks_and_semantic_equality() {
    let meta = |mode, uid, gid, sec, nsec| NodeMeta::new(mode, uid, gid, Timestamp { sec, nsec });
    let mut fs = MemFs::new();
    let root = fs.node_info("/").unwrap();
    assert_eq!(root.mode, 0o755);
    assert_eq!(root.nlink, 3);
    assert_eq!(fs.node_info("/tmp").unwrap().nlink, 2);
    assert_eq!(fs.entry_count(), 1);

    fs.add_file_with_meta("/a", b"hello", meta(0o600, 7, 8, 42, 3))
        .unwrap();
    fs.add_hard_link("/a", "/b").unwrap();
    let a = fs.node_info("/a").unwrap();
    let b = fs.node_info("/b").unwrap();
    assert_eq!(a.ino, b.ino);
    assert_eq!(a.nlink, 2);
    assert_eq!(a.mode, 0o600);
    assert_eq!((a.uid, a.gid), (7, 8));
    assert_eq!(a.mtime, Timestamp { sec: 42, nsec: 3 });
    assert_eq!(fs.read_at("/b", 0, 100), Some(&b"hello"[..]));

    let t2 = Timestamp { sec: 100, nsec: 9 };
    fs.write_at_time("/b", 5, b"!", 1000, 1000, t2).unwrap();
    let a_after = fs.node_info("/a").unwrap();
    assert_eq!((a_after.mode, a_after.uid, a_after.gid), (0o600, 7, 8));
    assert_eq!(a_after.ino, a.ino);
    assert_eq!(a_after.atime, a.atime);
    assert_eq!((a_after.mtime, a_after.ctime), (t2, t2));
    assert_eq!(fs.read_at("/a", 0, 100), Some(&b"hello!"[..]));
    assert_eq!(fs.add_hard_link("/a", "/a"), Err(FsError::Exists));
    fs.add_dir("/d").unwrap();
    assert_eq!(fs.add_hard_link("/d", "/d2"), Err(FsError::Perm));
    assert_eq!(fs.node_info("/").unwrap().nlink, 4);

    // Replacing one hard-link name detaches a new inode; sibling keeps data/meta.
    fs.add_file_with_meta("/a", b"new", meta(0o644, 1000, 1000, 50, 0))
        .unwrap();
    assert_eq!(fs.read_at("/a", 0, 100), Some(&b"new"[..]));
    assert_eq!(fs.read_at("/b", 0, 100), Some(&b"hello!"[..]));
    assert_ne!(
        fs.node_info("/a").unwrap().ino,
        fs.node_info("/b").unwrap().ino
    );
    assert_eq!(fs.node_info("/b").unwrap().nlink, 1);

    // Hard links to symlink inodes.
    fs.add_symlink_with_meta("/s", "b", meta(0o777, 3, 4, 10, 0))
        .unwrap();
    fs.add_hard_link("/s", "/t").unwrap();
    assert_eq!(fs.read_link("/t").unwrap(), "b");
    assert_eq!(
        fs.node_info("/s").unwrap().ino,
        fs.node_info("/t").unwrap().ino
    );
    assert_eq!(fs.resolve_path("/", "/t", true).unwrap(), "/b");

    // Unlink one link, then the last link.
    fs.unlink_file_at("/b", Timestamp { sec: 200, nsec: 0 })
        .unwrap();
    assert_eq!(fs.read_at("/s", 0, 100), None); // symlink target /b is gone
    assert_eq!(fs.node_info("/t").unwrap().nlink, 2);
    fs.unlink_file("/t").unwrap();
    assert_eq!(fs.read_link("/s").unwrap(), "b");
    assert_eq!(fs.node_info("/s").unwrap().nlink, 1);
    fs.unlink_file("/s").unwrap();
    assert!(fs.node_info("/s").is_none());
    assert!(fs.node_info("/t").is_none());

    // Directory rename updates parent link counts.
    fs.add_dir("/d/sub").unwrap();
    assert_eq!(fs.node_info("/d").unwrap().nlink, 3);
    fs.rename_at("/d/sub", "/d2", false, Timestamp { sec: 300, nsec: 0 })
        .unwrap();
    assert_eq!(fs.node_info("/d").unwrap().nlink, 2);
    assert_eq!(fs.node_info("/d2").unwrap().nlink, 2);
    assert_eq!(fs.node_info("/").unwrap().nlink, 5);

    // Same-inode rename is a no-op and preserves both names.
    fs.add_file("/x", b"x").unwrap();
    fs.add_hard_link("/x", "/y").unwrap();
    fs.rename("/x", "/y", false).unwrap();
    assert_eq!(fs.read_at("/x", 0, 10), Some(&b"x"[..]));
    assert_eq!(fs.read_at("/y", 0, 10), Some(&b"x"[..]));
    assert_eq!(fs.node_info("/x").unwrap().nlink, 2);
    assert_eq!(
        fs.rename("/missing", "/missing", false),
        Err(FsError::NotFound)
    );

    assert_eq!(fs.validate(), Ok(()));

    // Semantic equality ignores insertion order and internal inode ids.
    let mut one = MemFs::new();
    one.add_file_with_meta("/f", b"data", meta(0o640, 1, 2, 7, 0))
        .unwrap();
    one.add_hard_link("/f", "/g").unwrap();
    one.add_symlink("/l", "f").unwrap();
    one.add_hard_link("/l", "/l2").unwrap();
    one.add_dir("/d/sub").unwrap();
    let mut two = MemFs::new();
    two.add_dir("/d/sub").unwrap();
    two.add_symlink("/l", "f").unwrap();
    two.add_hard_link("/l", "/l2").unwrap();
    two.add_file_with_meta("/f", b"data", meta(0o640, 1, 2, 7, 0))
        .unwrap();
    two.add_hard_link("/f", "/g").unwrap();
    assert_eq!(one, two);
    assert_eq!(two.validate(), Ok(()));

    // A single inode may have more hard links than the inode table has inodes
    // (bounded by directory entries, not by inode count).
    let mut many = MemFs::new();
    many.add_file("/f", b"x").unwrap();
    for i in 0..16 {
        many.add_hard_link("/f", &format!("/l{i}")).unwrap();
    }
    assert_eq!(many.node_info("/f").unwrap().nlink, 17);
    assert_eq!(many.validate(), Ok(()));
}

#[test]
fn openat_mkdirat_modes_umask_and_timestamps() {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"hello\n").unwrap();
    let mut h = setup_fs(fs);
    let motd = h.cstr("/etc/motd");
    assert_eq!(
        h.sys(Sysno::Newfstatat, [AT_FDCWD as u64, motd, SCRATCH, 0, 0, 0]),
        0
    );
    let st = read_stat(&h.mem, SCRATCH);
    assert_eq!(st.mode, 0o100644);
    assert_eq!(st.nlink, 1);
    assert_eq!((st.uid, st.gid), (1000, 1000));
    assert_eq!((st.atime_sec, st.atime_nsec), (1_700_000_000, 0));
    assert_eq!((st.mtime_sec, st.mtime_nsec), (1_700_000_000, 0));
    assert_eq!((st.ctime_sec, st.ctime_nsec), (1_700_000_000, 0));
    assert_eq!(st.size, 6);
    assert_ne!(st.ino, 0);
    let motd_ino = st.ino;

    sleep_seconds(&mut h, 5);
    let fd = h.open_with_mode("/new.txt", O_CREAT | O_WRONLY, 0o666);
    assert!(fd >= 3);
    let st = stat_path(&mut h, "/new.txt", 0);
    assert_eq!(st.mode, 0o100644, "0666 masked by umask 022");
    assert_eq!(st.nlink, 1);
    assert_eq!((st.uid, st.gid), (1000, 1000));
    assert_eq!(
        (st.atime_sec, st.mtime_sec, st.ctime_sec),
        (1_700_000_005, 1_700_000_005, 1_700_000_005)
    );
    assert_ne!(st.ino, motd_ino);

    h.mem.write(T_DATA + 0x10, b"abc").unwrap();
    assert_eq!(
        h.sys(Sysno::Write, [fd as u64, T_DATA + 0x10, 3, 0, 0, 0]),
        3
    );
    let st = stat_fd(&mut h, fd);
    assert_eq!(st.size, 3);
    assert_eq!(
        (st.atime_sec, st.mtime_sec, st.ctime_sec),
        (1_700_000_005, 1_700_000_005, 1_700_000_005)
    );

    // chmod updates ctime but not mtime.
    sleep_seconds(&mut h, 1);
    let target = h.cstr("/new.txt");
    assert_eq!(
        h.sys(Sysno::Fchmodat, [AT_FDCWD as u64, target, 0o600, 0, 0, 0]),
        0
    );
    let st = stat_path(&mut h, "/new.txt", 0);
    assert_eq!(st.mode, 0o100600);
    assert_eq!((st.mtime_sec, st.ctime_sec), (1_700_000_005, 1_700_000_006));
    assert_eq!((st.atime_sec, st.atime_nsec), (1_700_000_005, 0));

    sleep_seconds(&mut h, 1);
    assert_eq!(h.sys(Sysno::Fchmod, [fd as u64, 0o640, 0, 0, 0, 0]), 0);
    let st = stat_path(&mut h, "/new.txt", 0);
    assert_eq!(st.mode, 0o100640);
    assert_eq!((st.mtime_sec, st.ctime_sec), (1_700_000_005, 1_700_000_007));

    sleep_seconds(&mut h, 1);
    assert_eq!(h.sys(Sysno::Ftruncate, [fd as u64, 2, 0, 0, 0, 0]), 0);
    let st = stat_path(&mut h, "/new.txt", 0);
    assert_eq!(st.size, 2);
    assert_eq!((st.mtime_sec, st.ctime_sec), (1_700_000_008, 1_700_000_008));

    // O_CREAT on an existing path ignores the mode argument.
    let existing = h.open_with_mode("/new.txt", O_CREAT | O_RDONLY, 0o777);
    assert!(existing >= 3);
    assert_eq!(stat_path(&mut h, "/new.txt", 0).mode, 0o100640);

    // mkdirat applies mode & ~umask and records real directory links.
    let dir = h.cstr("/dir");
    assert_eq!(
        h.sys(Sysno::Mkdirat, [AT_FDCWD as u64, dir, 0o777, 0, 0, 0]),
        0
    );
    let st = stat_path(&mut h, "/dir", 0);
    assert_eq!(st.mode, 0o040755);
    assert_eq!(st.nlink, 2);
    assert_eq!(stat_path(&mut h, "/", 0).nlink, 5); // tmp, etc, dir

    assert_eq!(h.sys(Sysno::Umask, [0o077, 0, 0, 0, 0, 0]), 0o022);
    let dir2 = h.cstr("/dir2");
    assert_eq!(
        h.sys(Sysno::Mkdirat, [AT_FDCWD as u64, dir2, 0o777, 0, 0, 0]),
        0
    );
    assert_eq!(stat_path(&mut h, "/dir2", 0).mode, 0o040700);
    let fd2 = h.open_with_mode("/f2", O_CREAT | O_WRONLY, 0o777);
    assert!(fd2 >= 3);
    assert_eq!(stat_path(&mut h, "/f2", 0).mode, 0o100700);
    // Sticky bit is honored on directories; setuid/setgid are stripped.
    let dir3 = h.cstr("/dir3");
    assert_eq!(
        h.sys(Sysno::Mkdirat, [AT_FDCWD as u64, dir3, 0o3777, 0, 0, 0]),
        0
    );
    assert_eq!(stat_path(&mut h, "/dir3", 0).mode, 0o041700);

    let sym = h.cstr("/sym");
    let sym_target = h.cstr("/new.txt");
    assert_eq!(
        h.sys(
            Sysno::Symlinkat,
            [sym_target, AT_FDCWD as u64, sym, 0, 0, 0]
        ),
        0
    );
    let st = stat_path(&mut h, "/sym", AT_SYMLINK_NOFOLLOW);
    assert_eq!(st.mode, 0o120777);
    assert_eq!(st.nlink, 1);
    assert_eq!(st.size, 8);
}

#[test]
fn metadata_syscalls_chmod_chown_utimensat_and_fchmodat2() {
    let mut fs = MemFs::new();
    fs.add_file("/file", b"data").unwrap();
    fs.add_dir("/dir").unwrap();
    fs.add_symlink("/sym", "file").unwrap();
    let mut h = setup_fs_with_credentials(
        fs,
        Limits::default(),
        b"",
        7,
        Credentials::new(0, 0, Vec::new()),
    );
    let file = h.open("/file", O_RDONLY);
    assert!(file >= 3);

    // fchmodat legacy follows a final symlink; flags register is ignored.
    let sym = h.cstr("/sym");
    assert_eq!(
        h.sys(
            Sysno::Fchmodat,
            [AT_FDCWD as u64, sym, 0o600, AT_SYMLINK_NOFOLLOW, 0, 0]
        ),
        0
    );
    assert_eq!(stat_path(&mut h, "/file", 0).mode, 0o100600);
    assert_eq!(
        stat_path(&mut h, "/sym", AT_SYMLINK_NOFOLLOW).mode,
        0o120777
    );

    // fchmodat2 flags and symlink behavior.
    let empty = h.cstr("");
    assert_eq!(
        h.sys(
            Sysno::Fchmodat2,
            [file as u64, empty, 0o640, AT_EMPTY_PATH, 0, 0]
        ),
        0
    );
    assert_eq!(stat_path(&mut h, "/file", 0).mode, 0o100640);
    assert_eq!(
        neg(Errno::NotSup),
        h.sys(
            Sysno::Fchmodat2,
            [AT_FDCWD as u64, sym, 0o600, AT_SYMLINK_NOFOLLOW, 0, 0]
        )
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Fchmodat2, [AT_FDCWD as u64, sym, 0o600, 1, 0, 0])
    );
    let dir = h.cstr("/dir");
    assert_eq!(
        h.sys(
            Sysno::Fchmodat2,
            [AT_FDCWD as u64, dir, 0o700, AT_SYMLINK_NOFOLLOW, 0, 0]
        ),
        0
    );
    assert_eq!(stat_path(&mut h, "/dir", 0).mode, 0o040700);
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Fchmod, [99, 0o644, 0, 0, 0, 0])
    );

    // fchown / fchownat update ownership metadata with -1 meaning unchanged.
    let path = h.cstr("/file");
    assert_eq!(
        h.sys(Sysno::Fchownat, [AT_FDCWD as u64, path, 1234, 42, 0, 0]),
        0
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!((st.uid, st.gid), (1234, 42));
    let path = h.cstr("/file");
    assert_eq!(
        h.sys(
            Sysno::Fchownat,
            [AT_FDCWD as u64, path, u64::from(u32::MAX), 7, 0, 0]
        ),
        0
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!((st.uid, st.gid), (1234, 7));
    let path = h.cstr("/file");
    assert_eq!(
        h.sys(
            Sysno::Fchownat,
            [AT_FDCWD as u64, path, 0, u64::from(u32::MAX), 0, 0]
        ),
        0
    );
    assert_eq!(stat_path(&mut h, "/file", 0).uid, 0);
    assert_eq!(h.sys(Sysno::Fchown, [file as u64, 55, 66, 0, 0, 0]), 0);
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!((st.uid, st.gid), (55, 66));
    // AT_EMPTY_PATH operates on the descriptor; AT_SYMLINK_NOFOLLOW on the link.
    let empty = h.cstr("");
    assert_eq!(
        h.sys(
            Sysno::Fchownat,
            [file as u64, empty, 77, 88, AT_EMPTY_PATH, 0]
        ),
        0
    );
    let sym = h.cstr("/sym");
    assert_eq!(
        h.sys(
            Sysno::Fchownat,
            [AT_FDCWD as u64, sym, 99, 100, AT_SYMLINK_NOFOLLOW, 0]
        ),
        0
    );
    let target = stat_path(&mut h, "/file", 0);
    let link = stat_path(&mut h, "/sym", AT_SYMLINK_NOFOLLOW);
    assert_eq!((target.uid, target.gid), (77, 88));
    assert_eq!((link.uid, link.gid), (99, 100));
    let path = h.cstr("/file");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Fchownat, [AT_FDCWD as u64, path, 0, 0, 1, 0])
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(Sysno::Fchownat, [AT_FDCWD as u64, missing, 0, 0, 0, 0])
    );
    assert_eq!(neg(Errno::BadF), h.sys(Sysno::Fchown, [99, 0, 0, 0, 0, 0]));

    // utimensat explicit values, UTIME_NOW / UTIME_OMIT, NULL times, futimens.
    let path = h.cstr("/file");
    sleep_seconds(&mut h, 3);
    write_timespec(&mut h, T_DATA + 0x100, 100, 111);
    write_timespec(&mut h, T_DATA + 0x110, 200, 222);
    let times = T_DATA + 0x100;
    assert_eq!(
        h.sys(Sysno::Utimensat, [AT_FDCWD as u64, path, times, 0, 0, 0]),
        0
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!(
        (st.atime_sec, st.atime_nsec, st.mtime_sec, st.mtime_nsec),
        (100, 111, 200, 222)
    );
    assert_eq!((st.ctime_sec, st.ctime_nsec), (1_700_000_003, 0));

    sleep_seconds(&mut h, 1);
    write_timespec(&mut h, T_DATA + 0x120, 0, UTIME_NOW);
    write_timespec(&mut h, T_DATA + 0x130, 0, UTIME_OMIT);
    let times = T_DATA + 0x120;
    assert_eq!(
        h.sys(Sysno::Utimensat, [AT_FDCWD as u64, path, times, 0, 0, 0]),
        0
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!(
        (st.atime_sec, st.atime_nsec, st.mtime_sec, st.mtime_nsec),
        (1_700_000_004, 0, 200, 222)
    );
    assert_eq!((st.ctime_sec, st.ctime_nsec), (1_700_000_004, 0));

    // Both UTIME_OMIT: no timestamp (including ctime) changes.
    write_timespec(&mut h, T_DATA + 0x140, 0, UTIME_OMIT);
    write_timespec(&mut h, T_DATA + 0x150, 0, UTIME_OMIT);
    let times = T_DATA + 0x140;
    assert_eq!(
        h.sys(Sysno::Utimensat, [AT_FDCWD as u64, path, times, 0, 0, 0]),
        0
    );
    assert_eq!(stat_path(&mut h, "/file", 0), st);

    // NULL times sets both stamps to now; futimens uses a NULL pathname.
    sleep_seconds(&mut h, 1);
    assert_eq!(
        h.sys(Sysno::Utimensat, [AT_FDCWD as u64, path, 0, 0, 0, 0]),
        0
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!(
        (st.atime_sec, st.mtime_sec, st.ctime_sec),
        (1_700_000_005, 1_700_000_005, 1_700_000_005)
    );
    write_timespec(&mut h, T_DATA + 0x160, 400, 444);
    write_timespec(&mut h, T_DATA + 0x170, 500, 555);
    let times = T_DATA + 0x160;
    assert_eq!(h.sys(Sysno::Utimensat, [file as u64, 0, times, 0, 0, 0]), 0);
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!(
        (st.atime_sec, st.atime_nsec, st.mtime_sec, st.mtime_nsec),
        (400, 444, 500, 555)
    );
    // Linux rejects any nonzero flags when pathname is NULL (including AT_EMPTY_PATH).
    write_timespec(&mut h, T_DATA + 0x5e0, 410, 1);
    write_timespec(&mut h, T_DATA + 0x5f0, 510, 2);
    let times = T_DATA + 0x5e0;
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Utimensat,
            [file as u64, 0, times, AT_EMPTY_PATH, 0, 0]
        )
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Utimensat,
            [file as u64, 0, times, AT_SYMLINK_NOFOLLOW, 0, 0]
        )
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!(
        (st.atime_sec, st.atime_nsec, st.mtime_sec, st.mtime_nsec),
        (400, 444, 500, 555)
    );
    // AT_EMPTY_PATH works on the descriptor too.
    write_timespec(&mut h, T_DATA + 0x180, 600, 666);
    write_timespec(&mut h, T_DATA + 0x190, 600, 666);
    let times = T_DATA + 0x180;
    let empty = h.cstr("");
    assert_eq!(
        h.sys(
            Sysno::Utimensat,
            [file as u64, empty, times, AT_EMPTY_PATH, 0, 0]
        ),
        0
    );
    let st = stat_path(&mut h, "/file", 0);
    assert_eq!((st.atime_sec, st.mtime_sec), (600, 600));
    // Symlink timestamps with AT_SYMLINK_NOFOLLOW leave the target untouched.
    write_timespec(&mut h, T_DATA + 0x190, 700, 1);
    write_timespec(&mut h, T_DATA + 0x1a0, 800, 2);
    let times = T_DATA + 0x190;
    assert_eq!(
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, sym, times, AT_SYMLINK_NOFOLLOW, 0, 0]
        ),
        0
    );
    let link = stat_path(&mut h, "/sym", AT_SYMLINK_NOFOLLOW);
    assert_eq!((link.atime_sec, link.mtime_sec), (700, 800));
    let target = stat_path(&mut h, "/file", 0);
    assert_eq!((target.atime_sec, target.mtime_sec), (600, 600));

    // Error validation.
    write_timespec(&mut h, T_DATA + 0x1b0, 0, 1_000_000_000);
    write_timespec(&mut h, T_DATA + 0x1c0, 0, 0);
    let bad_times = T_DATA + 0x1b0;
    let path = h.cstr("/file");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, path, bad_times, 0, 0, 0]
        )
    );
    let path = h.cstr("/file");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, path, times, 0x400, 0, 0]
        )
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Utimensat, [file as u64, 0, times, 1, 0, 0])
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(Sysno::Utimensat, [AT_FDCWD as u64, missing, times, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::BadF),
        h.sys(Sysno::Utimensat, [99, 0, times, 0, 0, 0])
    );
    let path = h.cstr("/file");
    assert_eq!(
        neg(Errno::Fault),
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, path, 0xdead_0000, 0, 0, 0]
        )
    );
    // Invalid flags with fchownat are reported before a bad path pointer.
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Fchownat, [AT_FDCWD as u64, 0xdead_0000, 0, 0, 1, 0])
    );
    // Both UTIME_OMIT returns success before flags/path validation; times are
    // still copied/validated first.
    write_timespec(&mut h, T_DATA + 0x600, 0, UTIME_OMIT);
    write_timespec(&mut h, T_DATA + 0x610, 0, UTIME_OMIT);
    let omit = T_DATA + 0x600;
    let missing = h.cstr("/missing");
    assert_eq!(
        h.sys(Sysno::Utimensat, [AT_FDCWD as u64, missing, omit, 0, 0, 0]),
        0
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, missing, omit, 0x400, 0, 0]
        ),
        0
    );
    assert_eq!(
        h.sys(
            Sysno::Utimensat,
            [file as u64, 0, omit, AT_EMPTY_PATH, 0, 0]
        ),
        0
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        neg(Errno::Fault),
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, missing, 0xdead_0000, 0, 0, 0]
        )
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Utimensat,
            [AT_FDCWD as u64, missing, T_DATA + 0x160, 0, 0, 0]
        )
    );

    // A successful ownership call updates ctime even with both IDs unchanged.
    let before = stat_path(&mut h, "/file", 0);
    sleep_seconds(&mut h, 1);
    assert_eq!(
        h.sys(
            Sysno::Fchown,
            [
                file as u64,
                u64::from(u32::MAX),
                u64::from(u32::MAX),
                0,
                0,
                0
            ]
        ),
        0
    );
    let after = stat_path(&mut h, "/file", 0);
    assert_eq!((after.uid, after.gid), (before.uid, before.gid));
    assert_eq!(after.ctime_sec, before.ctime_sec + 1);
}

#[test]
fn linkat_hardlinks_getdents_and_rename_semantics() {
    let mut fs = MemFs::new();
    fs.add_file("/a", b"abc").unwrap();
    fs.add_dir("/dir").unwrap();
    fs.add_symlink("/sym", "a").unwrap();
    let mut h = setup_fs(fs);
    let a_stat = stat_path(&mut h, "/a", 0);

    let old = h.cstr("/a");
    let new = h.cstr("/b");
    assert_eq!(
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, new, 0, 0]
        ),
        0
    );
    let b_stat = stat_path(&mut h, "/b", 0);
    assert_eq!(b_stat.ino, a_stat.ino);
    assert_eq!(b_stat.nlink, 2);
    assert_eq!(b_stat.mode, a_stat.mode);
    assert_eq!(b_stat.size, 3);
    let fd = h.open("/b", O_RDWR);
    assert_eq!(h.read_fd(fd, SCRATCH, 4), 3);
    assert_eq!(h.mem.read(SCRATCH, 3).unwrap(), b"abc");
    assert_eq!(h.sys(Sysno::Lseek, [fd as u64, 0, 0, 0, 0, 0]), 0);
    h.mem.write(T_DATA + 0x10, b"Z").unwrap();
    assert_eq!(h.write_fd(fd, T_DATA + 0x10, 1), 1);
    assert_eq!(h.k.fs().read_at("/a", 0, 10), Some(&b"Zbc"[..]));
    assert_eq!(stat_fd(&mut h, fd).ino, a_stat.ino);
    assert_eq!(stat_fd(&mut h, fd).nlink, 2);

    // getdents inode numbers agree with stat, including hard links and dot/dotdot.
    let rootfd = h.open("/", O_RDONLY | O_DIRECTORY);
    let n = h.sys(Sysno::Getdents64, [rootfd as u64, SCRATCH, 512, 0, 0, 0]);
    assert!(n > 0);
    let entries = parse_dirents(&h.mem.read(SCRATCH, n as usize).unwrap());
    let by_name = |name: &str| -> (u8, u64) {
        entries
            .iter()
            .find(|(entry, _, _)| entry == name)
            .map(|(_, dtype, ino)| (*dtype, *ino))
            .unwrap()
    };
    assert_eq!(by_name(".").1, stat_path(&mut h, "/", 0).ino);
    assert_eq!(by_name("..").1, stat_path(&mut h, "/", 0).ino);
    assert_eq!(by_name("a").1, a_stat.ino);
    assert_eq!(by_name("b").1, a_stat.ino);
    assert_eq!(by_name("a").0, 8);
    assert_eq!(by_name("dir").0, 4);
    assert_eq!(by_name("sym").0, 10);
    let dirfd = h.open("/dir", O_RDONLY | O_DIRECTORY);
    let n = h.sys(Sysno::Getdents64, [dirfd as u64, SCRATCH, 256, 0, 0, 0]);
    let entries = parse_dirents(&h.mem.read(SCRATCH, n as usize).unwrap());
    let dot = entries.iter().find(|(name, _, _)| name == ".").unwrap().2;
    let dotdot = entries.iter().find(|(name, _, _)| name == "..").unwrap().2;
    assert_eq!(dot, stat_path(&mut h, "/dir", 0).ino);
    assert_eq!(dotdot, stat_path(&mut h, "/", 0).ino);

    // Error cases.
    let old = h.cstr("/a");
    assert_eq!(
        neg(Errno::Exists),
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, old, 0, 0]
        )
    );
    let old = h.cstr("/a");
    let new = h.cstr("/b");
    assert_eq!(
        neg(Errno::Inval),
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, new, 2, 0]
        )
    );
    let missing = h.cstr("/missing");
    let new = h.cstr("/b");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, missing, AT_FDCWD as u64, new, 0, 0]
        )
    );
    // Existing destination wins over the directory-source EPERM, matching
    // Linux's filename_create-before-may_linkat order.
    let dir = h.cstr("/dir");
    let new = h.cstr("/b");
    assert_eq!(
        neg(Errno::Exists),
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, dir, AT_FDCWD as u64, new, 0, 0]
        )
    );
    let dir = h.cstr("/dir");
    let new = h.cstr("/dirlink");
    assert_eq!(
        neg(Errno::Perm),
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, dir, AT_FDCWD as u64, new, 0, 0]
        )
    );
    let old = h.cstr("/a");
    let missing_new = h.cstr("/nope/x");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, missing_new, 0, 0]
        )
    );

    // AT_EMPTY_PATH operates on the descriptor.
    let afd = h.open("/a", O_RDONLY);
    let empty = h.cstr("");
    let c = h.cstr("/c");
    assert_eq!(
        h.sys(
            Sysno::Linkat,
            [afd as u64, empty, AT_FDCWD as u64, c, AT_EMPTY_PATH, 0]
        ),
        0
    );
    let c_stat = stat_path(&mut h, "/c", 0);
    assert_eq!(c_stat.ino, a_stat.ino);
    assert_eq!(c_stat.nlink, 3);
    let empty = h.cstr("");
    let new = h.cstr("/b");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Linkat,
            [afd as u64, empty, AT_FDCWD as u64, new, 0, 0]
        )
    );
    let dirfd2 = h.open("/dir", O_RDONLY | O_DIRECTORY);
    let d2 = h.cstr("/d2");
    assert_eq!(
        neg(Errno::Perm),
        h.sys(
            Sysno::Linkat,
            [dirfd2 as u64, empty, AT_FDCWD as u64, d2, AT_EMPTY_PATH, 0]
        )
    );

    // Symlink hard links: default does not follow; AT_SYMLINK_FOLLOW follows.
    let sym = h.cstr("/sym");
    let sym2 = h.cstr("/sym2");
    assert_eq!(
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, sym, AT_FDCWD as u64, sym2, 0, 0]
        ),
        0
    );
    let lstat = stat_path(&mut h, "/sym2", AT_SYMLINK_NOFOLLOW);
    assert_eq!(lstat.mode & 0o170000, 0o120000);
    assert_eq!(
        lstat.ino,
        stat_path(&mut h, "/sym", AT_SYMLINK_NOFOLLOW).ino
    );
    let sym = h.cstr("/sym");
    let target = h.cstr("/target");
    assert_eq!(
        h.sys(
            Sysno::Linkat,
            [
                AT_FDCWD as u64,
                sym,
                AT_FDCWD as u64,
                target,
                AT_SYMLINK_FOLLOW,
                0
            ]
        ),
        0
    );
    let target_stat = stat_path(&mut h, "/target", 0);
    assert_eq!(target_stat.ino, a_stat.ino);
    assert_eq!(target_stat.nlink, 4);

    // Same-inode rename is a no-op; missing same-path rename fails.
    let old = h.cstr("/a");
    let b = h.cstr("/b");
    assert_eq!(
        h.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, b, 0, 0]
        ),
        0
    );
    assert_eq!(stat_path(&mut h, "/a", 0).nlink, 4);
    assert_eq!(stat_path(&mut h, "/b", 0).nlink, 4);
    let missing = h.cstr("/missing");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, missing, AT_FDCWD as u64, missing, 0, 0]
        )
    );
    // RENAME_NOREPLACE reports EEXIST whenever the destination exists, even for
    // hard links to the same inode or renameat2(x, x).
    let old = h.cstr("/a");
    let b = h.cstr("/b");
    assert_eq!(
        neg(Errno::Exists),
        h.sys(
            Sysno::Renameat2,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, b, 1, 0]
        )
    );
    let a = h.cstr("/a");
    let a2 = h.cstr("/a");
    assert_eq!(
        neg(Errno::Exists),
        h.sys(
            Sysno::Renameat2,
            [AT_FDCWD as u64, a, AT_FDCWD as u64, a2, 1, 0]
        )
    );
    let missing = h.cstr("/missing");
    let missing2 = h.cstr("/missing");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(
            Sysno::Renameat2,
            [AT_FDCWD as u64, missing, AT_FDCWD as u64, missing2, 1, 0]
        )
    );
    assert_eq!(stat_path(&mut h, "/a", 0).nlink, 4);
    assert_eq!(stat_path(&mut h, "/b", 0).nlink, 4);

    // Unlinking one name leaves the other hard links intact.
    let b = h.cstr("/b");
    assert_eq!(h.sys(Sysno::Unlinkat, [AT_FDCWD as u64, b, 0, 0, 0, 0]), 0);
    assert_eq!(stat_path(&mut h, "/a", 0).nlink, 3);
    assert_eq!(h.k.fs().read_at("/a", 0, 10), Some(&b"Zbc"[..]));
    let b = h.cstr("/b");
    assert_eq!(
        neg(Errno::NoEnt),
        h.sys(Sysno::Newfstatat, [AT_FDCWD as u64, b, SCRATCH, 0, 0, 0])
    );
}

#[test]
fn openat_creat_excl_rejects_dangling_symlink_without_following() {
    let mut fs = MemFs::new();
    fs.add_symlink("/dead", "target").unwrap();
    let mut h = setup_fs(fs);
    assert_eq!(
        h.open("/dead", O_CREAT | O_EXCL | O_WRONLY),
        neg(Errno::Exists)
    );
    assert!(h.k.fs().node_info("/target").is_none());
    assert_eq!(
        h.open("/dead", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW),
        neg(Errno::Exists)
    );
    assert!(h.k.fs().node_info("/target").is_none());
    assert_eq!(h.k.fs().read_link("/dead").unwrap(), "target");
    // Without O_EXCL, O_CREAT still follows the symlink for creation.
    let fd = h.open("/dead", O_CREAT | O_RDWR);
    assert!(fd >= 3);
    assert!(h.k.fs().node_info("/target").is_some());
}

#[test]
fn readv_writev_cap_cumulative_transfer_at_one_mib() {
    let mut h = setup_fs(MemFs::with_default_devices());
    let zero = h.open("/dev/zero", O_RDONLY);
    let null = h.open("/dev/null", O_WRONLY);
    assert!(zero >= 3 && null >= 3);
    let iov = 0x10_0000u64;
    let buf = 0x11_0000u64;
    let chunk = MAX_IO_CHUNK as u64;
    h.mem.map(iov, 4 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    h.mem.map(buf, MAX_IO_CHUNK, Prot::READ_WRITE).unwrap();
    for i in 0..1024u64 {
        h.mem.write_u64(iov + i * 16, buf).unwrap();
        h.mem.write_u64(iov + i * 16 + 8, chunk).unwrap();
    }
    assert_eq!(
        h.sys(Sysno::Readv, [zero as u64, iov, 1024, 0, 0, 0]),
        chunk as i64
    );
    assert_eq!(
        h.sys(Sysno::Writev, [null as u64, iov, 1024, 0, 0, 0]),
        chunk as i64
    );
}

#[test]
fn vm_region_rejects_writable_executable_protection() {
    let mut region = VmRegion {
        start: 0x1000,
        end: 0x2000,
        prot: Prot::READ_WRITE_EXEC,
        offset: 0,
        name: "[stack]".to_string(),
        shared: false,
        file_inode: None,
        may_write: true,
    };
    assert!(!region.is_valid());
    region.prot = Prot::READ_WRITE;
    assert!(region.is_valid());
}

const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
const TMPFS_MAGIC: u64 = 0x0102_1994;

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[test]
fn flock_is_a_bounded_advisory_compatibility_syscall() {
    let mut h = setup();
    let fd = h.open("/lock", O_CREAT | O_RDWR);
    assert!(fd >= 0);
    assert_eq!(h.sys_raw(32, [fd as u64, LOCK_EX | LOCK_NB, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys_raw(32, [fd as u64, LOCK_SH, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys_raw(32, [fd as u64, LOCK_UN, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys_raw(32, [0, LOCK_SH | LOCK_NB, 0, 0, 0, 0]), 0);
    assert_eq!(
        h.sys_raw(32, [fd as u64, LOCK_NB, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(h.sys_raw(32, [fd as u64, 0, 0, 0, 0, 0]), neg(Errno::Inval));
    assert_eq!(
        h.sys_raw(32, [fd as u64, LOCK_SH | LOCK_EX, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys_raw(32, [fd as u64, LOCK_EX | 0x10, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(h.sys_raw(32, [999, LOCK_EX, 0, 0, 0, 0]), neg(Errno::BadF));
    assert_eq!(
        h.sys_raw(32, [999, LOCK_NB, 0, 0, 0, 0]),
        neg(Errno::BadF),
        "invalid fd takes precedence over invalid operation"
    );
    assert_eq!(
        h.sys_raw(32, [u64::from(u32::MAX) + 1, LOCK_EX, 0, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert!(h.k.unsupported_syscalls().is_empty());
}

#[test]
fn statfs_and_fstatfs_encode_deterministic_arm64_stats() {
    let mut h = setup();
    let fd = h.open("/tmp/statfs", O_CREAT | O_RDWR);
    assert!(fd >= 0);
    let first_buf = DATA + 0x3000;
    assert_eq!(h.sys_raw(44, [fd as u64, first_buf, 0, 0, 0, 0]), 0);
    let raw = h.mem.read(first_buf, 120).unwrap();
    let limits = Limits::default();
    let total_blocks = limits.max_fs_bytes.div_ceil(4096);
    let used_blocks = h.k.fs().total_bytes().div_ceil(4096);
    assert_eq!(le_u64(&raw, 0), TMPFS_MAGIC);
    assert_eq!(le_u64(&raw, 8), 4096);
    assert_eq!(le_u64(&raw, 16), total_blocks);
    assert_eq!(le_u64(&raw, 24), total_blocks - used_blocks);
    assert_eq!(le_u64(&raw, 32), total_blocks - used_blocks);
    let total_files = limits.max_files as u64 + 1;
    let free_files = total_files - (h.k.fs().entry_count() as u64 + 1);
    assert_eq!(le_u64(&raw, 40), total_files);
    assert_eq!(le_u64(&raw, 48), free_files);
    assert_eq!(
        &raw[56..64],
        &[&0x6469_6e6fu32.to_le_bytes()[..], &1u32.to_le_bytes()[..]].concat()[..]
    );
    assert_eq!(le_u64(&raw, 64), 255);
    assert_eq!(le_u64(&raw, 72), 4096);
    assert_eq!(le_u64(&raw, 80), 0);
    assert!(raw[88..120].iter().all(|byte| *byte == 0));

    let root_ptr = h.cstr("/");
    let root_buf = DATA + 0x3100;
    assert_eq!(h.sys_raw(43, [root_ptr, root_buf, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read(root_buf, 120).unwrap(), raw);

    let file_ptr = h.cstr("/tmp/statfs");
    let file_buf = DATA + 0x3200;
    assert_eq!(h.sys_raw(43, [file_ptr, file_buf, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read(file_buf, 120).unwrap(), raw);

    // File creation and growth deterministically reduce the synthetic free counts.
    let fd2 = h.open("/tmp/statfs2", O_CREAT | O_RDWR);
    assert!(fd2 >= 0);
    let payload = DATA + 0x2000;
    h.mem.write(payload, &vec![b'x'; 4090]).unwrap();
    assert_eq!(h.write_fd(fd2, payload, 4090), 4090);
    let grown_buf = DATA + 0x3300;
    assert_eq!(h.sys_raw(44, [fd as u64, grown_buf, 0, 0, 0, 0]), 0);
    let grown = h.mem.read(grown_buf, 120).unwrap();
    let grown_used = h.k.fs().total_bytes().div_ceil(4096);
    assert!(grown_used > used_blocks);
    assert_eq!(le_u64(&grown, 24), total_blocks - grown_used);
    assert_eq!(
        le_u64(&grown, 48),
        total_files - (h.k.fs().entry_count() as u64 + 1)
    );
    assert!(le_u64(&grown, 48) < le_u64(&raw, 48));

    // Error ordering and fault handling.
    let missing_ptr = h.cstr("/does-not-exist");
    assert_eq!(
        h.sys_raw(43, [missing_ptr, first_buf, 0, 0, 0, 0]),
        neg(Errno::NoEnt)
    );
    let empty_ptr = h.cstr("");
    assert_eq!(
        h.sys_raw(43, [empty_ptr, first_buf, 0, 0, 0, 0]),
        neg(Errno::NoEnt)
    );
    let child_ptr = h.cstr("/tmp/statfs/child");
    assert_eq!(
        h.sys_raw(43, [child_ptr, first_buf, 0, 0, 0, 0]),
        neg(Errno::NotDir)
    );
    assert_eq!(h.sys_raw(43, [0, first_buf, 0, 0, 0, 0]), neg(Errno::Fault));
    assert_eq!(
        h.sys_raw(43, [root_ptr, DATA + 0x4000, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.sys_raw(44, [999, first_buf, 0, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.sys_raw(44, [fd as u64, DATA + 0x4000, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let proc_ptr = h.cstr("/proc");
    assert_eq!(h.sys_raw(43, [proc_ptr, first_buf, 0, 0, 0, 0]), 0);
    assert!(h.k.unsupported_syscalls().is_empty());
}

#[test]
fn statfs_follows_symlinks_relative_paths_and_reports_loop_and_notdir() {
    let mut h = setup();
    let fd = h.open("/tmp/target", O_CREAT | O_RDWR);
    assert!(fd >= 0);
    let target = h.cstr("/tmp/target");
    let link = h.cstr("/tmp/link");
    assert_eq!(
        h.sys(Sysno::Symlinkat, [target, AT_FDCWD as u64, link, 0, 0, 0]),
        0
    );
    let buf = DATA + 0x3000;
    let link_ptr = h.cstr("/tmp/link");
    assert_eq!(h.sys(Sysno::Statfs, [link_ptr, buf, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(buf).unwrap(), dinoe_abi::statfs::TMPFS_MAGIC);

    let trailing = h.cstr("/tmp/target/");
    assert_eq!(
        h.sys(Sysno::Statfs, [trailing, buf, 0, 0, 0, 0]),
        neg(Errno::NotDir)
    );

    let chdir = h.cstr("/tmp");
    assert_eq!(h.sys(Sysno::Chdir, [chdir, 0, 0, 0, 0, 0]), 0);
    let relative = h.cstr("target");
    assert_eq!(h.sys(Sysno::Statfs, [relative, buf, 0, 0, 0, 0]), 0);

    let dangling_target = h.cstr("/tmp/missing");
    let dangling = h.cstr("/tmp/dangling");
    assert_eq!(
        h.sys(
            Sysno::Symlinkat,
            [dangling_target, AT_FDCWD as u64, dangling, 0, 0, 0]
        ),
        0
    );
    let dangling_ptr = h.cstr("/tmp/dangling");
    assert_eq!(
        h.sys(Sysno::Statfs, [dangling_ptr, buf, 0, 0, 0, 0]),
        neg(Errno::NoEnt)
    );

    let loop_a_target = h.cstr("/tmp/loop-b");
    let loop_a = h.cstr("/tmp/loop-a");
    let loop_b_target = h.cstr("/tmp/loop-a");
    let loop_b = h.cstr("/tmp/loop-b");
    assert_eq!(
        h.sys(
            Sysno::Symlinkat,
            [loop_a_target, AT_FDCWD as u64, loop_a, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        h.sys(
            Sysno::Symlinkat,
            [loop_b_target, AT_FDCWD as u64, loop_b, 0, 0, 0]
        ),
        0
    );
    let loop_ptr = h.cstr("/tmp/loop-a");
    assert_eq!(
        h.sys(Sysno::Statfs, [loop_ptr, buf, 0, 0, 0, 0]),
        neg(Errno::Loop)
    );
    assert!(h.k.unsupported_syscalls().is_empty());
}
