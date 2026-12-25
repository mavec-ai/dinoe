use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{
    O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_LARGEFILE, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY,
};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::{AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, PAGE_SIZE};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::process::{DEFAULT_MEMFD_EXE, ExecMetadata, ProcessInit, VmRegion};
use dinoe_kernel::vfs::{DeviceId, FileKind, MemFs, NodeMeta, Timestamp};
use dinoe_kernel::{Kernel, Limits};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const OUT: u64 = DATA + 0x4000;
const HEAP: u64 = 0x4_0000;
const S_IFMT: u32 = 0o170000;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

fn root() -> Credentials {
    Credentials::new(0, 0, Vec::new())
}

fn user(uid: u32, gid: u32) -> Credentials {
    Credentials::new(uid, gid, Vec::new())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    size: u64,
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup_fs(fs: MemFs, creds: Credentials) -> H {
    let mut mem = GuestMemory::new();
    mem.map(DATA, 16 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new_with_credentials(fs, Vec::new(), HEAP, Limits::default(), 7, creds),
        cpu: CpuState::new(CODE, OUT + 0x3000),
        mem,
        next: 0,
    }
}

fn default_fs() -> MemFs {
    let mut fs = MemFs::with_default_devices();
    fs.add_file("/hello", b"hello\n").unwrap();
    fs
}

impl H {
    fn sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, a) in args.iter().enumerate() {
            self.cpu.set_reg(i, *a);
        }
        self.k.handle_syscall(&mut self.cpu, &mut self.mem);
        assert_eq!(self.cpu.pc(), CODE + 4);
        self.cpu.reg(0) as i64
    }
    fn cstr(&mut self, s: &str) -> u64 {
        let addr = SCRATCH + 0x100 + (self.next % 24) as u64 * 0x100;
        self.next += 1;
        self.mem.write(addr, s.as_bytes()).unwrap();
        self.mem.write(addr + s.len() as u64, &[0]).unwrap();
        addr
    }
    fn open(&mut self, path: &str, flags: u32) -> i64 {
        self.open_mode(path, flags, 0o644)
    }
    fn open_mode(&mut self, path: &str, flags: u32, mode: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Openat,
            [AT_FDCWD as u64, p, u64::from(flags), u64::from(mode), 0, 0],
        )
    }
    fn close(&mut self, fd: i64) {
        assert_eq!(self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }
    fn read_fd(&mut self, fd: i64, len: u64) -> i64 {
        self.sys(Sysno::Read, [fd as u64, OUT, len, 0, 0, 0])
    }
    fn write_fd(&mut self, fd: i64, data: &[u8]) -> i64 {
        self.mem.write(OUT, data).unwrap();
        self.sys(Sysno::Write, [fd as u64, OUT, data.len() as u64, 0, 0, 0])
    }
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        let fd = self.open(path, O_RDONLY);
        if fd < 0 {
            return Err(fd);
        }
        let mut out = Vec::new();
        loop {
            let n = self.read_fd(fd, 4096);
            if n < 0 {
                self.close(fd);
                return Err(n);
            }
            if n == 0 {
                break;
            }
            out.extend_from_slice(&self.mem.read(OUT, n as usize).unwrap());
        }
        self.close(fd);
        Ok(out)
    }
    fn stat(&mut self, path: &str, flags: u64) -> Result<Stat, i64> {
        let p = self.cstr(path);
        let raw = self.mem.read(OUT, 128).unwrap();
        let _ = raw;
        let r = self.sys(Sysno::Newfstatat, [AT_FDCWD as u64, p, OUT, flags, 0, 0]);
        if r < 0 {
            return Err(r);
        }
        let b = self.mem.read(OUT, 128).unwrap();
        Ok(Stat {
            ino: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            mode: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            nlink: u32::from_le_bytes(b[20..24].try_into().unwrap()),
            uid: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            gid: u32::from_le_bytes(b[28..32].try_into().unwrap()),
            rdev: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            size: u64::from_le_bytes(b[48..56].try_into().unwrap()),
        })
    }
    fn read_link(&mut self, path: &str) -> Result<String, i64> {
        let p = self.cstr(path);
        let r = self.sys(Sysno::Readlinkat, [AT_FDCWD as u64, p, OUT, 1024, 0, 0]);
        if r < 0 {
            return Err(r);
        }
        let bytes = self.mem.read(OUT, r as usize).unwrap();
        Ok(String::from_utf8(bytes).unwrap())
    }
    fn lseek(&mut self, fd: i64, offset: i64, whence: u64) -> i64 {
        self.sys(Sysno::Lseek, [fd as u64, offset as u64, whence, 0, 0, 0])
    }
    fn ftruncate(&mut self, fd: i64, len: u64) -> i64 {
        self.sys(Sysno::Ftruncate, [fd as u64, len, 0, 0, 0, 0])
    }
    fn unlink(&mut self, path: &str) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Unlinkat, [AT_FDCWD as u64, p, 0, 0, 0, 0])
    }
    fn mkdir(&mut self, path: &str, mode: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Mkdirat,
            [AT_FDCWD as u64, p, u64::from(mode), 0, 0, 0],
        )
    }
    fn mknod(&mut self, path: &str, mode: u32, dev: u64) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Mknodat,
            [AT_FDCWD as u64, p, u64::from(mode), dev, 0, 0],
        )
    }
    fn link(&mut self, old: &str, new: &str) -> i64 {
        let o = self.cstr(old);
        let n = self.cstr(new);
        self.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, o, AT_FDCWD as u64, n, 0, 0],
        )
    }
    fn rename(&mut self, old: &str, new: &str) -> i64 {
        let o = self.cstr(old);
        let n = self.cstr(new);
        self.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, o, AT_FDCWD as u64, n, 0, 0],
        )
    }
    fn chmod(&mut self, path: &str, mode: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Fchmodat,
            [AT_FDCWD as u64, p, u64::from(mode), 0, 0, 0],
        )
    }
    fn chdir(&mut self, path: &str) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Chdir, [p, 0, 0, 0, 0, 0])
    }
    fn getcwd(&mut self) -> String {
        let r = self.sys(Sysno::Getcwd, [OUT, 1024, 0, 0, 0, 0]);
        assert!(r >= 0);
        let b = self.mem.read(OUT, 1024).unwrap();
        let end = b.iter().position(|&x| x == 0).unwrap();
        String::from_utf8(b[..end].to_vec()).unwrap()
    }
    fn getdents_names(&mut self, fd: i64) -> Vec<(String, u8)> {
        let mut out = Vec::new();
        loop {
            let n = self.sys(Sysno::Getdents64, [fd as u64, OUT, 4096, 0, 0, 0]);
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            let b = self.mem.read(OUT, n as usize).unwrap();
            let mut pos = 0usize;
            while pos < b.len() {
                let reclen = u16::from_le_bytes([b[pos + 16], b[pos + 17]]) as usize;
                let dtype = b[pos + 18];
                let name_start = pos + 19;
                let name_end = b[name_start..pos + reclen]
                    .iter()
                    .position(|&x| x == 0)
                    .map(|i| name_start + i)
                    .unwrap_or(pos + reclen);
                out.push((
                    String::from_utf8(b[name_start..name_end].to_vec()).unwrap(),
                    dtype,
                ));
                if reclen == 0 {
                    break;
                }
                pos += reclen;
            }
        }
        out
    }
}

fn mode_type(mode: u32) -> u32 {
    mode & S_IFMT
}

#[test]
fn device_nodes_enforce_verified_semantics_and_dac() {
    let mut h = setup_fs(default_fs(), user(1000, 1000));
    let st = h.stat("/dev/null", 0).unwrap();
    assert_eq!(st.mode, 0o20666);
    assert_eq!(st.rdev, 0x103);
    assert_eq!(st.uid, 0);
    assert_eq!(st.size, 0);
    assert_eq!(mode_type(st.mode), 0o020000);

    // null: read EOF, write discards, bad pointers accepted without user copy.
    let null_w = h.open("/dev/null", O_WRONLY);
    assert_eq!(null_w, 3);
    assert_eq!(h.sys(Sysno::Read, [3, 8, 4, 0, 0, 0]), neg(Errno::BadF));
    assert_eq!(h.sys(Sysno::Write, [3, 8, 4, 0, 0, 0]), 4);
    h.close(3);
    let null_r = h.open("/dev/null", O_RDONLY);
    assert_eq!(h.sys(Sysno::Read, [null_r as u64, 8, 4, 0, 0, 0]), 0);
    assert_eq!(
        h.sys(Sysno::Write, [null_r as u64, 8, 4, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert_eq!(h.lseek(null_r, 5, 0), 0);
    assert_eq!(h.lseek(null_r, 3, 2), 0);
    assert_eq!(h.ftruncate(null_r, 3), neg(Errno::Inval));
    assert_eq!(
        h.sys(Sysno::Mmap, [0, 4096, 3, 2, null_r as u64, 0]),
        neg(Errno::NoDev)
    );
    h.close(null_r);
    assert_eq!(
        h.open("/dev/null", O_RDONLY | O_DIRECTORY),
        neg(Errno::NotDir)
    );
    assert_eq!(
        h.open("/dev/null", O_RDWR | O_CREAT | O_EXCL),
        neg(Errno::Exists)
    );
    let trunc = h.open("/dev/null", O_RDONLY | O_TRUNC);
    assert!(trunc >= 0);
    h.close(trunc);

    // zero: zero reads (validated), ignored writes, private zero mmap.
    let zero = h.open("/dev/zero", O_RDWR);
    h.mem.write(OUT, &[0xaa; 4]).unwrap();
    assert_eq!(h.mem.read(OUT, 4).unwrap(), vec![0xaa; 4]);
    let r = h.sys(Sysno::Read, [zero as u64, OUT, 4, 0, 0, 0]);
    assert_eq!(r, 4);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), vec![0; 4]);
    assert_eq!(
        h.sys(Sysno::Read, [zero as u64, 8, 4, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.sys(Sysno::Write, [zero as u64, 8, 4, 0, 0, 0]), 4);
    let addr = h.sys(
        Sysno::Mmap,
        [0, 8192, Prot::READ_WRITE.mmap_bits(), 2, zero as u64, 0],
    );
    assert!(addr > 0);
    assert_eq!(h.mem.read(addr as u64, 4).unwrap(), vec![0; 4]);
    h.close(zero);

    // full: reads zeros, writes always ENOSPC.
    let full = h.open("/dev/full", O_RDWR);
    assert_eq!(h.sys(Sysno::Read, [full as u64, OUT, 4, 0, 0, 0]), 4);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), vec![0; 4]);
    assert_eq!(
        h.sys(Sysno::Read, [full as u64, 8, 4, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.write_fd(full, b"x"), neg(Errno::NoSpc));
    assert_eq!(
        h.sys(Sysno::Write, [full as u64, 0, 0, 0, 0, 0]),
        neg(Errno::NoSpc)
    );
    assert_eq!(
        h.sys(Sysno::Write, [full as u64, 8, 4, 0, 0, 0]),
        neg(Errno::NoSpc)
    );
    assert_eq!(
        h.sys(Sysno::Mmap, [0, 4096, 1, 2, full as u64, 0]),
        neg(Errno::NoDev)
    );
    h.close(full);

    // random/urandom deterministic stream shared with getrandom.
    let before = h.k.random_state();
    let ur = h.open("/dev/urandom", O_RDWR);
    assert_eq!(h.sys(Sysno::Read, [ur as u64, OUT, 8, 0, 0, 0]), 8);
    let first = h.mem.read(OUT, 8).unwrap();
    assert_ne!(h.k.random_state(), before);
    assert_eq!(
        h.sys(Sysno::Read, [ur as u64, 8, 4, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.sys(Sysno::Write, [ur as u64, 8, 4, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.sys(Sysno::Write, [ur as u64, 0, 0, 0, 0, 0]), 0);
    h.close(ur);
    let rr = h.open("/dev/random", O_RDONLY);
    assert_eq!(h.sys(Sysno::Read, [rr as u64, OUT, 8, 0, 0, 0]), 8);
    let second = h.mem.read(OUT, 8).unwrap();
    assert_ne!(first, second);
    h.close(rr);

    // tty/unknown open ENXIO; tty metadata still present.
    assert_eq!(h.stat("/dev/tty", 0).unwrap().rdev, 0x500);
    assert_eq!(h.open("/dev/tty", O_RDWR), neg(Errno::NoXio));

    // DAC on device nodes.
    let mut fs = default_fs();
    fs.add_char_device_with_meta(
        "/private-dev",
        DeviceId::new(1, 3).unwrap(),
        NodeMeta::new(0o600, 0, 0, Timestamp::INITIAL),
    )
    .unwrap();
    fs.add_char_device_with_meta(
        "/unknown-dev",
        DeviceId::new(66, 77).unwrap(),
        NodeMeta::new(0o666, 0, 0, Timestamp::INITIAL),
    )
    .unwrap();
    let mut h = setup_fs(fs, user(1000, 1000));
    assert_eq!(h.open("/private-dev", O_RDONLY), neg(Errno::Acces));
    assert_eq!(h.open("/unknown-dev", O_RDONLY), neg(Errno::NoXio));
    let mut h = setup_fs(default_fs(), root());
    assert_eq!(h.open("/private-dev", O_RDONLY), neg(Errno::NoEnt));
    assert_eq!(h.mknod("/dev/custom", 0o020666, 0x103), 0);
    assert_eq!(h.stat("/dev/custom", 0).unwrap().rdev, 0x103);
    let cf = h.open("/dev/custom", O_RDWR);
    assert!(cf >= 0);
    assert_eq!(h.sys(Sysno::Read, [cf as u64, OUT, 4, 0, 0, 0]), 0);
    h.close(cf);
    assert_eq!(h.mknod("/dev/unknown2", 0o020666, 0x00ff), 0);
    assert_eq!(h.open("/dev/unknown2", O_RDONLY), neg(Errno::NoXio));
    assert_eq!(h.mknod("/tmp/fifo", 0o010644, 0), neg(Errno::NotSup));
    assert_eq!(h.mknod("/proc/nope", 0o020666, 0x103), neg(Errno::Acces));
    // Hardlinks preserve device identity and metadata sharing.
    assert_eq!(h.link("/dev/null", "/tmp/null-link"), 0);
    assert_eq!(h.stat("/tmp/null-link", 0).unwrap().rdev, 0x103);
}

#[test]
fn procfs_synthesis_magic_links_and_read_only_contract() {
    let mut h = setup_fs(default_fs(), user(1000, 1000));
    h.cpu.set_pc(CODE);
    let mut fs = default_fs();
    fs.add_file("/proc/version", b"FAKE\n").unwrap();
    fs.add_file("/proc/hidden", b"hidden\n").unwrap();
    fs.add_file("/bin/tool", b"not an elf").unwrap();
    // Replace kernel with hidden /proc content, initial exec metadata + VM regions.
    let vm = vec![
        VmRegion {
            start: 0x1000,
            end: 0x3000,
            prot: Prot::READ_EXEC,
            offset: 0,
            name: "/bin/tool".to_string(),
            shared: false,
            file_inode: None,
            may_write: true,
        },
        VmRegion {
            start: 0x10000,
            end: 0x12000,
            prot: Prot::READ_WRITE,
            offset: 0,
            name: "[stack]".to_string(),
            shared: false,
            file_inode: None,
            may_write: true,
        },
    ];
    h.k = Kernel::new_with_initial(
        fs,
        Vec::new(),
        HEAP,
        Limits::default(),
        7,
        user(1000, 1000),
        ProcessInit {
            exe_path: Some("/bin/tool".to_string()),
            argv: &[b"/bin/tool".to_vec(), b"arg one".to_vec()],
            envp: &[b"K=V".to_vec()],
            vm_regions: vm,
        },
    );

    let version = h.stat("/proc/version", 0).unwrap();
    assert_eq!(version.mode, 0o100444);
    assert_eq!(version.size, 0);
    assert_eq!(mode_type(version.mode), 0o100000);
    let status = h.stat("/proc/self/status", 0).unwrap();
    assert_eq!(status.mode, 0o100444);
    let comm = h.stat("/proc/self/comm", 0).unwrap();
    assert_eq!(comm.mode, 0o100644);
    let environ = h.stat("/proc/self/environ", 0).unwrap();
    assert_eq!(environ.mode, 0o100400);
    assert_eq!(h.stat("/proc/self/fd", 0).unwrap().mode, 0o040500);
    assert_eq!(
        h.stat("/proc/self", AT_SYMLINK_NOFOLLOW).unwrap().mode,
        0o120777
    );
    assert_eq!(h.stat("/proc/self", 0).unwrap().mode, 0o040555);
    assert_eq!(
        h.stat("/proc/self/exe", AT_SYMLINK_NOFOLLOW).unwrap().mode,
        0o120777
    );

    let data = h.read_file("/proc/version").unwrap();
    assert!(String::from_utf8_lossy(&data).starts_with("Linux version "));
    assert!(!String::from_utf8_lossy(&data).contains("FAKE"));
    // Hidden preloaded content stays unreachable.
    assert_eq!(h.read_file("/proc/hidden"), Err(neg(Errno::NoEnt)));
    let pfd = h.open("/proc", O_RDONLY | O_DIRECTORY);
    assert!(pfd >= 0);
    let names = h.getdents_names(pfd);
    h.close(pfd);
    let names: Vec<String> = names.into_iter().map(|(n, _)| n).collect();
    assert!(names.contains(&"self".to_string()));
    assert!(names.contains(&"thread-self".to_string()));
    assert!(names.contains(&"version".to_string()));
    assert!(names.contains(&"mounts".to_string()));
    assert!(names.contains(&"1".to_string()));
    assert!(!names.contains(&"hidden".to_string()));

    // cmdline/comm/status/stat/statm/maps/environ/limits.
    assert_eq!(
        h.read_file("/proc/self/cmdline").unwrap(),
        b"/bin/tool\0arg one\0"
    );
    assert_eq!(h.read_file("/proc/self/comm").unwrap(), b"tool\n");
    assert_eq!(h.read_file("/proc/self/environ").unwrap(), b"K=V\0");
    let status_text = String::from_utf8(h.read_file("/proc/self/status").unwrap()).unwrap();
    assert!(status_text.contains("Name:\ttool\n"));
    assert!(status_text.contains("Pid:\t1\n"));
    assert!(status_text.contains("Uid:\t1000\t1000\t1000\t1000\n"));
    assert!(status_text.contains("Threads:\t1\n"));
    assert!(status_text.contains("VmSize:"));
    let stat_text = String::from_utf8(h.read_file("/proc/self/stat").unwrap()).unwrap();
    let fields: Vec<&str> = stat_text.split_whitespace().collect();
    assert_eq!(fields.len(), 52);
    assert_eq!(fields[0], "1");
    assert_eq!(fields[1], "(tool)");
    assert_eq!(fields[2], "R");
    let maps = String::from_utf8(h.read_file("/proc/self/maps").unwrap()).unwrap();
    assert!(maps.contains("00001000-00003000 r-xp 00000000 00:00 0   /bin/tool\n"));
    assert!(maps.contains("[stack]"));
    let limits = String::from_utf8(h.read_file("/proc/self/limits").unwrap()).unwrap();
    assert!(limits.starts_with("Limit"));
    assert!(limits.contains("Max open files"));
    let mounts = String::from_utf8(h.read_file("/proc/self/mounts").unwrap()).unwrap();
    assert!(mounts.contains("dinoefs / dinoefs"));
    assert_eq!(h.read_file("/proc/self/cgroup").unwrap(), b"0::/\n");
    assert!(
        String::from_utf8(h.read_file("/proc/sys/kernel/osrelease").unwrap())
            .unwrap()
            .starts_with("6.6.0-dinoe")
    );

    // Magic links.
    assert_eq!(h.read_link("/proc/self").unwrap(), "1");
    assert_eq!(h.read_link("/proc/thread-self").unwrap(), "1/task/1");
    assert_eq!(h.read_link("/proc/mounts").unwrap(), "self/mounts");
    assert_eq!(h.read_link("/proc/self/exe").unwrap(), "/bin/tool");
    assert_eq!(h.read_link("/proc/self/cwd").unwrap(), "/");
    assert_eq!(h.read_link("/proc/self/root").unwrap(), "/");
    assert_eq!(h.read_link("/dev/fd").unwrap(), "/proc/self/fd");
    assert_eq!(h.read_link("/proc/self/fd/0").unwrap(), "pipe:[65537]");

    // Proc file I/O and lseek.
    let fd = h.open("/proc/version", O_RDONLY);
    assert!(fd >= 0);
    assert_eq!(h.lseek(fd, 0, 2), neg(Errno::Inval));
    assert_eq!(h.lseek(fd, 6, 0), 6);
    assert_eq!(h.read_fd(fd, 7), 7);
    assert_eq!(h.mem.read(OUT, 7).unwrap(), b"version");
    assert_eq!(h.ftruncate(fd, 1), neg(Errno::Inval));
    assert_eq!(
        h.sys(Sysno::Write, [fd as u64, OUT, 1, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.sys(Sysno::Mmap, [0, 4096, 1, 2, fd as u64, 0]),
        neg(Errno::NoDev)
    );
    h.close(fd);
    for flags in [O_WRONLY, O_RDWR, O_RDONLY | O_TRUNC] {
        assert_eq!(h.open("/proc/version", flags), neg(Errno::Acces));
    }
    assert_eq!(
        h.open("/proc/version", O_RDONLY | O_DIRECTORY),
        neg(Errno::NotDir)
    );
    assert_eq!(h.open("/proc/new", O_RDONLY | O_CREAT), neg(Errno::NoEnt));
    let nf = h.open("/proc/version", O_RDONLY | O_NOFOLLOW);
    assert!(nf >= 0);
    h.close(nf);
    assert_eq!(
        h.open("/proc/self", O_RDONLY | O_NOFOLLOW),
        neg(Errno::Loop)
    );

    // Mutations are denied and never touch hidden content.
    assert_eq!(h.unlink("/proc/version"), neg(Errno::Acces));
    assert_eq!(h.mkdir("/proc/newdir", 0o755), neg(Errno::Acces));
    assert_eq!(h.mknod("/proc/node", 0o020666, 0x103), neg(Errno::Acces));
    assert_eq!(h.link("/proc/version", "/tmp/pv"), neg(Errno::XDev));
    assert_eq!(h.rename("/proc/version", "/tmp/pv"), neg(Errno::XDev));
    assert_eq!(h.chmod("/proc/version", 0o400), neg(Errno::Acces));
    assert_eq!(
        h.k.fs().read_at("/proc/version", 0, 100),
        Some(&b"FAKE\n"[..])
    );

    // chdir/getcwd resolve self.
    assert_eq!(h.chdir("/proc/self/fd"), 0);
    let cwd = h.getcwd();
    assert!(cwd.starts_with("/proc/1") || cwd.ends_with("/fd"));
    assert!(cwd.ends_with("/fd"));
    assert_eq!(h.chdir("/"), 0);

    // FD directory and /proc/self/fd links.
    let nullfd = h.open("/dev/null", O_RDONLY);
    let fd_dir = h.open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    let entries = h.getdents_names(fd_dir);
    h.close(fd_dir);
    let fd_entry = entries
        .iter()
        .find(|(name, _)| name == &nullfd.to_string())
        .cloned()
        .unwrap();
    assert_eq!(fd_entry.1, 10);
    assert_eq!(
        h.read_link(&format!("/proc/self/fd/{nullfd}")).unwrap(),
        "/dev/null"
    );
    h.close(nullfd);

    // Reopening a regular file via /proc/self/fd starts at offset 0.
    let rf = h.open_mode("/tmp/reg", O_RDWR | O_CREAT | O_TRUNC, 0o644);
    assert_eq!(h.write_fd(rf, b"abcdef"), 6);
    assert_eq!(h.lseek(rf, 2, 0), 2);
    let rg = h.open(&format!("/proc/self/fd/{rf}"), O_RDONLY);
    assert_eq!(h.read_fd(rg, 4), 4);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), b"abcd");
    h.close(rg);
    h.close(rf);
}

#[test]
fn proc_fd_open_clones_non_path_descriptors() {
    let mut h = setup_fs(default_fs(), user(1000, 1000));
    // stdout descriptor link (pipe-like) can be reopened through /proc/self/fd/1.
    let p = h.cstr("/proc/self/fd/1");
    let dup = h.sys(
        Sysno::Openat,
        [AT_FDCWD as u64, p, u64::from(O_WRONLY), 0, 0, 0],
    );
    assert!(dup >= 0);
    assert_eq!(h.write_fd(dup, b"via-fd\n"), 7);
    assert_eq!(h.k.stdout(), b"via-fd\n");
    let fd_dir = h.open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    let entries = h.getdents_names(fd_dir);
    h.close(fd_dir);
    h.close(dup);
    assert!(
        entries
            .iter()
            .any(|(name, dtype)| { name == &dup.to_string() && *dtype == 10 })
    );
}

#[test]
fn procfs_cross_uid_inspection_policy_and_lifecycle() {
    // Root process with an unprivileged child inspecting /proc/1.
    let mut h = setup_fs(default_fs(), root());
    let child = h.sys(Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    assert!(child > 1);
    assert_eq!(h.k.switch_thread(child as u64), Ok(()));
    assert_eq!(h.sys(Sysno::Setuid, [1000, 0, 0, 0, 0, 0]), 0);
    // World-readable pid entries work for another uid.
    assert!(h.read_file("/proc/1/status").is_ok());
    assert!(h.read_file("/proc/1/stat").is_ok());
    assert!(h.read_file("/proc/1/cmdline").is_ok());
    assert!(h.read_file("/proc/1/comm").is_ok());
    assert!(h.read_file("/proc/1/limits").is_ok());
    assert_eq!(h.read_link("/proc/self").unwrap(), child.to_string());
    assert!(h.stat("/proc/1/status", 0).unwrap().uid == 0);
    assert!(h.stat("/proc/1/exe", AT_SYMLINK_NOFOLLOW).is_ok());
    // Sensitive entries are denied by the simplified ptrace policy.
    assert_eq!(h.read_file("/proc/1/maps"), Err(neg(Errno::Acces)));
    assert_eq!(h.read_file("/proc/1/environ"), Err(neg(Errno::Acces)));
    assert_eq!(h.read_link("/proc/1/exe"), Err(neg(Errno::Acces)));
    assert_eq!(h.read_link("/proc/1/cwd"), Err(neg(Errno::Acces)));
    assert_eq!(h.read_link("/proc/1/root"), Err(neg(Errno::Acces)));
    assert_eq!(h.stat("/proc/1/root", 0), Err(neg(Errno::Acces)));
    assert_eq!(
        h.open("/proc/1/fd", O_RDONLY | O_DIRECTORY),
        neg(Errno::Acces)
    );
    assert_eq!(h.read_link("/proc/1/fd/0"), Err(neg(Errno::Acces)));

    // Root can inspect; child remains visible while live and zombie.
    assert_eq!(
        h.open("/proc/1/fdinfo", O_RDONLY | O_DIRECTORY),
        neg(Errno::Acces)
    );
    assert_eq!(h.read_file("/proc/1/fdinfo/0"), Err(neg(Errno::Acces)));
    assert_eq!(h.k.switch_thread(1), Ok(()));
    assert!(h.read_link("/proc/1/exe").unwrap().starts_with('/'));
    assert!(h.read_file("/proc/1/maps").is_ok());
    let pid = child.to_string();
    let exe_path = format!("/proc/{pid}/exe");
    assert_eq!(h.k.switch_thread(child as u64), Ok(()));
    assert_eq!(h.sys(Sysno::ExitGroup, [7, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.switch_thread(1), Ok(()));
    // Zombie keeps comm/stat/status, loses exe/cmdline/maps.
    let zombie_stat = h.read_file(&format!("/proc/{pid}/stat")).unwrap();
    let zombie_stat = String::from_utf8(zombie_stat).unwrap();
    assert!(zombie_stat.contains("(memfd:dinoe) Z "));
    assert!(h.read_file(&format!("/proc/{pid}/status")).is_ok());
    assert_eq!(h.read_file(&format!("/proc/{pid}/cmdline")).unwrap(), b"");
    assert_eq!(h.read_file(&format!("/proc/{pid}/maps")).unwrap(), b"");
    assert_eq!(h.read_link(&exe_path), Err(neg(Errno::NoEnt)));
    // Parent reaps the zombie and /proc/<pid> disappears.
    let reaped = h.sys(Sysno::Wait4, [child as u64, 0, 0, 0, 0, 0]);
    assert_eq!(reaped, child);
    assert!(h.stat(&format!("/proc/{pid}"), 0).is_err());
}

#[test]
fn procfs_after_fork_and_exec_metadata_commit() {
    let mut fs = default_fs();
    fs.add_file("/bin/tool", b"fake").unwrap();
    fs.set_meta("/bin/tool", NodeMeta::new(0o755, 0, 0, Timestamp::INITIAL))
        .unwrap();
    let mut h = setup_fs(fs, user(1000, 1000));
    let child = h.sys(Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    assert!(child > 1);
    let parent_cmdline = h.read_file("/proc/1/cmdline").unwrap();
    assert_eq!(
        h.read_file(&format!("/proc/{child}/cmdline")).unwrap(),
        parent_cmdline
    );
    // Exec metadata updates atomically while preserving process start time.
    let start_before = h.k.process(1).unwrap().start_time_ns;
    let mut mem = h.mem.clone();
    let meta = ExecMetadata {
        exe_path: "/bin/tool".to_string(),
        argv: vec![b"/bin/tool".to_vec(), b"x".to_vec()],
        envp: vec![b"A=B".to_vec()],
        vm_regions: vec![VmRegion {
            start: 0x4000,
            end: 0x6000,
            prot: Prot::READ_EXEC,
            offset: 0,
            name: "/bin/tool".to_string(),
            shared: false,
            file_inode: None,
            may_write: true,
        }],
    };
    assert_eq!(
        h.k.on_exec_success_with_metadata(1, HEAP, &mut mem, None, meta),
        Ok(1)
    );
    assert_eq!(h.k.process(1).unwrap().start_time_ns, start_before);
    assert_eq!(h.read_link("/proc/self/exe").unwrap(), "/bin/tool");
    assert_eq!(
        h.read_file("/proc/self/cmdline").unwrap(),
        b"/bin/tool\0x\0"
    );
    assert_eq!(h.read_file("/proc/self/comm").unwrap(), b"tool\n");
    let stat = String::from_utf8(h.read_file("/proc/self/stat").unwrap()).unwrap();
    assert!(stat.starts_with("1 (tool) R "));
}

#[test]
fn proc_fd_epoll_and_poll_readiness() {
    let mut h = setup_fs(default_fs(), user(1000, 1000));
    let null = h.open("/dev/null", O_RDONLY);
    let procv = h.open("/proc/version", O_RDONLY);
    // ppoll reports POLLIN|POLLOUT for devices and proc files like Linux.
    h.mem.write_u32(OUT, null as u32).unwrap();
    h.mem.write_u32(OUT + 4, 0).unwrap();
    h.mem.write_u32(OUT + 8, procv as u32).unwrap();
    // Build two pollfd structs manually (8 bytes each): fd, events i16, revents.
    let mut pfds = [0u8; 16];
    pfds[0..4].copy_from_slice(&(null as i32).to_le_bytes());
    pfds[4..6].copy_from_slice(&0x005i16.to_le_bytes());
    pfds[8..12].copy_from_slice(&(procv as i32).to_le_bytes());
    pfds[12..14].copy_from_slice(&0x005i16.to_le_bytes());
    h.mem.write(OUT, &pfds).unwrap();
    let ready = h.sys(Sysno::Ppoll, [OUT, 2, 0, 0, 0, 0]);
    assert_eq!(ready, 2);
    let out = h.mem.read(OUT, 16).unwrap();
    assert_eq!(i16::from_le_bytes([out[6], out[7]]), 0x5);
    assert_eq!(i16::from_le_bytes([out[14], out[15]]), 0x5);
    // epoll registration of device/proc fds returns EPERM.
    let ep = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(ep >= 0);
    let ev = OUT + 0x200;
    let mut event = [0u8; 16];
    event[0..4].copy_from_slice(&1u32.to_le_bytes());
    h.mem.write(ev, &event).unwrap();
    assert_eq!(
        h.sys(Sysno::EpollCtl, [ep as u64, 1, null as u64, ev, 0, 0],),
        neg(Errno::Perm)
    );
    assert_eq!(
        h.sys(Sysno::EpollCtl, [ep as u64, 1, procv as u64, ev, 0, 0],),
        neg(Errno::Perm)
    );
    h.close(null);
    h.close(procv);
    h.close(ep);
}

#[test]
fn proc_misc_helpers_preserve_unused_defaults() {
    // Default kernel processes use a deterministic /memfd:dinoe executable and
    // empty argv/envp metadata; proc lookup of missing/global names behaves.
    let mut h = setup_fs(MemFs::with_default_devices(), user(1000, 1000));
    assert_eq!(
        h.k.process(1).unwrap().exe_path.as_deref(),
        Some(DEFAULT_MEMFD_EXE)
    );
    assert_eq!(h.read_link("/proc/self/exe").unwrap(), DEFAULT_MEMFD_EXE);
    assert_eq!(h.read_file("/proc/self/cmdline").unwrap(), b"");
    assert_eq!(h.read_file("/proc/self/environ").unwrap(), b"");
    assert_eq!(h.stat("/proc/does-not-exist", 0), Err(neg(Errno::NoEnt)));
    assert!(h.read_file("/proc/mounts").is_ok());
    let dev = h.stat("/dev/null", 0).unwrap();
    assert!(dev.ino > 0 && dev.nlink == 1);
    assert_eq!(h.k.fs().kind("/dev/null"), Some(FileKind::CharDevice));
    assert_eq!(
        h.k.fs().node_info("/dev/null").unwrap().device,
        Some(DeviceId::new(1, 3).unwrap())
    );
    // AT_EMPTY_PATH stat works for an open device/proc fd.
    let fd = h.open("/dev/null", O_RDONLY);
    let empty = h.cstr("");
    let r = h.sys(
        Sysno::Newfstatat,
        [fd as u64, empty, OUT, AT_EMPTY_PATH, 0, 0],
    );
    assert_eq!(r, 0);
    let b = h.mem.read(OUT, 128).unwrap();
    assert_eq!(u64::from_le_bytes(b[32..40].try_into().unwrap()), 0x103);
    h.close(fd);
}

#[test]
fn mknodat_strips_setgid_in_setgid_parent() {
    let mut fs = default_fs();
    fs.add_dir_with_meta(
        "/tmp/sg",
        NodeMeta::new(0o2777, 0, 3000, Timestamp::INITIAL),
    )
    .unwrap();
    let mut h = setup_fs(fs, user(1000, 1000));
    assert_eq!(h.mknod("/tmp/sg/prog", 0o102755, 0), 0);
    let st = h.stat("/tmp/sg/prog", 0).unwrap();
    assert_eq!(st.mode, 0o100755);
    assert_eq!((st.uid, st.gid), (1000, 3000));

    // mknodat and open(O_CREAT) agree on setgid stripping and gid inheritance.
    let fd = h.open_mode("/tmp/sg/via-open", O_CREAT | O_WRONLY, 0o2755);
    assert!(fd >= 0);
    h.close(fd);
    let via_open = h.stat("/tmp/sg/via-open", 0).unwrap();
    assert_eq!(via_open.mode, 0o100755);
    assert_eq!((via_open.uid, via_open.gid), (1000, 3000));

    // A caller in the parent directory's group keeps the requested setgid bit.
    let mut fs2 = default_fs();
    fs2.add_dir_with_meta(
        "/tmp/sg",
        NodeMeta::new(0o2777, 0, 3000, Timestamp::INITIAL),
    )
    .unwrap();
    let mut member = setup_fs(fs2, Credentials::new(1000, 1000, vec![3000]));
    assert_eq!(member.mknod("/tmp/sg/prog", 0o102755, 0), 0);
    let kept = member.stat("/tmp/sg/prog", 0).unwrap();
    assert_eq!(kept.mode, 0o102755);
    assert_eq!(kept.gid, 3000);
}

#[test]
fn execve_rejects_hidden_proc_files_and_symlinks() {
    let mut fs = default_fs();
    fs.add_file_with_meta(
        "/proc/hidden",
        b"hidden executable",
        NodeMeta::new(0o755, 1000, 1000, Timestamp::INITIAL),
    )
    .unwrap();
    fs.add_symlink("/bin/hidden-link", "/proc/hidden").unwrap();
    let mut h = setup_fs(fs, user(1000, 1000));
    let argv = OUT + 0x100;
    h.mem.write_u64(argv, 0).unwrap();
    let direct = h.cstr("/proc/hidden");
    assert_eq!(
        h.sys(Sysno::Execve, [direct, argv, argv, 0, 0, 0]),
        neg(Errno::Acces)
    );
    let linked = h.cstr("/bin/hidden-link");
    assert_eq!(
        h.sys(Sysno::Execve, [linked, argv, argv, 0, 0, 0]),
        neg(Errno::Acces)
    );
}

#[test]
fn proc_fd_getdents_orders_numeric_entries_ascending() {
    let mut h = setup_fs(default_fs(), user(1000, 1000));
    for _ in 0..10 {
        let fd = h.open("/dev/null", O_RDONLY);
        assert!(fd >= 0);
    }
    let dir = h.open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    assert!(dir >= 0);
    let names = h.getdents_names(dir);
    h.close(dir);
    let numeric: Vec<String> = names
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    let expected: Vec<String> = (0..=13).map(|n| n.to_string()).collect();
    assert_eq!(numeric, expected);
}

#[test]
fn proc_fdinfo_flags_and_pipe_link_stat_match_fstat() {
    let mut h = setup_fs(default_fs(), user(1000, 1000));
    // Stdio is modeled as a FIFO; stat via /proc and /dev/stdin agrees with
    // fstat on the descriptor.
    let stat_stdin = h.stat("/proc/self/fd/0", 0).unwrap();
    let r = h.sys(Sysno::Fstat, [0, OUT, 0, 0, 0, 0]);
    assert_eq!(r, 0);
    let raw = h.mem.read(OUT, 128).unwrap();
    assert_eq!(stat_stdin.mode, 0o010600);
    assert_eq!(
        stat_stdin.mode & S_IFMT,
        u32::from_le_bytes(raw[16..20].try_into().unwrap()) & S_IFMT
    );
    assert_eq!(
        stat_stdin.ino,
        u64::from_le_bytes(raw[8..16].try_into().unwrap())
    );
    let dev_stdin = h.stat("/dev/stdin", 0).unwrap();
    assert_eq!(dev_stdin.mode, 0o010600);
    assert_eq!(dev_stdin.ino, stat_stdin.ino);

    // Pipe descriptor links report S_IFIFO with the same inode as fstat.
    let pp = OUT + 0x200;
    assert_eq!(h.sys(Sysno::Pipe2, [pp, 0, 0, 0, 0, 0]), 0);
    let pr = i32::from_le_bytes(h.mem.read(pp, 4).unwrap().try_into().unwrap());
    let pw = i32::from_le_bytes(h.mem.read(pp + 4, 4).unwrap().try_into().unwrap());
    for fd in [pr, pw] {
        let link = h.stat(&format!("/proc/self/fd/{fd}"), 0).unwrap();
        assert_eq!(link.mode, 0o010600);
        let r = h.sys(Sysno::Fstat, [fd as u64, OUT, 0, 0, 0, 0]);
        assert_eq!(r, 0);
        let raw = h.mem.read(OUT, 128).unwrap();
        assert_eq!(link.ino, u64::from_le_bytes(raw[8..16].try_into().unwrap()));
    }

    // fdinfo flags are the full F_GETFL status flags (including O_LARGEFILE).
    let f = h.open_mode("/tmp/flags", O_CREAT | O_WRONLY | O_APPEND, 0o644);
    assert!(f >= 0);
    let expected_file = O_WRONLY | O_APPEND | O_LARGEFILE;
    assert_eq!(
        h.sys(Sysno::Fcntl, [f as u64, 3, 0, 0, 0, 0]),
        i64::from(expected_file)
    );
    let info = String::from_utf8(h.read_file(&format!("/proc/self/fdinfo/{f}")).unwrap()).unwrap();
    assert!(
        info.contains(&format!("flags:\t0{expected_file:o}\n")),
        "{info}"
    );
    assert!(info.contains("pos:\t0\n"), "{info}");
    h.close(f);

    let d = h.open("/dev/null", O_RDWR | O_NONBLOCK);
    assert!(d >= 0);
    let expected_dev = O_RDWR | O_NONBLOCK | O_LARGEFILE;
    assert_eq!(
        h.sys(Sysno::Fcntl, [d as u64, 3, 0, 0, 0, 0]),
        i64::from(expected_dev)
    );
    let info = String::from_utf8(h.read_file(&format!("/proc/self/fdinfo/{d}")).unwrap()).unwrap();
    assert!(
        info.contains(&format!("flags:\t0{expected_dev:o}\n")),
        "{info}"
    );
    h.close(d);

    let pv = h.open("/proc/version", O_RDONLY);
    assert!(pv >= 0);
    let expected_proc = O_LARGEFILE;
    assert_eq!(
        h.sys(Sysno::Fcntl, [pv as u64, 3, 0, 0, 0, 0]),
        i64::from(expected_proc)
    );
    let info = String::from_utf8(h.read_file(&format!("/proc/self/fdinfo/{pv}")).unwrap()).unwrap();
    assert!(
        info.contains(&format!("flags:\t0{expected_proc:o}\n")),
        "{info}"
    );
    h.close(pv);
}

#[test]
fn trailing_slash_requires_directory_and_blocks_file_creation() {
    let mut fs = default_fs();
    fs.add_file("/tmp/f", b"file").unwrap();
    fs.add_dir("/tmp/d").unwrap();
    fs.add_symlink("/tmp/ld", "/tmp/d").unwrap();
    fs.add_symlink("/tmp/lf", "/tmp/f").unwrap();
    let mut h = setup_fs(fs, user(1000, 1000));

    assert_eq!(h.open("/tmp/f/", O_RDONLY), neg(Errno::NotDir));
    assert_eq!(h.open("/tmp/d/", O_RDONLY | O_CREAT), neg(Errno::IsDir));
    let dfd = h.open("/tmp/d/", O_RDONLY | O_DIRECTORY);
    assert!(dfd >= 0);
    h.close(dfd);
    assert_eq!(h.open("/tmp/missing/", O_RDONLY), neg(Errno::NoEnt));
    assert_eq!(
        h.open_mode("/tmp/missing/", O_CREAT | O_WRONLY, 0o644),
        neg(Errno::IsDir)
    );
    assert_eq!(
        h.open_mode("/tmp/f/", O_CREAT | O_WRONLY, 0o644),
        neg(Errno::IsDir)
    );
    assert_eq!(
        h.open_mode("/tmp/f/", O_CREAT | O_EXCL | O_WRONLY, 0o644),
        neg(Errno::IsDir)
    );
    assert_eq!(
        h.open_mode("/tmp/missing/", O_CREAT | O_EXCL | O_WRONLY, 0o644),
        neg(Errno::IsDir)
    );
    assert_eq!(
        h.open_mode("/tmp/no-parent/new/", O_CREAT | O_WRONLY, 0o644),
        neg(Errno::NoEnt)
    );
    let followed = h.open("/tmp/ld/", O_RDONLY | O_NOFOLLOW);
    assert!(followed >= 0);
    h.close(followed);
    assert_eq!(h.open("/tmp/lf/", O_RDONLY), neg(Errno::NotDir));

    let lstat_ld = h.stat("/tmp/ld/", AT_SYMLINK_NOFOLLOW).unwrap();
    assert_eq!(lstat_ld.mode & S_IFMT, 0o040000);
    assert_eq!(lstat_ld.mode & 0o7777, 0o755);
    assert_eq!(h.stat("/tmp/lf/", 0), Err(neg(Errno::NotDir)));

    assert_eq!(h.unlink("/tmp/f/"), neg(Errno::NotDir));
    assert_eq!(h.unlink("/tmp/ld/"), neg(Errno::NotDir));
    let ld_raw = h.cstr("/tmp/ld/");
    assert_eq!(
        h.sys(
            Sysno::Unlinkat,
            [AT_FDCWD as u64, ld_raw, AT_REMOVEDIR, 0, 0, 0]
        ),
        neg(Errno::NotDir)
    );

    assert_eq!(h.mkdir("/tmp/newdir/", 0o755), 0);
    assert_eq!(h.stat("/tmp/newdir", 0).unwrap().mode & S_IFMT, 0o040000);
    assert_eq!(h.mknod("/tmp/newfile/", 0o100644, 0), neg(Errno::NoEnt));
    assert_eq!(h.mknod("/tmp/f/", 0o100644, 0), neg(Errno::Exists));

    let target = h.cstr("/tmp/target");
    let missing_link = h.cstr("/tmp/newlink/");
    assert_eq!(
        h.sys(
            Sysno::Symlinkat,
            [target, AT_FDCWD as u64, missing_link, 0, 0, 0]
        ),
        neg(Errno::NoEnt)
    );
    let existing_link = h.cstr("/tmp/f/");
    assert_eq!(
        h.sys(
            Sysno::Symlinkat,
            [target, AT_FDCWD as u64, existing_link, 0, 0, 0]
        ),
        neg(Errno::Exists)
    );

    assert_eq!(h.rename("/tmp/f", "/tmp/newname/"), neg(Errno::NotDir));
    assert_eq!(h.rename("/tmp/ld/", "/tmp/x"), neg(Errno::NotDir));
    assert_eq!(h.rename("/tmp/newdir/", "/tmp/d2/"), 0);
    assert_eq!(h.stat("/tmp/d2", 0).unwrap().mode & S_IFMT, 0o040000);
    assert_eq!(h.link("/tmp/f", "/tmp/linknew/"), neg(Errno::NoEnt));
    assert_eq!(h.link("/tmp/f/", "/tmp/linknew"), neg(Errno::NotDir));
    assert_eq!(h.chmod("/tmp/f/", 0o600), neg(Errno::NotDir));
    assert_eq!(h.chmod("/tmp/ld/", 0o700), 0);
    assert_eq!(h.read_link("/tmp/ld/"), Err(neg(Errno::Inval)));
    assert_eq!(h.read_link("/tmp/lf/"), Err(neg(Errno::NotDir)));
}
