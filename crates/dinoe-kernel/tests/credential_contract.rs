use dinoe_abi::PAGE_SIZE;
use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, UTIME_NOW, UTIME_OMIT,
};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::vfs::{MemFs, NodeMeta, Timestamp};
use dinoe_kernel::{Kernel, Limits};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const OUT: u64 = DATA + 0x3000;
const HEAP: u64 = 0x4_0000;
const AT_EACCESS: u64 = 0x200;
const R_OK: u64 = 4;
const W_OK: u64 = 2;
const X_OK: u64 = 1;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

fn meta(mode: u32, uid: u32, gid: u32) -> NodeMeta {
    NodeMeta::new(mode, uid, gid, Timestamp::INITIAL)
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup_with(fs: MemFs, creds: Credentials) -> H {
    let mut mem = GuestMemory::new();
    mem.map(DATA, 4 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new_with_credentials(fs, Vec::new(), HEAP, Limits::default(), 7, creds),
        cpu: CpuState::new(CODE, DATA + 0x3000),
        mem,
        next: 0,
    }
}

fn root() -> Credentials {
    Credentials::new(0, 0, Vec::new())
}

fn user(uid: u32, gid: u32, groups: Vec<u32>) -> Credentials {
    Credentials::new(uid, gid, groups)
}

impl H {
    fn call(&mut self, pid: u64, nr: Sysno, args: [u64; 6]) -> i64 {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, a) in args.iter().enumerate() {
            self.cpu.set_reg(i, *a);
        }
        let pages = self.mem.page_count();
        let _ = self
            .k
            .service_syscall(pid, &mut self.cpu, &mut self.mem, pages);
        self.cpu.reg(0) as i64
    }
    fn sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        self.call(1, nr, args)
    }
    fn cstr(&mut self, s: &str) -> u64 {
        let addr = SCRATCH + 0x100 + (self.next % 16) as u64 * 0x100;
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
    fn mkdir(&mut self, path: &str, mode: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Mkdirat,
            [AT_FDCWD as u64, p, u64::from(mode), 0, 0, 0],
        )
    }
    fn unlink(&mut self, path: &str) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Unlinkat, [AT_FDCWD as u64, p, 0, 0, 0, 0])
    }
    fn rmdir(&mut self, path: &str) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Unlinkat, [AT_FDCWD as u64, p, AT_REMOVEDIR, 0, 0, 0])
    }
    fn rename(&mut self, old: &str, new: &str) -> i64 {
        let o = self.cstr(old);
        let n = self.cstr(new);
        self.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, o, AT_FDCWD as u64, n, 0, 0],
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
    fn symlink(&mut self, target: &str, path: &str) -> i64 {
        let t = self.cstr(target);
        let p = self.cstr(path);
        self.sys(Sysno::Symlinkat, [t, AT_FDCWD as u64, p, 0, 0, 0])
    }
    fn chmod(&mut self, path: &str, mode: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Fchmodat,
            [AT_FDCWD as u64, p, u64::from(mode), 0, 0, 0],
        )
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Fchownat,
            [AT_FDCWD as u64, p, u64::from(uid), u64::from(gid), 0, 0],
        )
    }
    fn faccess(&mut self, path: &str, mode: u64) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Faccessat, [AT_FDCWD as u64, p, mode, 0, 0, 0])
    }
    fn faccess2(&mut self, path: &str, mode: u64, flags: u64) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Faccessat2, [AT_FDCWD as u64, p, mode, flags, 0, 0])
    }
    fn stat(&mut self, path: &str, flags: u64) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Newfstatat, [AT_FDCWD as u64, p, OUT, flags, 0, 0])
    }
    fn write_fd(&mut self, fd: i64, data: &[u8]) -> i64 {
        self.mem.write(OUT, data).unwrap();
        self.sys(Sysno::Write, [fd as u64, OUT, data.len() as u64, 0, 0, 0])
    }
    fn read_fd(&mut self, fd: i64, len: u64) -> i64 {
        self.sys(Sysno::Read, [fd as u64, OUT, len, 0, 0, 0])
    }
    fn utimens(&mut self, path: &str, times: Option<[(i64, i64); 2]>) -> i64 {
        let p = self.cstr(path);
        let ptr = if let Some([(as_, ans), (ms, mns)]) = times {
            let at = OUT + 0x100;
            let mt = OUT + 0x110;
            self.mem.write(at, &as_.to_le_bytes()).unwrap();
            self.mem.write(at + 8, &ans.to_le_bytes()).unwrap();
            self.mem.write(mt, &ms.to_le_bytes()).unwrap();
            self.mem.write(mt + 8, &mns.to_le_bytes()).unwrap();
            OUT + 0x100
        } else {
            0
        };
        self.sys(Sysno::Utimensat, [AT_FDCWD as u64, p, ptr, 0, 0, 0])
    }
    fn mode(&self, path: &str) -> u32 {
        self.k.fs().metadata(path).unwrap().mode
    }
    fn owner(&self, path: &str) -> (u32, u32) {
        let m = self.k.fs().metadata(path).unwrap();
        (m.uid, m.gid)
    }
}

fn write_u32(mem: &mut GuestMemory, addr: u64, value: u32) {
    mem.write(addr, &value.to_le_bytes()).unwrap();
}

fn read_u32(mem: &GuestMemory, addr: u64) -> u32 {
    let raw = mem.read(addr, 4).unwrap();
    u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
}

#[test]
fn credential_syscalls_transitions_groups_and_bounds() {
    let mut h = setup_with(MemFs::new(), user(1000, 1000, Vec::new()));
    assert_eq!(h.sys(Sysno::Getuid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::Geteuid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::Getgid, [0; 6]), 1000);
    assert_eq!(h.sys(Sysno::Getegid, [0; 6]), 1000);
    assert_eq!(
        h.sys(Sysno::Setfsuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        1000
    );
    assert_eq!(
        h.sys(Sysno::Setfsgid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        1000
    );

    let p1 = OUT;
    let p2 = OUT + 8;
    let p3 = OUT + 16;
    assert_eq!(h.sys(Sysno::Getresuid, [p1, p2, p3, 0, 0, 0]), 0);
    assert_eq!(
        (
            read_u32(&h.mem, p1),
            read_u32(&h.mem, p2),
            read_u32(&h.mem, p3)
        ),
        (1000, 1000, 1000)
    );
    assert_eq!(h.sys(Sysno::Getresgid, [p1, p2, p3, 0, 0, 0]), 0);
    assert_eq!(
        (
            read_u32(&h.mem, p1),
            read_u32(&h.mem, p2),
            read_u32(&h.mem, p3)
        ),
        (1000, 1000, 1000)
    );
    write_u32(&mut h.mem, p1, 999);
    write_u32(&mut h.mem, p3, 888);
    assert_eq!(
        neg(Errno::Fault),
        h.sys(Sysno::Getresuid, [p1, 0x10, p3, 0, 0, 0])
    );
    assert_eq!(
        (read_u32(&h.mem, p1), read_u32(&h.mem, p3)),
        (1000, 888),
        "Linux writes outputs sequentially until the faulting pointer"
    );

    assert_eq!(
        neg(Errno::Perm),
        h.sys(Sysno::Setuid, [2000, 0, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Perm),
        h.sys(Sysno::Setgid, [2000, 0, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Perm),
        h.sys(Sysno::Setgroups, [1, OUT, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Setuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Setgid, [u64::from(u32::MAX), 0, 0, 0, 0, 0])
    );
    assert_eq!(h.sys(Sysno::Setuid, [1000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Setgid, [1000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        h.sys(Sysno::Setgroups, [0, 0, 0, 0, 0, 0]),
        neg(Errno::Perm)
    );

    // Root can switch all IDs and supplementary groups.
    let mut h = setup_with(MemFs::new(), root());
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Setgroups, [65, OUT, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Fault),
        h.sys(Sysno::Setgroups, [2, 0, 0, 0, 0, 0])
    );
    write_u32(&mut h.mem, OUT, 5);
    write_u32(&mut h.mem, OUT + 4, 6);
    assert_eq!(h.sys(Sysno::Setgroups, [2, OUT, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getgroups, [0, 0, 0, 0, 0, 0]), 2);
    assert_eq!(h.sys(Sysno::Getgroups, [4, OUT, 0, 0, 0, 0]), 2);
    assert_eq!(read_u32(&h.mem, OUT), 5);
    assert_eq!(read_u32(&h.mem, OUT + 4), 6);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Getgroups, [1, OUT, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Fault),
        h.sys(Sysno::Getgroups, [4, 0, 0, 0, 0, 0])
    );
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Getgroups, [u64::from(u32::MAX), OUT, 0, 0, 0, 0])
    );
    // setgroups sorts the list (duplicates preserved) and rejects (gid_t)-1.
    write_u32(&mut h.mem, OUT, 9);
    write_u32(&mut h.mem, OUT + 4, 7);
    write_u32(&mut h.mem, OUT + 8, 9);
    assert_eq!(h.sys(Sysno::Setgroups, [3, OUT, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getgroups, [4, OUT, 0, 0, 0, 0]), 3);
    assert_eq!(
        (
            read_u32(&h.mem, OUT),
            read_u32(&h.mem, OUT + 4),
            read_u32(&h.mem, OUT + 8)
        ),
        (7, 9, 9)
    );
    write_u32(&mut h.mem, OUT, u32::MAX);
    assert_eq!(
        neg(Errno::Inval),
        h.sys(Sysno::Setgroups, [1, OUT, 0, 0, 0, 0])
    );
    assert_eq!(h.sys(Sysno::Setgroups, [0, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getgroups, [0, 0, 0, 0, 0, 0]), 0);
    // With zero groups, even a NULL list buffer is harmless on Linux.
    assert_eq!(h.sys(Sysno::Getgroups, [2, 0, 0, 0, 0, 0]), 0);

    assert_eq!(h.sys(Sysno::Setresuid, [1000, 2000, 3000, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getresuid, [p1, p2, p3, 0, 0, 0]), 0);
    assert_eq!(
        (
            read_u32(&h.mem, p1),
            read_u32(&h.mem, p2),
            read_u32(&h.mem, p3)
        ),
        (1000, 2000, 3000)
    );
    assert_eq!(
        h.sys(Sysno::Setfsuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        2000
    );
    assert_eq!(h.sys(Sysno::Setfsuid, [1000, 0, 0, 0, 0, 0]), 2000);
    assert_eq!(
        h.sys(Sysno::Setfsuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        1000
    );
    assert_eq!(h.sys(Sysno::Setfsuid, [4242, 0, 0, 0, 0, 0]), 1000);
    assert_eq!(
        h.sys(Sysno::Setfsuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        1000
    );
    assert_eq!(h.sys(Sysno::Setresuid, [u64::from(u32::MAX); 6]), 0);
    assert_eq!(
        h.sys(Sysno::Setfsuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        1000
    );
    // Now unprivileged; setuid to saved id is allowed and syncs fsuid.
    assert_eq!(h.sys(Sysno::Setuid, [3000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Geteuid, [0; 6]), 3000);
    assert_eq!(
        h.sys(Sysno::Setfsuid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        3000
    );
    assert_eq!(neg(Errno::Perm), h.sys(Sysno::Setuid, [0, 0, 0, 0, 0, 0]));

    let mut h = setup_with(MemFs::new(), root());
    assert_eq!(h.sys(Sysno::Setresgid, [1000, 2000, 3000, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getresgid, [p1, p2, p3, 0, 0, 0]), 0);
    assert_eq!(
        (
            read_u32(&h.mem, p1),
            read_u32(&h.mem, p2),
            read_u32(&h.mem, p3)
        ),
        (1000, 2000, 3000)
    );
    assert_eq!(
        h.sys(Sysno::Setfsgid, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
        2000
    );
    assert_eq!(h.sys(Sysno::Setfsgid, [1000, 0, 0, 0, 0, 0]), 2000);
    assert_eq!(h.sys(Sysno::Setregid, [1000, 3000, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getresgid, [p1, p2, p3, 0, 0, 0]), 0);
    assert_eq!(
        (
            read_u32(&h.mem, p1),
            read_u32(&h.mem, p2),
            read_u32(&h.mem, p3)
        ),
        (1000, 3000, 3000)
    );
    let mut h = setup_with(MemFs::new(), root());
    assert_eq!(h.sys(Sysno::Setgid, [4321, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getgid, [0; 6]), 4321);
    assert_eq!(h.sys(Sysno::Getegid, [0; 6]), 4321);
    assert_eq!(h.sys(Sysno::Setuid, [1234, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Getuid, [0; 6]), 1234);
    assert_eq!(h.sys(Sysno::Geteuid, [0; 6]), 1234);
    assert_eq!(h.sys(Sysno::Getgid, [0; 6]), 4321);
}

#[test]
fn credentials_are_copied_on_clone_and_committed_on_exec() {
    let mut h = setup_with(MemFs::new(), root());
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(h.k.thread_credentials(2), Some(&root()));
    assert_eq!(h.call(2, Sysno::Setresuid, [1000, 1000, 1000, 0, 0, 0]), 0);
    assert_eq!(h.k.thread_credentials(2).unwrap().uid, 1000);
    assert_eq!(h.k.thread_credentials(1).unwrap().uid, 0);

    // Thread clone copies credentials into the new per-thread state.
    let flags = 0x1_0000 | 0x100 | 0x200 | 0x400 | 0x800 | 17;
    let tid = h.call(1, Sysno::Clone, [flags, DATA + 0x2000, 0, 0, 0, 0]);
    assert!(tid >= 3, "thread tid {tid}");
    assert_eq!(
        h.k.thread_credentials(tid as u64).unwrap(),
        h.k.thread_credentials(1).unwrap()
    );
    assert_eq!(
        h.call(tid as u64, Sysno::Setresuid, [2000, 2000, 2000, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.thread_credentials(tid as u64).unwrap().uid, 2000);
    assert_eq!(h.k.thread_credentials(1).unwrap().uid, 0);

    // Exec credential transition commit is explicit; failed exec leaves none applied.
    let next = h.k.thread_credentials(tid as u64).unwrap().clone();
    let new_tid =
        h.k.on_exec_success_with_credentials(tid as u64, HEAP, &mut h.mem, Some(next.clone()))
            .unwrap();
    assert_eq!(new_tid, 1, "non-leader exec rekeys to the group leader");
    assert_eq!(h.k.thread_credentials(new_tid), Some(&next));
    assert_eq!(h.k.thread_credentials(tid as u64), None);

    // Unknown thread lookup does not commit credentials.
    let mut decoy = root();
    decoy.uid = 777;
    assert_eq!(
        h.k.on_exec_success_with_credentials(999, HEAP, &mut h.mem, Some(decoy)),
        Err(Errno::Srch)
    );
}

#[test]
fn dac_owner_group_supplementary_root_and_directory_search() {
    let mut fs = MemFs::new();
    fs.add_file_with_meta("/f640", b"data", meta(0o640, 100, 200))
        .unwrap();
    fs.add_file_with_meta("/f600", b"data", meta(0o600, 100, 200))
        .unwrap();
    fs.add_file_with_meta("/fx", b"data", meta(0o644, 100, 200))
        .unwrap();
    fs.add_file_with_meta("/fexec", b"data", meta(0o711, 100, 200))
        .unwrap();
    fs.add_file_with_meta("/secret", b"data", meta(0o000, 0, 0))
        .unwrap();
    fs.add_dir_with_meta("/d000", meta(0o000, 0, 0)).unwrap();
    fs.add_dir_with_meta("/dx", meta(0o111, 0, 0)).unwrap();
    fs.add_dir_with_meta("/dr", meta(0o444, 0, 0)).unwrap();
    fs.add_file_with_meta("/dx/inside", b"x", meta(0o644, 0, 0))
        .unwrap();
    fs.add_file_with_meta("/dr/inside", b"x", meta(0o644, 0, 0))
        .unwrap();

    let mut h = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    assert_eq!(neg(Errno::Acces), h.open("/f640", O_RDONLY));
    assert_eq!(neg(Errno::Acces), h.open("/f600", O_RDONLY));
    assert_eq!(h.open("/fx", O_RDONLY), 3);
    assert_eq!(neg(Errno::Acces), h.open("/fx", O_RDWR));
    assert_eq!(neg(Errno::Acces), h.open("/fx", O_WRONLY));
    assert_eq!(h.stat("/d000", 0), 0);
    assert_eq!(neg(Errno::Acces), h.stat("/d000/.", 0));
    assert_eq!(neg(Errno::Acces), h.stat("/d000/..", 0));
    assert_eq!(neg(Errno::Acces), h.open("/d000/x", O_CREAT | O_RDWR));
    assert_eq!(h.stat("/dx/inside", 0), 0);
    assert_eq!(h.open("/dx/inside", O_RDONLY), 4);
    assert_eq!(neg(Errno::Acces), h.open("/dx", O_RDONLY));
    assert_eq!(neg(Errno::Acces), h.stat("/dr/inside", 0));
    assert_eq!(h.stat("/dr", 0), 0);
    assert_eq!(h.open("/dr", O_RDONLY), 5);

    // Group and supplementary group bits grant read, never extra write.
    let mut group_member = setup_with(fs.clone(), user(1000, 200, Vec::new()));
    assert_eq!(group_member.open("/f640", O_RDONLY), 3);
    assert_eq!(neg(Errno::Acces), group_member.open("/f640", O_WRONLY));
    assert_eq!(neg(Errno::Acces), group_member.open("/f600", O_RDONLY));
    let mut supplemental = setup_with(fs.clone(), user(1000, 999, vec![200]));
    assert_eq!(supplemental.open("/f640", O_RDONLY), 3);
    assert_eq!(neg(Errno::Acces), supplemental.open("/f640", O_WRONLY));

    // Owner selection uses fsuid/fsgid; owner bits override group/other.
    let mut owner = setup_with(fs.clone(), user(100, 999, Vec::new()));
    assert_eq!(owner.open("/f600", O_RDWR), 3);
    assert!(owner.open("/fx", O_RDONLY) >= 3);
    assert!(owner.open("/fx", O_RDWR) >= 3);
    assert!(owner.open("/fexec", O_RDONLY) >= 3);
    assert_eq!(owner.faccess("/fexec", X_OK), 0);
    assert_eq!(owner.faccess("/fx", X_OK), neg(Errno::Acces));
    assert_eq!(owner.faccess("/fexec", R_OK), 0);
    assert_eq!(owner.faccess("/fexec", W_OK), 0);

    // Other/exec-only access rules.
    let mut other = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    assert_eq!(other.faccess("/fexec", X_OK), 0);
    assert_eq!(other.faccess("/fexec", R_OK), neg(Errno::Acces));
    assert_eq!(other.faccess("/fx", R_OK), 0);
    assert_eq!(other.faccess("/fx", X_OK), neg(Errno::Acces));
    assert_eq!(other.faccess("/secret", 0), 0);

    // Root can read/write anything, but execute needs an execute bit.
    let mut root_h = setup_with(fs.clone(), root());
    assert_eq!(root_h.open("/secret", O_RDWR), 3);
    assert_eq!(root_h.open("/f640", O_RDONLY), 4);
    assert_eq!(root_h.open("/d000", O_RDONLY), 5);
    assert_eq!(root_h.open("/dx", O_RDONLY), 6);
    assert_eq!(root_h.open("/dr", O_RDONLY), 7);
    assert_eq!(root_h.faccess("/dup", X_OK), neg(Errno::NoEnt));
    assert_eq!(root_h.faccess("/fx", X_OK), neg(Errno::Acces));
    assert_eq!(root_h.faccess("/fexec", X_OK), 0);
    assert_eq!(root_h.faccess("/secret", R_OK | W_OK), 0);
}

#[test]
fn dac_creation_mkdir_setgid_inheritance_and_umask() {
    let mut fs = MemFs::new();
    fs.set_meta("/tmp", meta(0o1777, 0, 0)).unwrap();
    fs.add_dir_with_meta("/own", meta(0o2775, 1000, 500))
        .unwrap();
    fs.add_dir_with_meta("/sg600", meta(0o2777, 0, 600))
        .unwrap();
    fs.add_dir_with_meta("/ro", meta(0o555, 0, 0)).unwrap();
    fs.add_file_with_meta("/ro/keep", b"k", meta(0o644, 0, 0))
        .unwrap();
    let mut h = setup_with(fs, user(1000, 1000, vec![500]));
    assert!(h.sys(Sysno::Umask, [0o22, 0, 0, 0, 0, 0]) >= 0);

    assert_eq!(h.open_mode("/tmp/suid", O_CREAT | O_WRONLY, 0o7777), 3);
    assert_eq!(h.mode("/tmp/suid"), 0o7755);
    assert_eq!(h.owner("/tmp/suid"), (1000, 1000));
    assert_eq!(h.mkdir("/tmp/dir", 0o7777), 0);
    assert_eq!(h.mode("/tmp/dir"), 0o1755);
    assert_eq!(h.owner("/tmp/dir"), (1000, 1000));
    assert_eq!(h.symlink("target", "/tmp/sym"), 0);
    assert_eq!(h.mode("/tmp/sym"), 0o777);
    assert_eq!(h.owner("/tmp/sym"), (1000, 1000));

    // Requested setgid regular files in a setgid parent keep S_ISGID only for
    // callers in the parent group (or with CAP_FSETID); non-members lose it
    // before umask is applied.
    assert_eq!(h.open_mode("/sg600/file", O_CREAT | O_WRONLY, 0o2755), 4);
    assert_eq!(h.mode("/sg600/file"), 0o755);
    assert_eq!(h.owner("/sg600/file"), (1000, 600));
    assert_eq!(h.open_mode("/sg600/file2", O_CREAT | O_WRONLY, 0o2644), 5);
    assert_eq!(h.mode("/sg600/file2"), 0o2644);
    assert!(h.sys(Sysno::Umask, [0o10, 0, 0, 0, 0, 0]) >= 0);
    assert_eq!(h.open_mode("/sg600/file3", O_CREAT | O_WRONLY, 0o2755), 6);
    assert_eq!(h.mode("/sg600/file3"), 0o745);
    assert!(h.sys(Sysno::Umask, [0o22, 0, 0, 0, 0, 0]) >= 0);
    assert_eq!(
        h.open_mode("/own/setgid-file", O_CREAT | O_WRONLY, 0o2755),
        7
    );
    assert_eq!(h.mode("/own/setgid-file"), 0o2755);
    assert_eq!(h.owner("/own/setgid-file"), (1000, 500));

    // Setgid parent supplies gid and inherits S_ISGID only to subdirectories.
    assert_eq!(h.open_mode("/own/file", O_CREAT | O_WRONLY, 0o666), 8);
    assert_eq!(h.mode("/own/file"), 0o644);
    assert_eq!(h.owner("/own/file"), (1000, 500));
    assert_eq!(h.mkdir("/own/sub", 0o777), 0);
    assert_eq!(h.mode("/own/sub"), 0o2755);
    assert_eq!(h.owner("/own/sub"), (1000, 500));
    assert_eq!(h.symlink("target", "/own/link"), 0);
    assert_eq!(h.mode("/own/link"), 0o777);
    assert_eq!(h.owner("/own/link"), (1000, 500));
    assert_eq!(h.name_owner_gid("/own/link"), 500);

    // Parent write+execute is required for every creation and removal.
    assert_eq!(
        neg(Errno::Acces),
        h.open_mode("/ro/file", O_CREAT | O_RDWR, 0o644)
    );
    assert_eq!(neg(Errno::Acces), h.mkdir("/ro/dir", 0o755));
    assert_eq!(neg(Errno::Acces), h.symlink("x", "/ro/sym"));
    assert_eq!(neg(Errno::Acces), h.link("/tmp/suid", "/ro/link"));
    assert_eq!(neg(Errno::Acces), h.rename("/tmp/suid", "/ro/moved"));
    assert_eq!(neg(Errno::NoEnt), h.unlink("/ro/missing"));
    assert_eq!(neg(Errno::Acces), h.unlink("/ro/keep"));
    assert_eq!(
        neg(Errno::Exists),
        h.open("/tmp/suid", O_CREAT | O_EXCL | O_RDONLY)
    );

    // Sticky bit does not block creation/unlink of the caller's own entry.
    assert_eq!(h.unlink("/tmp/suid"), 0);
    assert!(h.inode_gone("/tmp/suid"));
}

impl H {
    fn name_owner_gid(&self, path: &str) -> u32 {
        self.k.fs().node_info(path).unwrap().gid
    }
    fn inode_gone(&self, path: &str) -> bool {
        self.k.fs().node_info(path).is_none()
    }
}

#[test]
fn dac_unlink_rename_sticky_and_protected_hardlinks() {
    let mut fs = MemFs::new();
    fs.set_meta("/tmp", meta(0o1777, 0, 0)).unwrap();
    fs.add_dir_with_meta("/sticky", meta(0o1777, 0, 0)).unwrap();
    fs.add_file_with_meta("/sticky/mine", b"m", meta(0o644, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/sticky/theirs", b"t", meta(0o644, 2000, 2000))
        .unwrap();
    fs.add_dir_with_meta("/sticky/otherdir", meta(0o755, 2000, 2000))
        .unwrap();
    fs.add_dir_with_meta("/nonsticky", meta(0o777, 0, 0))
        .unwrap();
    fs.add_file_with_meta("/nonsticky/other", b"o", meta(0o644, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/nonsticky/other2", b"o", meta(0o644, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/src", b"s", meta(0o666, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/suid", b"s", meta(0o6777, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/sgid_x", b"s", meta(0o2677, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/sgid_nox", b"s", meta(0o2666, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/private", b"p", meta(0o600, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/ownedsuid", b"o", meta(0o4755, 1000, 1000))
        .unwrap();
    fs.add_dir_with_meta("/ro", meta(0o555, 0, 0)).unwrap();
    fs.add_dir_with_meta("/moveroot_a", meta(0o777, 0, 0))
        .unwrap();
    fs.add_dir_with_meta("/moveroot_b", meta(0o777, 0, 0))
        .unwrap();
    fs.add_dir_with_meta("/moveroot_a/otherdir", meta(0o555, 0, 0))
        .unwrap();
    fs.add_dir_with_meta("/moveroot_a/owndir", meta(0o755, 1000, 1000))
        .unwrap();
    fs.add_dir_with_meta("/moveroot_a/samedir", meta(0o555, 0, 0))
        .unwrap();

    let mut h = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    assert_eq!(h.unlink("/sticky/theirs"), neg(Errno::Perm));
    assert_eq!(
        h.rename("/sticky/theirs", "/sticky/moved"),
        neg(Errno::Perm)
    );
    assert_eq!(h.rmdir("/sticky/otherdir"), neg(Errno::Perm));
    assert_eq!(h.unlink("/sticky/mine"), 0);
    assert!(h.inode_gone("/sticky/mine"));
    assert_eq!(h.nlink("/sticky/mine"), 0);

    // Renaming into a sticky directory is allowed; taking over someone
    // else's destination entry in a sticky directory is not.
    assert_eq!(h.rename("/nonsticky/other", "/sticky/inserted"), 0);
    assert_eq!(h.open_mode("/sticky/mine", O_CREAT | O_WRONLY, 0o644), 3);
    assert_eq!(h.rename("/sticky/mine", "/sticky/theirs"), neg(Errno::Perm));
    assert_eq!(h.mode("/sticky/theirs"), 0o644);
    assert!(!h.inode_gone("/sticky/mine"));
    assert_eq!(h.rename("/sticky/mine", "/nonsticky/mine"), 0);
    assert_eq!(h.mkdir("/sticky/mydir", 0o755), 0);
    assert_eq!(h.rmdir("/sticky/mydir"), 0);

    // Non-sticky writable parent allows removing another user's entry.
    assert_eq!(h.unlink("/nonsticky/other2"), 0);
    assert_eq!(h.owner("/nonsticky/mine"), (1000, 1000));

    // Protected hardlinks.
    assert_eq!(h.link("/src", "/tmp/h1"), 0);
    assert_eq!(h.link("/suid", "/tmp/h2"), neg(Errno::Perm));
    assert_eq!(h.link("/sgid_x", "/tmp/h3"), neg(Errno::Perm));
    assert_eq!(h.link("/sgid_nox", "/tmp/h4"), 0);
    assert_eq!(h.link("/private", "/tmp/h5"), neg(Errno::Perm));
    assert_eq!(h.link("/ownedsuid", "/tmp/h6"), 0);
    assert_eq!(h.link("/missing", "/tmp/h7"), neg(Errno::NoEnt));
    assert_eq!(h.link("/src", "/tmp/h4"), neg(Errno::Exists));
    assert_eq!(h.link("/ro", "/tmp/h8"), neg(Errno::Perm));
    assert_eq!(h.link("/src", "/ro/x"), neg(Errno::Acces));

    let mut owner = setup_with(fs.clone(), user(2000, 2000, Vec::new()));
    assert_eq!(owner.link("/suid", "/tmp/h9"), 0);
    assert_eq!(owner.link("/private", "/tmp/h10"), 0);
    // Cross-parent directory moves require write permission on the source
    // directory; same-parent renames do not.
    assert_eq!(
        h.rename("/moveroot_a/otherdir", "/moveroot_b/otherdir"),
        neg(Errno::Acces)
    );
    assert_eq!(h.rename("/moveroot_a/samedir", "/moveroot_a/samedir2"), 0);
    assert_eq!(h.rename("/moveroot_a/owndir", "/moveroot_b/owndir"), 0);
    let mut root_h = setup_with(fs.clone(), root());
    assert_eq!(root_h.link("/suid", "/tmp/h11"), 0);
    assert_eq!(root_h.link("/private", "/tmp/h12"), 0);
    assert_eq!(root_h.unlink("/sticky/theirs"), 0);
    assert_eq!(
        root_h.rename("/moveroot_a/otherdir", "/moveroot_b/otherdir"),
        0
    );
}

impl H {
    fn nlink(&self, path: &str) -> u32 {
        self.k.fs().node_info(path).map_or(0, |info| info.nlink)
    }
}

#[test]
fn dac_chmod_chown_utimensat_and_privilege_clearing() {
    let mut fs = MemFs::new();
    fs.add_file_with_meta("/f", b"x", meta(0o6755, 1000, 2000))
        .unwrap();
    fs.add_file_with_meta("/g", b"x", meta(0o2644, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/g2", b"x", meta(0o2644, 1000, 2000))
        .unwrap();
    fs.add_dir_with_meta("/dir", meta(0o2775, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/owned", b"x", meta(0o644, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/other", b"x", meta(0o644, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/u", b"x", meta(0o666, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/u_ro", b"x", meta(0o644, 2000, 2000))
        .unwrap();

    let mut h = setup_with(fs.clone(), user(1000, 1000, vec![2000]));
    assert_eq!(h.chmod("/f", 0o7777), 0);
    assert_eq!(h.mode("/f"), 0o7777);
    assert_eq!(h.chmod("/other", 0o600), neg(Errno::Perm));
    assert_eq!(h.mode("/other"), 0o644);
    assert_eq!(h.chmod("/owned", 0o4755), 0);
    assert_eq!(h.mode("/owned"), 0o4755);

    // Owner not in the inode's group silently loses S_ISGID on chmod.
    let mut outsider = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    assert_eq!(outsider.chmod("/f", 0o7777), 0);
    assert_eq!(outsider.mode("/f"), 0o5777);
    assert_eq!(outsider.chown("/owned", 1000, 1000), 0);
    assert_eq!(outsider.chown("/g2", u32::MAX, u32::MAX), 0);
    assert_eq!(outsider.mode("/g2"), 0o644);
    assert_eq!(outsider.chown("/owned", 1000, 3000), neg(Errno::Perm));
    assert_eq!(outsider.chown("/owned", 2000, 1000), neg(Errno::Perm));
    assert_eq!(outsider.chown("/owned", u32::MAX, u32::MAX), 0);
    assert_eq!(
        outsider.chown("/other", u32::MAX, u32::MAX),
        neg(Errno::Perm)
    );
    assert_eq!(outsider.chown("/owned", 1000, 2000), neg(Errno::Perm));
    assert_eq!(h.chown("/owned", 1000, 2000), 0);
    assert_eq!(h.owner("/owned"), (1000, 2000));

    // Non-root chown clears privilege bits with group-execute semantics.
    let mut owner = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    assert_eq!(owner.chown("/f", u32::MAX, 1000), 0);
    assert_eq!(owner.mode("/f"), 0o755);
    assert_eq!(owner.chown("/g", u32::MAX, 1000), 0);
    assert_eq!(owner.mode("/g"), 0o2644);
    assert_eq!(h.chown("/g2", u32::MAX, u32::MAX), 0);
    assert_eq!(h.mode("/g2"), 0o2644);
    assert_eq!(h.chown("/dir", u32::MAX, u32::MAX), 0);
    assert_eq!(h.mode("/dir"), 0o2775);

    // Root may chown/chmod anything; chown clears non-directory privilege
    // bits even with (-1, -1), but directories and non-executable mandatory
    // SGID for privileged callers survive.
    let mut root_h = setup_with(fs.clone(), root());
    assert_eq!(root_h.chmod("/other", 0o6755), 0);
    assert_eq!(root_h.mode("/other"), 0o6755);
    assert_eq!(root_h.chown("/other", 1234, 42), 0);
    assert_eq!(root_h.owner("/other"), (1234, 42));
    assert_eq!(root_h.mode("/other"), 0o755);
    let mut fs2 = fs.clone();
    fs2.add_file_with_meta("/other2", b"x", meta(0o6755, 1234, 42))
        .unwrap();
    let mut root2 = setup_with(fs2, root());
    assert_eq!(root2.chown("/other2", 1234, 42), 0);
    assert_eq!(root2.mode("/other2"), 0o755);
    let mut fs3 = fs.clone();
    fs3.add_file_with_meta("/other3", b"x", meta(0o6755, 1234, 42))
        .unwrap();
    let mut root3 = setup_with(fs3, root());
    assert_eq!(root3.chown("/other3", u32::MAX, u32::MAX), 0);
    assert_eq!(root3.mode("/other3"), 0o755);
    assert_eq!(root3.owner("/other3"), (1234, 42));
    assert_eq!(root3.chown("/g2", u32::MAX, u32::MAX), 0);
    assert_eq!(root3.mode("/g2"), 0o2644);
    assert_eq!(root3.chown("/dir", 1234, 42), 0);
    assert_eq!(root3.mode("/dir"), 0o2775);
    assert_eq!(root3.owner("/dir"), (1234, 42));

    // utimensat rules.
    let explicit = Some([(100, 111), (200, 222)]);
    let now = Some([(0, UTIME_NOW), (0, UTIME_NOW)]);
    let now_omit = Some([(0, UTIME_NOW), (0, UTIME_OMIT)]);
    let omit_both = Some([(0, UTIME_OMIT), (0, UTIME_OMIT)]);
    assert_eq!(h.utimens("/u", explicit), neg(Errno::Perm));
    assert_eq!(h.utimens("/u_ro", explicit), neg(Errno::Perm));
    assert_eq!(h.utimens("/u_ro", None), neg(Errno::Acces));
    assert_eq!(h.utimens("/missing", omit_both), 0);
    assert_eq!(h.utimens("/u", None), 0);
    assert_eq!(h.utimens("/u", now), 0);
    assert_eq!(h.utimens("/u", now_omit), 0);
    // Owner explicit timestamps and root explicit timestamps succeed.
    let mut owner = setup_with(fs.clone(), user(2000, 2000, Vec::new()));
    assert_eq!(owner.utimens("/u", explicit), 0);
    let stored = owner.k.fs().metadata("/u").unwrap();
    assert_eq!((stored.atime.sec, stored.atime.nsec), (100, 111));
    assert_eq!((stored.mtime.sec, stored.mtime.nsec), (200, 222));
    assert_eq!(owner.utimens("/g", explicit), neg(Errno::Perm));
    let mut root_h = setup_with(fs.clone(), root());
    assert_eq!(root_h.utimens("/g", explicit), 0);
    assert_eq!(root_h.utimens("/g", None), 0);
}

#[test]
fn dac_access_faccessat_real_effective_and_empty_path() {
    let mut fs = MemFs::new();
    fs.add_file_with_meta("/f_eff", b"x", meta(0o600, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/f_real", b"x", meta(0o600, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/exec_none", b"x", meta(0o644, 0, 0))
        .unwrap();
    fs.add_file_with_meta("/exec_other", b"x", meta(0o711, 0, 0))
        .unwrap();
    fs.add_dir_with_meta("/dir_eff", meta(0o700, 2000, 2000))
        .unwrap();
    fs.add_file_with_meta("/dir_eff/file", b"x", meta(0o644, 2000, 2000))
        .unwrap();
    fs.add_dir_with_meta("/dir_real", meta(0o700, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/dir_real/file", b"x", meta(0o644, 1000, 1000))
        .unwrap();

    // Real uid 1000, effective/filesystem uid 2000, non-root.
    let mut mixed = root();
    mixed.setresuid(1000, 2000, 2000).unwrap();
    assert_eq!(mixed.uid, 1000);
    assert_eq!(mixed.euid, 2000);
    assert_eq!(mixed.fsuid, 2000);
    let mut h = setup_with(fs.clone(), mixed);
    assert_eq!(h.faccess("/f_real", R_OK), 0);
    assert_eq!(h.faccess("/f_eff", R_OK), neg(Errno::Acces));
    assert_eq!(h.faccess2("/f_eff", R_OK, AT_EACCESS), 0);
    assert_eq!(h.faccess2("/f_real", R_OK, AT_EACCESS), neg(Errno::Acces));
    assert_eq!(h.faccess("/dir_real/file", R_OK), 0);
    assert_eq!(
        h.faccess2("/dir_real/file", R_OK, AT_EACCESS),
        neg(Errno::Acces)
    );
    assert_eq!(h.faccess2("/dir_eff/file", R_OK, AT_EACCESS), 0);
    assert_eq!(h.faccess("/dir_eff/file", R_OK), neg(Errno::Acces));
    assert_eq!(h.faccess("/dir_eff/file", 0), neg(Errno::Acces));
    assert_eq!(h.faccess2("/dir_eff/file", 0, AT_EACCESS), 0);
    assert_eq!(h.faccess("/missing", 0), neg(Errno::NoEnt));
    assert_eq!(h.faccess("/f_eff", 8), neg(Errno::Inval));
    let p = h.cstr("/f_eff");
    assert_eq!(
        h.sys(Sysno::Faccessat2, [AT_FDCWD as u64, p, R_OK, 0x8000, 0, 0]),
        neg(Errno::Inval)
    );

    // AT_EMPTY_PATH checks the descriptor and rejects empty paths without it.
    let mut root_h = setup_with(fs.clone(), root());
    assert_eq!(root_h.open("/f_eff", O_RDONLY), 3);
    let empty = root_h.cstr("");
    assert_eq!(
        root_h.sys(Sysno::Faccessat2, [3, empty, R_OK, AT_EMPTY_PATH, 0, 0]),
        0
    );
    assert_eq!(
        root_h.sys(Sysno::Faccessat2, [3, empty, R_OK, 0, 0, 0]),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        root_h.sys(
            Sysno::Faccessat2,
            [AT_FDCWD as u64, empty, 0, AT_EMPTY_PATH, 0, 0]
        ),
        0
    );
    assert_eq!(
        root_h.sys(Sysno::Faccessat2, [99, empty, R_OK, AT_EMPTY_PATH, 0, 0]),
        neg(Errno::BadF)
    );

    // Helper shape checks for stat and faccessat2 on symlinks.
    assert_eq!(root_h.faccess("/exec_none", X_OK), neg(Errno::Acces));
    assert_eq!(
        root_h.faccess2("/exec_none", X_OK, AT_EACCESS),
        neg(Errno::Acces)
    );
    assert_eq!(root_h.faccess("/exec_other", X_OK), 0);
    assert_eq!(root_h.faccess2("/exec_other", X_OK, AT_EACCESS), 0);
    let mut sym_fs = fs.clone();
    sym_fs.add_symlink("/eff-link", "f_eff").unwrap();
    let mut sym_h = setup_with(sym_fs, root());
    assert_eq!(sym_h.faccess2("/eff-link", R_OK, AT_SYMLINK_NOFOLLOW), 0);
    assert_eq!(sym_h.faccess("/eff-link", R_OK), 0);
    let _ = sym_h.stat("/eff-link", AT_SYMLINK_NOFOLLOW);
}

#[test]
fn dac_write_truncate_clears_bits_and_open_fd_semantics() {
    let mut fs = MemFs::new();
    fs.add_file_with_meta("/w", b"data", meta(0o6755, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/w2", b"data", meta(0o4644, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/w3", b"data", meta(0o2644, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/w4", b"data", meta(0o2666, 2000, 3000))
        .unwrap();
    fs.add_file_with_meta("/trunc", b"data", meta(0o6755, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/truncro", b"data", meta(0o666, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/ftr", b"data", meta(0o6755, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/sf", b"data", meta(0o6755, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/src", b"a", meta(0o644, 0, 0))
        .unwrap();
    fs.add_file_with_meta("/ro", b"data", meta(0o444, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/fdw", b"data", meta(0o666, 1000, 1000))
        .unwrap();
    fs.add_file_with_meta("/rootw", b"data", meta(0o6755, 0, 0))
        .unwrap();

    let mut h = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    let fd = h.open("/w", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(h.write_fd(fd, b"x"), 1);
    assert_eq!(h.mode("/w"), 0o755);

    let fd = h.open("/w2", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(h.write_fd(fd, b"y"), 1);
    assert_eq!(h.mode("/w2"), 0o644);

    let fd = h.open("/w3", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(h.write_fd(fd, b"z"), 1);
    assert_eq!(h.mode("/w3"), 0o2644);
    // A non-member writer also loses non-executable mandatory SGID.
    let fd = h.open("/w4", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(h.write_fd(fd, b"w"), 1);
    assert_eq!(h.mode("/w4"), 0o666);

    let fd = h.open("/trunc", O_WRONLY | O_TRUNC);
    assert!(fd >= 3);
    assert_eq!(h.mode("/trunc"), 0o755);

    let fd = h.open("/ftr", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(h.mode("/ftr"), 0o6755);
    assert_eq!(h.sys(Sysno::Ftruncate, [fd as u64, 1, 0, 0, 0, 0]), 0);
    assert_eq!(h.mode("/ftr"), 0o755);

    // sendfile writes clear privilege bits for non-root writers.
    let src = h.open("/src", O_RDONLY);
    let sf = h.open("/sf", O_WRONLY);
    assert!(src >= 3 && sf >= 3);
    assert_eq!(
        h.sys(Sysno::Sendfile, [sf as u64, src as u64, 0, 1, 0, 0]),
        1
    );
    assert_eq!(h.mode("/sf"), 0o755);

    // Linux checks write permission for O_TRUNC even with O_RDONLY access.
    let tr = h.open("/truncro", O_RDONLY | O_TRUNC);
    assert!(tr >= 3);
    assert_eq!(h.k.fs().file_len("/truncro"), Some(0));
    assert_eq!(h.read_fd(tr, 4), 0);

    // Read-only file cannot be opened for write or truncated.
    assert_eq!(neg(Errno::Acces), h.open("/ro", O_WRONLY));
    assert_eq!(neg(Errno::Acces), h.open("/ro", O_RDONLY | O_TRUNC));
    let ro = h.open("/ro", O_RDONLY);
    assert!(ro >= 3);
    assert_eq!(h.read_fd(ro, 4), 4);

    // Existing fd I/O is path-based and not rechecked after chmod.
    let fdw = h.open("/fdw", O_WRONLY);
    assert!(fdw >= 3);
    assert_eq!(h.chmod("/fdw", 0o000), 0);
    assert_eq!(h.write_fd(fdw, b"ok"), 2);
    assert_eq!(h.k.fs().read_at("/fdw", 0, 2), Some(&b"ok"[..]));
    assert_eq!(neg(Errno::Acces), h.open("/fdw", O_RDONLY));

    // Group members retain a non-executable mandatory SGID on write.
    let mut member = setup_with(fs.clone(), user(1000, 1000, vec![3000]));
    let fd = member.open("/w4", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(member.write_fd(fd, b"m"), 1);
    assert_eq!(member.mode("/w4"), 0o2666);

    // Root write retains suid/sgid bits.
    let mut root_h = setup_with(fs, root());
    let fd = root_h.open("/rootw", O_WRONLY);
    assert!(fd >= 3);
    assert_eq!(root_h.write_fd(fd, b"r"), 1);
    assert_eq!(root_h.mode("/rootw"), 0o6755);
    let src = root_h.open("/src", O_RDONLY);
    let sf = root_h.open("/sf", O_WRONLY);
    assert!(src >= 3 && sf >= 3);
    assert_eq!(
        root_h.sys(Sysno::Sendfile, [sf as u64, src as u64, 0, 1, 0, 0]),
        1
    );
    assert_eq!(root_h.mode("/sf"), 0o6755);
    let w4 = root_h.open("/w4", O_WRONLY);
    assert!(w4 >= 3);
    assert_eq!(root_h.write_fd(w4, b"r"), 1);
    assert_eq!(root_h.mode("/w4"), 0o2666);
}

#[test]
fn dac_chdir_fchdir_search_and_directory_open_rules() {
    let mut fs = MemFs::new();
    fs.add_dir_with_meta("/dx", meta(0o111, 0, 0)).unwrap();
    fs.add_file_with_meta("/dx/inside", b"x", meta(0o644, 0, 0))
        .unwrap();
    fs.add_dir_with_meta("/dr", meta(0o444, 0, 0)).unwrap();
    fs.add_file_with_meta("/dr/inside", b"x", meta(0o644, 0, 0))
        .unwrap();

    let mut h = setup_with(fs.clone(), user(1000, 1000, Vec::new()));
    let dr_fd = h.open("/dr", O_RDONLY);
    assert!(dr_fd >= 3);
    assert_eq!(
        h.sys(Sysno::Fchdir, [dr_fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::Acces)
    );
    assert_eq!(h.open("/dx", O_RDONLY), neg(Errno::Acces));
    let dx = h.cstr("/dx");
    assert_eq!(h.sys(Sysno::Chdir, [dx, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.open("inside", O_RDONLY), 4);
    let dotdot = h.cstr("..");
    assert_eq!(h.sys(Sysno::Chdir, [dotdot, 0, 0, 0, 0, 0]), 0);
    let dr = h.cstr("/dr");
    assert_eq!(h.sys(Sysno::Chdir, [dr, 0, 0, 0, 0, 0]), neg(Errno::Acces));
    let file = h.cstr("/dx/inside");
    assert_eq!(
        h.sys(Sysno::Chdir, [file, 0, 0, 0, 0, 0]),
        neg(Errno::NotDir)
    );
    let missing = h.cstr("/missing");
    assert_eq!(
        h.sys(Sysno::Chdir, [missing, 0, 0, 0, 0, 0]),
        neg(Errno::NoEnt)
    );
    assert_eq!(h.stat("/dr", 0), 0);
    assert_eq!(h.stat("/dr/inside", 0), neg(Errno::Acces));
    assert_eq!(h.stat("/dx/inside", 0), 0);

    // Root can open/search both directories and fchdir.
    let mut root_h = setup_with(fs, root());
    let dx_fd = root_h.open("/dx", O_RDONLY);
    assert!(dx_fd >= 3);
    assert_eq!(root_h.sys(Sysno::Fchdir, [dx_fd as u64, 0, 0, 0, 0, 0]), 0);
    assert!(root_h.open("inside", O_RDONLY) >= 3);
}

#[test]
fn dac_signals_require_matching_credentials_or_root() {
    let mut h = setup_with(MemFs::new(), root());
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 3);
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 4);
    assert_eq!(h.call(2, Sysno::Setresuid, [1000, 1000, 1000, 0, 0, 0]), 0);
    assert_eq!(h.call(3, Sysno::Setresuid, [2000, 2000, 2000, 0, 0, 0]), 0);
    assert_eq!(h.call(4, Sysno::Setresuid, [2000, 2000, 1000, 0, 0, 0]), 0);

    // Root may signal any process; nonexistent targets and invalid signals keep
    // their Linux error ordering.
    assert_eq!(h.call(1, Sysno::Kill, [2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [3, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Tkill, [3, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Tgkill, [3, 3, 0, 0, 0, 0]), 0);
    assert_eq!(
        h.call(1, Sysno::Kill, [99, 0, 0, 0, 0, 0]),
        neg(Errno::Srch)
    );
    assert_eq!(
        h.call(1, Sysno::Tkill, [99, 0, 0, 0, 0, 0]),
        neg(Errno::Srch)
    );
    assert_eq!(
        h.call(1, Sysno::Tgkill, [3, 2, 0, 0, 0, 0]),
        neg(Errno::Srch)
    );
    assert_eq!(
        h.call(1, Sysno::Kill, [3, 65, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call(1, Sysno::Tkill, [3, 65, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call(1, Sysno::Tgkill, [3, 3, 65, 0, 0, 0]),
        neg(Errno::Inval)
    );

    // Parent drops to uid 1000.
    assert_eq!(h.call(1, Sysno::Setresuid, [1000, 1000, 1000, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Tkill, [2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Tgkill, [2, 2, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [3, 0, 0, 0, 0, 0]), neg(Errno::Perm));
    assert_eq!(
        h.call(1, Sysno::Tkill, [3, 0, 0, 0, 0, 0]),
        neg(Errno::Perm)
    );
    assert_eq!(
        h.call(1, Sysno::Tgkill, [3, 3, 0, 0, 0, 0]),
        neg(Errno::Perm)
    );
    // Matching the target's saved uid is sufficient.
    assert_eq!(h.call(1, Sysno::Kill, [4, 0, 0, 0, 0, 0]), 0);
    // SIGCONT is allowed within the same session, then denied after setsid.
    assert_eq!(h.call(1, Sysno::Kill, [3, 18, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(3, Sysno::Setsid, [0; 6]), 3);
    assert_eq!(
        h.call(1, Sysno::Kill, [3, 18, 0, 0, 0, 0]),
        neg(Errno::Perm)
    );
    assert_eq!(h.call(1, Sysno::Kill, [3, 0, 0, 0, 0, 0]), neg(Errno::Perm));
    // kill(0) succeeds if at least one target in the group is permitted.
    assert_eq!(h.call(1, Sysno::Kill, [0, 0, 0, 0, 0, 0]), 0);
}

#[test]
fn dac_kill_allows_matching_zombies_and_retains_exit_credentials() {
    let mut h = setup_with(MemFs::new(), root());
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 3);
    assert_eq!(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 4);
    assert_eq!(h.call(2, Sysno::Setresuid, [1000, 1000, 1000, 0, 0, 0]), 0);
    assert_eq!(h.call(3, Sysno::Setresuid, [2000, 2000, 2000, 0, 0, 0]), 0);
    assert_eq!(h.call(4, Sysno::Setresuid, [2000, 2000, 1000, 0, 0, 0]), 0);
    assert_eq!(h.call(2, Sysno::Exit, [0, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(3, Sysno::Exit, [0, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(4, Sysno::Exit, [0, 0, 0, 0, 0, 0]), 0);
    assert!(h.k.thread_credentials(2).is_none());
    assert!(h.k.process(2).unwrap().is_zombie());

    // Root can signal zombies and groups containing them.
    assert_eq!(h.call(1, Sysno::Kill, [2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [2, 15, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [3, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [4, 0, 0, 0, 0, 0]), 0);

    // Non-root signal permission checks use the retained leader credentials.
    assert_eq!(h.call(1, Sysno::Setresuid, [1000, 1000, 1000, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [2, 15, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [3, 0, 0, 0, 0, 0]), neg(Errno::Perm));
    // Zombie 4 has saved uid 1000, matching the sender's real/effective uid.
    assert_eq!(h.call(1, Sysno::Kill, [4, 0, 0, 0, 0, 0]), 0);
    // Process-group/any-process broadcasts filter mixed-uid zombie targets.
    assert_eq!(h.call(1, Sysno::Kill, [0, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.call(1, Sysno::Kill, [(-1i64) as u64, 0, 0, 0, 0, 0]), 0);
}
