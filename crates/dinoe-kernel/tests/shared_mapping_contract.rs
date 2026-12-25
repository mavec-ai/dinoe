use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_RDONLY, O_RDWR, O_WRONLY};
use dinoe_abi::mman::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MAP_SHARED_VALIDATE, MS_ASYNC,
    MS_INVALIDATE, MS_SYNC,
};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::{AT_FDCWD, PAGE_SIZE};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::vfs::{MemFs, NodeMeta};
use dinoe_kernel::{Kernel, Limits, MMAP_BASE};
use dinoe_mem::{GuestMemory, Prot, SharedBacking};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const OUT: u64 = DATA + 0x4000;
const HEAP: u64 = 0x4_0000;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup() -> H {
    setup_fs(
        MemFs::with_default_devices(),
        Credentials::new(1000, 1000, Vec::new()),
    )
}

fn setup_fs(mut fs: MemFs, creds: Credentials) -> H {
    fs.add_file("/data", b"0123456789").unwrap();
    fs.add_file("/suid", b"abcdefgh").unwrap();
    let mut suid_meta = NodeMeta::file_default();
    suid_meta.mode = 0o4755;
    fs.set_meta("/suid", suid_meta).unwrap();
    let mut mem = GuestMemory::new();
    mem.map(DATA, 16 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new_with_credentials(fs, Vec::new(), HEAP, Limits::default(), 7, creds),
        cpu: CpuState::new(CODE, OUT + 0x3000),
        mem,
        next: 0,
    }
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
    fn lseek(&mut self, fd: i64, off: i64, whence: u64) -> i64 {
        self.sys(Sysno::Lseek, [fd as u64, off as u64, whence, 0, 0, 0])
    }
    fn ftruncate(&mut self, fd: i64, len: u64) -> i64 {
        self.sys(Sysno::Ftruncate, [fd as u64, len, 0, 0, 0, 0])
    }
    fn msync(&mut self, addr: u64, len: u64, flags: u32) -> i64 {
        self.sys(Sysno::Msync, [addr, len, u64::from(flags), 0, 0, 0])
    }
    fn mmap(&mut self, addr: u64, len: u64, prot: u32, flags: u32, fd: i64, off: u64) -> i64 {
        self.sys(
            Sysno::Mmap,
            [addr, len, u64::from(prot), u64::from(flags), fd as u64, off],
        )
    }
    fn unlink(&mut self, path: &str) -> i64 {
        let p = self.cstr(path);
        self.sys(Sysno::Unlinkat, [AT_FDCWD as u64, p, 0, 0, 0, 0])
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
}

fn page(n: usize) -> u64 {
    MMAP_BASE + n as u64 * PAGE_SIZE as u64
}

#[test]
fn shared_file_mmap_requires_proper_fd_access_and_validates_flags() {
    let mut h = setup();
    let rw = h.open("/data", O_RDWR);
    let ro = h.open("/data", O_RDONLY);
    let wo = h.open("/data", O_WRONLY);
    assert!(rw >= 3 && ro >= 3 && wo >= 3);

    // Shared writable mapping requires a writable fd; all file mappings
    // require read access.
    assert_eq!(
        h.mmap(0, 4096, 3, MAP_SHARED as u32, ro, 0),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.mmap(0, 4096, 1, MAP_SHARED as u32, wo, 0),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.mmap(0, 4096, 0, MAP_SHARED as u32, wo, 0),
        neg(Errno::Acces)
    );
    // Private writable mapping on O_RDONLY still succeeds.
    let private = h.mmap(0, 4096, 3, MAP_PRIVATE as u32, ro, 0);
    assert_eq!(private, MMAP_BASE as i64);
    assert_eq!(h.mem.shared_page_count(), 0);
    assert!(!h.k.process(1).unwrap().vm_regions.last().unwrap().shared);
    h.sys(Sysno::Munmap, [MMAP_BASE, 4096, 0, 0, 0, 0]);

    // Shared read-only on O_RDONLY succeeds; MAP_SHARED_VALIDATE acts shared
    // for files but rejects anonymous mappings.
    let shared_ro = h.mmap(0, 4096, 1, MAP_SHARED as u32, ro, 0);
    assert_eq!(shared_ro, MMAP_BASE as i64);
    let shared_validate = h.mmap(0, 4096, 1, MAP_SHARED_VALIDATE as u32, rw, 0);
    assert_eq!(shared_validate, page(1) as i64);
    assert_eq!(
        h.mmap(
            0,
            4096,
            1,
            (MAP_SHARED_VALIDATE | MAP_ANONYMOUS) as u32,
            u64::MAX as i64,
            0
        ),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.mmap(0, 4096, 1, MAP_SHARED as u32, -1, 0),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.mmap(0, 4096, 1, (MAP_SHARED | MAP_ANONYMOUS) as u32, -1, 1),
        neg(Errno::Inval)
    );
    assert_eq!(h.mmap(0, 0, 1, MAP_SHARED as u32, rw, 0), neg(Errno::Inval));
    // Shared anon ignores even a bad fd when offset is aligned.
    let anon = h.mmap(0, 4096, 3, (MAP_SHARED | MAP_ANONYMOUS) as u32, 999, 0);
    assert_eq!(anon, page(2) as i64);
    assert_eq!(
        h.mem.shared_page_at(anon as u64).unwrap().backing,
        SharedBacking::Anonymous { id: 1 }
    );
    assert_eq!(h.k.next_anon_shared_id(), 2);
    assert_eq!(h.mmap(0, 4096, 1, 0, -1, 0), neg(Errno::Inval));
    // Private anon offset is checked too.
    assert_eq!(
        h.mmap(0, 4096, 1, (MAP_PRIVATE | MAP_ANONYMOUS) as u32, -1, 1),
        neg(Errno::Inval)
    );
    // Private anon with traversal flags remains accepted.
    h.close(rw);
    h.close(ro);
    h.close(wo);
}

#[test]
fn shared_file_pages_load_writeback_and_propagate_to_aliases() {
    let mut h = setup();
    let fd = h.open("/data", O_RDWR);
    let a = h.mmap(0, 2 * 4096, 3, MAP_SHARED as u32, fd, 0);
    assert_eq!(a, page(0) as i64);
    assert_eq!(h.mem.read(page(0), 10).unwrap(), b"0123456789");
    assert_eq!(h.mem.read(page(0) + 10, 4).unwrap(), [0, 0, 0, 0]);
    let inode = h.k.fs().node_info("/data").unwrap().ino;
    let meta = h.mem.shared_page_at(page(0)).unwrap();
    assert_eq!(
        meta.backing,
        SharedBacking::File {
            inode,
            detached: false
        }
    );
    assert_eq!(meta.offset, 0);
    assert_eq!(h.mem.shared_page_at(page(1)).unwrap().offset, 4096);
    let region = h.k.process(1).unwrap().vm_regions.last().unwrap().clone();
    assert!(region.shared);
    assert_eq!(region.name, "/data");
    assert_eq!(region.offset, 0);

    // Second shared alias before writes.
    let b = h.mmap(0, 4096, 3, MAP_SHARED as u32, fd, 0);
    assert_eq!(b, page(2) as i64);
    assert_eq!(h.mem.shared_page_count(), 3);
    h.mem.write(page(0), b"AB").unwrap();
    assert_eq!(h.mem.dirty_shared_page_count(), 1);
    // Linux mapping writes are immediately visible to file reads/page cache;
    // the kernel msync path flushes dirty pages and refreshes same-memory aliases.
    assert_eq!(h.msync(page(0), 4096, MS_SYNC), 0);
    assert_eq!(h.mem.dirty_shared_page_count(), 0);
    assert_eq!(h.mem.read(page(0), 2).unwrap(), b"AB");
    assert_eq!(h.mem.read(page(2), 2).unwrap(), b"AB");
    assert_eq!(h.k.fs().read_at("/data", 0, 10), Some(&b"AB23456789"[..]));
    assert_eq!(h.read_file("/data").unwrap(), b"AB23456789");

    // File writes are read through by shared mappings in core reconciliation;
    // the kernel read helper refreshes a page from current inode bytes.
    h.lseek(fd, 0, 0);
    assert_eq!(h.write_fd(fd, b"WXYZ"), 4);
    let refreshed = h.k.shared_file_page_read(inode, 0).unwrap();
    let backing = SharedBacking::File {
        inode,
        detached: false,
    };
    h.mem
        .refresh_shared_page(page(0), &refreshed, backing)
        .unwrap();
    assert_eq!(h.mem.read(page(0), 10).unwrap(), b"WXYZ456789");

    // Mapping writes beyond EOF never extend the file and are clamped to the
    // current length.
    h.mem.write(page(0) + 8, b"ZZZZ").unwrap();
    assert_eq!(h.msync(page(0), 4096, MS_ASYNC), 0);
    assert_eq!(h.k.fs().read_at("/data", 0, 100), Some(&b"WXYZ4567ZZ"[..]));
    assert_eq!(h.k.process(1).unwrap().vm_regions.len(), 2);
    assert_eq!(h.k.fs().read_at("/data", 10, 4), Some(&b""[..]));
    let full_page = vec![b'Q'; PAGE_SIZE];
    assert!(h.k.shared_file_page_write(inode, 0, &full_page, Some(1)));
    assert_eq!(h.k.fs().node_info("/data").unwrap().size, 10);
    assert_eq!(h.k.fs().read_at("/data", 0, 100), Some(&b"QQQQQQQQQQ"[..]));
    assert!(h.k.shared_file_page_write(inode, PAGE_SIZE as u64, b"X", Some(1)));
    assert_eq!(h.k.fs().node_info("/data").unwrap().size, 10);
    assert_eq!(h.k.fs().read_at("/data", 0, 100), Some(&b"QQQQQQQQQQ"[..]));
    // /proc/self/maps distinguishes shared (`s`) and private (`p`) VMAs.
    let priv_anon = h.mmap(0, 4096, 3, (MAP_PRIVATE | MAP_ANONYMOUS) as u32, -1, 0);
    assert!(priv_anon > 0);
    let maps = String::from_utf8_lossy(&h.read_file("/proc/self/maps").unwrap()).into_owned();
    assert!(maps.contains("rw-s"), "{maps}");
    assert!(maps.contains("rw-p"), "{maps}");
    h.close(fd);
}

#[test]
fn shared_anonymous_zero_and_device_rules() {
    let mut h = setup();
    let z = h.open("/dev/zero", O_RDWR);
    let null = h.open("/dev/null", O_RDWR);
    assert!(z >= 3 && null >= 3);
    let anon1 = h.mmap(0, 8192, 3, (MAP_SHARED | MAP_ANONYMOUS) as u32, -1, 0);
    let anon2 = h.mmap(0, 4096, 1, (MAP_SHARED | MAP_ANONYMOUS) as u32, -1, 0);
    assert_eq!(anon1, page(0) as i64);
    assert_eq!(anon2, page(2) as i64);
    assert!(matches!(
        h.mem.shared_page_at(anon1 as u64).unwrap().backing,
        SharedBacking::Anonymous { id: 1 }
    ));
    assert!(matches!(
        h.mem.shared_page_at(anon2 as u64).unwrap().backing,
        SharedBacking::Anonymous { id: 2 }
    ));
    assert_eq!(h.k.next_anon_shared_id(), 3);
    // Anonymous shared is writable only through its mapping; fresh contents
    // are zero and writes mark pages dirty.
    assert_eq!(h.mem.read(anon1 as u64, 8).unwrap(), [0u8; 8]);
    h.mem.write(anon1 as u64 + 4095, b"Z").unwrap();
    assert_eq!(h.mem.dirty_shared_page_count(), 1);
    assert_eq!(h.msync(anon1 as u64, 8192, MS_SYNC), 0);

    // /dev/zero shared maps an anonymous shared object; other devices reject.
    let zero = h.mmap(0, 4096, 3, MAP_SHARED as u32, z, 0);
    assert_eq!(zero, page(3) as i64);
    assert!(matches!(
        h.mem.shared_page_at(zero as u64).unwrap().backing,
        SharedBacking::Anonymous { id: 3 }
    ));
    assert_eq!(
        h.mmap(0, 4096, 3, MAP_SHARED as u32, null, 0),
        neg(Errno::NoDev)
    );
    // Private /dev/zero remains a private mapping without shared metadata.
    let zpriv = h.mmap(0, 4096, 3, MAP_PRIVATE as u32, z, 0);
    assert_eq!(zpriv, page(4) as i64);
    assert!(h.mem.shared_page_at(zpriv as u64).is_none());
    h.close(z);
    h.close(null);
}

#[test]
fn msync_validation_matches_vma_and_flag_rules() {
    let mut h = setup();
    let fd = h.open("/data", O_RDWR);
    let shared = h.mmap(0, 8192, 3, MAP_SHARED as u32, fd, 0);
    assert_eq!(shared, page(0) as i64);
    let private = h.mmap(0, 4096, 3, MAP_PRIVATE as u32, fd, 0);
    assert_eq!(private, page(2) as i64);
    let anon = h.mmap(0, 4096, 3, (MAP_SHARED | MAP_ANONYMOUS) as u32, -1, 0);
    assert_eq!(anon, page(3) as i64);
    let prot_none = h.mmap(0, 4096, 0, MAP_SHARED as u32, fd, 0);
    assert_eq!(prot_none, page(4) as i64);

    assert_eq!(h.msync(page(0) + 1, 4096, MS_SYNC), neg(Errno::Inval));
    assert_eq!(h.msync(page(0) + 1, 0, MS_SYNC), neg(Errno::Inval));
    assert_eq!(h.msync(0, 0, MS_SYNC), 0);
    assert_eq!(h.msync(page(0), 4096, 0), 0);
    assert_eq!(h.msync(page(0), 4096, MS_ASYNC), 0);
    assert_eq!(h.msync(page(0), 4096, MS_INVALIDATE), 0);
    assert_eq!(h.msync(page(0), 4096, MS_SYNC | MS_INVALIDATE), 0);
    assert_eq!(h.msync(page(0), 4096, MS_ASYNC | MS_INVALIDATE), 0);
    assert_eq!(
        h.msync(page(0), 4096, MS_SYNC | MS_ASYNC),
        neg(Errno::Inval)
    );
    assert_eq!(h.msync(page(0), 4096, 8), neg(Errno::Inval));
    assert_eq!(h.msync(page(0), 4096, 0xffff), neg(Errno::Inval));
    assert_eq!(h.msync(page(2), 4096, MS_SYNC), 0);
    assert_eq!(h.msync(page(3), 4096, MS_SYNC), 0);
    assert_eq!(h.msync(page(4), 4096, MS_SYNC), 0);
    assert_eq!(h.msync(0, 4096, MS_SYNC), neg(Errno::NoMem));
    assert_eq!(h.msync(page(0), u64::MAX, MS_SYNC), neg(Errno::NoMem));
    // Starting mapped and extending past the last VMA is accepted.
    assert_eq!(h.msync(page(0), 6 * 4096, MS_SYNC), 0);

    // A gap before a later VMA returns ENOMEM; a mapped prefix without later
    // VMA returns 0.
    let p0 = h.mmap(0, 4096, 1, (MAP_PRIVATE | MAP_ANONYMOUS) as u32, -1, 0);
    let p1 = h.mmap(0, 4096, 1, (MAP_PRIVATE | MAP_ANONYMOUS) as u32, -1, 0);
    let p2 = h.mmap(0, 4096, 1, (MAP_PRIVATE | MAP_ANONYMOUS) as u32, -1, 0);
    assert_eq!(
        (p0, p1, p2),
        (page(5) as i64, page(6) as i64, page(7) as i64)
    );
    assert_eq!(h.sys(Sysno::Munmap, [p1 as u64, 4096, 0, 0, 0, 0]), 0);
    assert_eq!(h.msync(p0 as u64, 3 * 4096, MS_SYNC), neg(Errno::NoMem));
    assert_eq!(h.sys(Sysno::Munmap, [p2 as u64, 4096, 0, 0, 0, 0]), 0);
    assert_eq!(h.msync(p0 as u64, 3 * 4096, MS_SYNC), 0);

    // MAP_FIXED offset overflow fails before destroying the old mapping.
    h.mem.write(page(0), b"FIX").unwrap();
    let before_overflow = h.k.process(1).unwrap().vm_regions.clone();
    let overflow = h.mmap(
        page(0),
        4096,
        3,
        (MAP_SHARED | MAP_FIXED) as u32,
        fd,
        0xffff_ffff_ffff_f000,
    );
    assert_eq!(overflow, neg(Errno::Overflow));
    assert_eq!(h.k.process(1).unwrap().vm_regions, before_overflow);
    assert!(h.mem.shared_page_at(page(0)).is_some());
    assert_eq!(h.mem.dirty_shared_page_count(), 1);
    assert_eq!(h.k.fs().read_at("/data", 0, 10), Some(&b"0123456789"[..]));

    // MAP_FIXED replacement with a shared mapping flushes old dirty pages.
    let fixed = h.mmap(page(0), 4096, 3, (MAP_SHARED | MAP_FIXED) as u32, fd, 0);
    assert_eq!(fixed, page(0) as i64);
    assert_eq!(h.k.fs().read_at("/data", 0, 10), Some(&b"FIX3456789"[..]));

    // MAP_FIXED with a private mapping over a dirty shared mapping flushes the
    // old shared page before replacing it.
    h.mem.write(page(0), b"PRIV").unwrap();
    assert_eq!(h.mem.dirty_shared_page_count(), 1);
    let priv_fixed = h.mmap(
        page(0),
        4096,
        3,
        (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) as u32,
        -1,
        0,
    );
    assert_eq!(priv_fixed, page(0) as i64);
    assert_eq!(h.mem.shared_page_at(page(0)), None);
    assert_eq!(h.k.fs().read_at("/data", 0, 10), Some(&b"PRIV456789"[..]));
    let before_private_overflow = h.k.process(1).unwrap().vm_regions.clone();
    let private_overflow = h.mmap(
        page(0),
        4096,
        3,
        (MAP_PRIVATE | MAP_FIXED) as u32,
        fd,
        0xffff_ffff_ffff_f000,
    );
    assert_eq!(private_overflow, neg(Errno::Overflow));
    assert_eq!(h.k.process(1).unwrap().vm_regions, before_private_overflow);
    assert_eq!(h.mem.shared_page_at(page(0)), None);
    h.close(fd);
}

#[test]
fn shared_file_truncate_rename_unlink_generation_and_privileged_bits() {
    let mut h = setup();
    let fd = h.open("/data", O_RDWR);
    let inode = h.k.fs().node_info("/data").unwrap().ino;
    let shared = h.mmap(0, 4096, 3, MAP_SHARED as u32, fd, 0);
    assert_eq!(shared, page(0) as i64);

    let gen0 = h.k.fs_generation();
    assert_eq!(h.ftruncate(fd, 4), 0);
    assert!(h.k.fs_generation() > gen0);
    assert_eq!(h.k.fs().read_inode_at(inode, 0, 100).unwrap(), b"0123");
    let page_after = h.k.shared_file_page_read(inode, 0).unwrap();
    assert_eq!(&page_after[..6], b"0123\0\0");
    assert!(h.k.shared_file_page_write(inode, 0, b"ZZZZZZ", Some(1)));
    assert_eq!(h.k.fs().read_inode_at(inode, 0, 100).unwrap(), b"ZZZZ");

    // Hard links and rename keep the inode id; write-back follows the inode.
    assert_eq!(h.link("/data", "/alias"), 0);
    assert_eq!(h.rename("/data", "/renamed"), 0);
    assert_eq!(h.k.fs().node_info("/renamed").unwrap().ino, inode);
    assert_eq!(h.k.fs().node_info("/alias").unwrap().ino, inode);
    let gen_before_rename = h.k.fs_generation();
    assert_eq!(h.rename("/alias", "/alias2"), 0);
    assert!(h.k.fs_generation() > gen_before_rename);
    assert!(h.k.shared_file_page_write(inode, 0, b"ABCD", Some(1)));
    assert_eq!(h.k.fs().read_inode_at(inode, 0, 100).unwrap(), b"ABCD");

    // Remove all links: attached reads/writes report detached, and core
    // reconciliation will mark pages detached.
    assert_eq!(h.unlink("/renamed"), 0);
    assert_eq!(h.unlink("/alias2"), 0);
    assert!(h.k.fs().inode_info(inode).is_none());
    assert_eq!(h.k.shared_file_page_read(inode, 0), None);
    assert!(!h.k.shared_file_page_write(inode, 0, b"x", Some(1)));
    assert!(h.k.fs_generation() > gen0);

    // Privilege bits are cleared by shared writeback using writer credentials.
    let suid = h.open("/suid", O_RDWR);
    let s_inode = h.k.fs().node_info("/suid").unwrap().ino;
    assert_eq!(h.k.fs().metadata("/suid").unwrap().mode, 0o4755);
    let s_shared = h.mmap(0, 4096, 3, MAP_SHARED as u32, suid, 0);
    assert!(s_shared >= 0);
    assert!(h.k.shared_file_page_write(s_inode, 0, b"Z", Some(1)));
    assert_eq!(h.k.fs().metadata("/suid").unwrap().mode, 0o755);
    h.close(fd);
    h.close(suid);
    // Verify all pages/data still validate at memory level.
    h.mem.validate().unwrap();
}

#[test]
fn shared_file_mprotect_cannot_add_write_without_writable_fd() {
    // Read-only descriptor mapping is readable shared memory, but mprotect
    // must not add PROT_WRITE (VM_MAYWRITE false). The rejected syscall must
    // leave pages read-only and the file unchanged.
    let mut h = setup();
    let ro = h.open("/data", O_RDONLY);
    let a = h.mmap(0, 4096, 1, MAP_SHARED as u32, ro, 0);
    assert_eq!(a, page(0) as i64);
    assert_eq!(
        h.sys(Sysno::Mprotect, [a as u64, 4096, 3, 0, 0, 0]),
        neg(Errno::Acces)
    );
    assert!(h.mem.write(page(0), b"X").is_err());
    assert_eq!(h.k.fs().read_at("/data", 0, 10), Some(&b"0123456789"[..]));
    assert_eq!(
        h.k.process(1).unwrap().vm_regions.last().unwrap().prot,
        Prot::READ
    );
    // Splitting/coalescing regions preserves the VM_MAYWRITE restriction.
    assert_eq!(h.sys(Sysno::Mprotect, [a as u64, 4096, 1, 0, 0, 0]), 0);
    assert_eq!(
        h.sys(Sysno::Mprotect, [a as u64, 4096, 3, 0, 0, 0]),
        neg(Errno::Acces)
    );
    h.close(ro);

    // A writable descriptor mapped PROT_READ may still be upgraded to write,
    // and the resulting shared writeback updates the file.
    let mut h = setup();
    let rw = h.open("/data", O_RDWR);
    let a = h.mmap(0, 4096, 1, MAP_SHARED as u32, rw, 0);
    assert_eq!(a, page(0) as i64);
    assert_eq!(h.sys(Sysno::Mprotect, [a as u64, 4096, 3, 0, 0, 0]), 0);
    h.mem.write(page(0), b"XY").unwrap();
    assert_eq!(h.msync(page(0), 4096, MS_SYNC), 0);
    assert_eq!(h.k.fs().read_at("/data", 0, 10), Some(&b"XY23456789"[..]));
    h.close(rw);
}
