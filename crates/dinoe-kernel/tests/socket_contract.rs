use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR};
use dinoe_abi::socket::*;
use dinoe_abi::sysno::Sysno;
use dinoe_abi::{AT_FDCWD, PAGE_SIZE};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::vfs::{FileKind, MemFs, Timestamp};
use dinoe_kernel::{Kernel, Limits, SyscallOutcome};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const OUT: u64 = DATA + 0x5000;
const LENPTR: u64 = DATA + 0x6000;
const HEAP: u64 = 0x4_0000;
const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn fs_fixture() -> MemFs {
    let mut fs = MemFs::with_default_devices();
    fs.add_dir("/run").unwrap();
    fs.set_mode("/run", 0o777, Timestamp::INITIAL).unwrap();
    fs.add_file("/etc/motd", b"m3h1\n").unwrap();
    fs
}

fn setup_limits(limits: Limits) -> H {
    H::with_fs_and_creds(fs_fixture(), limits, Credentials::default())
}

fn setup() -> H {
    setup_limits(Limits::default())
}

impl H {
    fn with_fs_and_creds(fs: MemFs, limits: Limits, creds: Credentials) -> Self {
        let mut mem = GuestMemory::new();
        mem.map(DATA, 16 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        Self {
            k: Kernel::new_with_credentials(fs, Vec::new(), HEAP, limits, 7, creds),
            cpu: CpuState::new(CODE, DATA + 0xf000),
            mem,
            next: 0,
        }
    }

    fn call(&mut self, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            self.cpu.set_reg(i, *arg);
        }
        let pages = self.mem.page_count();
        self.k
            .service_syscall(1, &mut self.cpu, &mut self.mem, pages)
    }

    fn sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        assert_eq!(self.call(nr, args), SyscallOutcome::Completed, "{nr:?}");
        self.cpu.reg(0) as i64
    }

    fn scratch(&mut self, bytes: &[u8]) -> u64 {
        let addr = SCRATCH + (self.next % 16) as u64 * 0x100;
        self.next += 1;
        self.mem.write(addr, bytes).unwrap();
        addr
    }

    fn cstr(&mut self, text: &str) -> u64 {
        let addr = self.scratch(text.as_bytes());
        self.mem.write(addr + text.len() as u64, &[0]).unwrap();
        addr
    }

    fn open(&mut self, path: &str, flags: u32) -> i64 {
        let p = self.cstr(path);
        self.sys(
            Sysno::Openat,
            [AT_FDCWD as u64, p, u64::from(flags), 0, 0, 0],
        )
    }

    fn close(&mut self, fd: i64) {
        assert_eq!(self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }

    fn socket(&mut self, typ: u32, proto: u32) -> i64 {
        self.sys(
            Sysno::Socket,
            [
                u64::from(AF_UNIX),
                u64::from(typ),
                u64::from(proto),
                0,
                0,
                0,
            ],
        )
    }

    fn socketpair(&mut self, typ: u32, proto: u32) -> Result<(i64, i64), i64> {
        let sv = DATA + 0x7000;
        self.mem.write(sv, &[0u8; 8]).unwrap();
        let r = self.sys(
            Sysno::Socketpair,
            [
                u64::from(AF_UNIX),
                u64::from(typ),
                u64::from(proto),
                sv,
                0,
                0,
            ],
        );
        if r < 0 {
            return Err(r);
        }
        let raw = self.mem.read(sv, 8).unwrap();
        Ok((
            i32::from_le_bytes(raw[0..4].try_into().unwrap()) as i64,
            i32::from_le_bytes(raw[4..8].try_into().unwrap()) as i64,
        ))
    }

    fn addr(&mut self, raw_path: &[u8], family: u16, addrlen: Option<u32>) -> (u64, u32) {
        let mut bytes = family.to_le_bytes().to_vec();
        bytes.extend_from_slice(raw_path);
        let addr = self.scratch(&bytes);
        (addr, addrlen.unwrap_or(bytes.len() as u32))
    }

    fn bind_path(&mut self, fd: i64, path: &str) -> i64 {
        let (ptr, len) = self.addr(path.as_bytes(), AF_UNIX as u16, None);
        self.sys(Sysno::Bind, [fd as u64, ptr, u64::from(len), 0, 0, 0])
    }

    fn bind_raw(&mut self, fd: i64, raw: &[u8], family: u16, addrlen: Option<u32>) -> i64 {
        let (ptr, len) = self.addr(raw, family, addrlen);
        self.sys(Sysno::Bind, [fd as u64, ptr, u64::from(len), 0, 0, 0])
    }

    fn connect_path(&mut self, fd: i64, path: &str) -> i64 {
        let (ptr, len) = self.addr(path.as_bytes(), AF_UNIX as u16, None);
        self.sys(Sysno::Connect, [fd as u64, ptr, u64::from(len), 0, 0, 0])
    }

    fn connect_raw(&mut self, fd: i64, raw: &[u8], family: u16, addrlen: Option<u32>) -> i64 {
        let (ptr, len) = self.addr(raw, family, addrlen);
        self.sys(Sysno::Connect, [fd as u64, ptr, u64::from(len), 0, 0, 0])
    }

    fn listen(&mut self, fd: i64, backlog: i32) -> i64 {
        self.sys(
            Sysno::Listen,
            [fd as u64, backlog as i64 as u64, 0, 0, 0, 0],
        )
    }

    fn accept4(&mut self, fd: i64, flags: u32) -> i64 {
        self.sys(Sysno::Accept4, [fd as u64, 0, 0, u64::from(flags), 0, 0])
    }

    fn getname(
        &mut self,
        fd: i64,
        peer: bool,
        cap: u32,
        init: u32,
    ) -> Result<(Vec<u8>, u32), Errno> {
        self.mem.write(OUT, &[0u8; 160]).unwrap();
        self.mem.write(LENPTR, &init.to_le_bytes()).unwrap();
        let nr = if peer {
            Sysno::Getpeername
        } else {
            Sysno::Getsockname
        };
        let r = self.sys(nr, [fd as u64, OUT, LENPTR, 0, 0, 0]);
        if r < 0 {
            return Err(Errno::from_return_value(r).unwrap());
        }
        let out_len = u32::from_le_bytes(self.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
        let raw = self
            .mem
            .read(OUT, out_len.min(cap) as usize)
            .unwrap()
            .to_vec();
        Ok((raw, out_len))
    }

    fn path_len(path: &str) -> u32 {
        path.len() as u32 + 3
    }

    fn fcntl(&mut self, fd: i64, cmd: u32, arg: u64) -> i64 {
        self.sys(Sysno::Fcntl, [fd as u64, u64::from(cmd), arg, 0, 0, 0])
    }
}

#[test]
fn socket_creation_validation_limits_and_socketpair_fd_flags() {
    let mut h = setup();
    let fd = h.socket(SOCK_STREAM, 0);
    assert_eq!(fd, 3);
    assert_eq!(h.fcntl(fd, 3, 0), i64::from(O_RDWR));
    assert_eq!(h.fcntl(fd, 1, 0), 0);
    h.close(fd);

    let fd = h.socket(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 1);
    assert_eq!(fd, 3, "protocol 1 is AF_UNIX==PF_UNIX and succeeds");
    assert_eq!(h.fcntl(fd, 3, 0), i64::from(O_RDWR | O_NONBLOCK));
    assert_eq!(h.fcntl(fd, 1, 0), 1);
    h.close(fd);

    assert_eq!(h.socket(SOCK_STREAM, 2), neg(Errno::ProtoNoSupport));
    assert_eq!(h.socket(SOCK_STREAM, 100), neg(Errno::ProtoNoSupport));
    assert_eq!(
        h.sys(Sysno::Socket, [2, u64::from(SOCK_STREAM), 0, 0, 0, 0]),
        neg(Errno::AddrFamilySupport),
        "AF_INET is outside M3h1"
    );
    assert_eq!(
        h.socket(3, 0),
        neg(Errno::SockTypeNoSupport),
        "SOCK_RAW rejected"
    );
    assert_eq!(h.socket(0, 0), neg(Errno::SockTypeNoSupport));
    assert_eq!(h.socket(SOCK_STREAM | 0x8000000, 0), neg(Errno::Inval));

    // Global socket bound and recovery after close.
    let mut small = setup_limits(Limits {
        max_sockets: 2,
        ..Limits::default()
    });
    let a = small.socket(SOCK_STREAM, 0);
    let b = small.socket(SOCK_DGRAM, 0);
    assert!(a >= 0 && b >= 0);
    assert_eq!(small.socket(SOCK_STREAM, 0), neg(Errno::NFile));
    small.close(a);
    let c = small.socket(SOCK_SEQPACKET, 0);
    assert!(c >= 0, "closing a socket frees a table slot");

    // socketpair flags and errors.
    let (a, b) = h
        .socketpair(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)
        .unwrap();
    assert_ne!(a, b);
    for fd in [a, b] {
        assert_eq!(h.fcntl(fd, 3, 0), i64::from(O_RDWR | O_NONBLOCK));
        assert_eq!(h.fcntl(fd, 1, 0), 1);
        h.close(fd);
    }
    let (a, b) = h.socketpair(SOCK_DGRAM, 1).unwrap();
    h.close(a);
    h.close(b);
    let (a, b) = h.socketpair(SOCK_SEQPACKET, 0).unwrap();
    h.close(a);
    h.close(b);
    let r = h.sys(
        Sysno::Socketpair,
        [2, u64::from(SOCK_STREAM), 0, DATA + 0x7000, 0, 0],
    );
    assert_eq!(r, neg(Errno::NotSup));
    let r = h.sys(
        Sysno::Socketpair,
        [
            u64::from(AF_UNIX),
            u64::from(SOCK_STREAM),
            2,
            DATA + 0x7000,
            0,
            0,
        ],
    );
    assert_eq!(r, neg(Errno::ProtoNoSupport));
    let r = h.sys(
        Sysno::Socketpair,
        [
            u64::from(AF_UNIX),
            u64::from(SOCK_STREAM | 0x8000000),
            0,
            DATA + 0x7000,
            0,
            0,
        ],
    );
    assert_eq!(r, neg(Errno::Inval));

    // Failed sv write leaves no descriptors or table slots behind.
    let before = h.k.fs().node_info("/run").unwrap().ino;
    let _ = before;
    let r = h.sys(
        Sysno::Socketpair,
        [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0, 0, 0, 0],
    );
    assert_eq!(r, neg(Errno::Fault));
    let fd = h.socket(SOCK_STREAM, 0);
    assert_eq!(fd, 3, "faulted socketpair must not leak descriptors");
    h.close(fd);
    let mut one = setup_limits(Limits {
        max_sockets: 1,
        ..Limits::default()
    });
    let r = one.sys(
        Sysno::Socketpair,
        [
            u64::from(AF_UNIX),
            u64::from(SOCK_STREAM),
            0,
            DATA + 0x7000,
            0,
            0,
        ],
    );
    assert_eq!(r, neg(Errno::NFile));

    // Socket syscalls on non-sockets and invalid descriptors.
    let file = h.open("/etc/motd", O_RDONLY);
    assert!(file >= 0);
    for (nr, args) in [
        (Sysno::Getsockname, [file as u64, OUT, LENPTR, 0, 0, 0]),
        (Sysno::Getpeername, [file as u64, OUT, LENPTR, 0, 0, 0]),
        (Sysno::Listen, [file as u64, 1, 0, 0, 0, 0]),
        (Sysno::Shutdown, [file as u64, 0, 0, 0, 0, 0]),
        (
            Sysno::Getsockopt,
            [
                file as u64,
                u64::from(SOL_SOCKET),
                u64::from(SO_TYPE),
                OUT,
                LENPTR,
                0,
            ],
        ),
    ] {
        assert_eq!(h.sys(nr, args), neg(Errno::NotSock), "{nr:?}");
    }
    assert_eq!(
        h.sys(Sysno::Getsockname, [9999, OUT, LENPTR, 0, 0, 0]),
        neg(Errno::BadF)
    );
    h.close(file);
}

#[test]
fn pathname_bind_metadata_names_errors_and_permissions() {
    let mut h = setup();
    let fd = h.socket(SOCK_STREAM, 0);
    let old = h.sys(Sysno::Umask, [0o027, 0, 0, 0, 0, 0]);
    assert_eq!(old, 0o022);
    assert_eq!(h.bind_path(fd, "/run/a.sock"), 0);

    let info = h.k.fs().node_info("/run/a.sock").unwrap();
    assert_eq!(info.kind, FileKind::Socket);
    assert_eq!(info.mode, 0o750);
    assert_eq!(info.uid, 1000);
    assert_eq!(info.gid, 1000);
    assert_eq!(info.nlink, 1);
    assert_eq!(info.size, 0);
    assert_eq!(info.device, None);

    let (raw, len) = h.getname(fd, false, 160, 160).unwrap();
    assert_eq!(len, H::path_len("/run/a.sock"));
    assert_eq!(
        u16::from_le_bytes(raw[0..2].try_into().unwrap()),
        AF_UNIX as u16
    );
    assert_eq!(&raw[2..len as usize - 1], b"/run/a.sock");
    assert_eq!(raw[len as usize - 1], 0);

    // Address truncation still reports the real length.
    let (raw, len) = h.getname(fd, false, 5, 5).unwrap();
    assert_eq!(len, H::path_len("/run/a.sock"));
    assert_eq!(&raw[..5], &[1, 0, b'/', b'r', b'u']);
    let (raw, len) = h.getname(fd, false, 8, 0).unwrap();
    assert_eq!(len, H::path_len("/run/a.sock"));
    assert_eq!(raw, vec![0u8; 8]);

    // Second bind on the same socket is EINVAL even to another path.
    assert_eq!(h.bind_path(fd, "/run/other.sock"), neg(Errno::Inval));
    assert_eq!(h.getname(fd, true, 160, 160).unwrap_err(), Errno::NotConn);

    // Existing paths of any kind are EADDRINUSE.
    let mut other = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(other, "/run/a.sock"), neg(Errno::AddrInUse));
    h.close(other);
    other = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(other, "/etc/motd"), neg(Errno::AddrInUse));
    assert_eq!(h.bind_path(other, "/missing/x.sock"), neg(Errno::NoEnt));
    let target = h.cstr("/run/target.sock");
    let link = h.cstr("/dangling");
    assert_eq!(
        h.sys(Sysno::Symlinkat, [target, AT_FDCWD as u64, link, 0, 0, 0]),
        0
    );
    assert_eq!(h.bind_path(other, "/dangling"), neg(Errno::AddrInUse));

    // Input address validation.
    assert_eq!(h.bind_raw(other, b"", 2, None), neg(Errno::Inval));
    assert_eq!(h.bind_raw(other, b"", 0, None), neg(Errno::Inval));
    assert_eq!(
        h.bind_raw(other, b"", AF_UNIX as u16, Some(1)),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.bind_raw(other, b"x", AF_UNIX as u16, Some(111)),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys(Sysno::Bind, [other as u64, 0, 3, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let zero_family = h.scratch(&[0, 0, 0, 0]);
    assert_eq!(
        h.sys(Sysno::Bind, [other as u64, zero_family, 4, 0, 0, 0]),
        neg(Errno::Inval),
        "family 0 is not AF_UNIX"
    );
    // 108-byte unterminated pathname is rejected (hardened deviation).
    assert_eq!(
        h.bind_raw(other, &[b'x'; 108], AF_UNIX as u16, None),
        neg(Errno::NameTooLong)
    );
    // 107-byte path + NUL is accepted and reports length 110.
    let mut name107 = vec![b'y'; 107];
    name107.push(0);
    let long_ok = h.socket(SOCK_DGRAM, 0);
    let old_cwd = h.cstr("/run");
    assert_eq!(h.sys(Sysno::Chdir, [old_cwd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.bind_raw(long_ok, &name107, AF_UNIX as u16, None), 0);
    let (_, len) = h.getname(long_ok, false, 160, 160).unwrap();
    assert_eq!(len, 110);
    h.close(long_ok);
    // Relative pathname stores the raw relative name in sockaddr but creates
    // the node relative to cwd.
    let run_path = h.cstr("/run");
    assert_eq!(
        h.sys(Sysno::Fchmodat, [AT_FDCWD as u64, run_path, 0o777, 0, 0, 0],),
        0
    );
    let rel = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(rel, "rel.sock"), 0);
    let (raw, len) = h.getname(rel, false, 160, 160).unwrap();
    assert_eq!(len, H::path_len("rel.sock"));
    assert_eq!(&raw[2..len as usize - 1], b"rel.sock");
    assert_eq!(
        h.k.fs().node_info("/run/rel.sock").unwrap().kind,
        FileKind::Socket
    );
    h.close(rel);
    let root = h.cstr("/");
    assert_eq!(h.sys(Sysno::Chdir, [root, 0, 0, 0, 0, 0]), 0);

    // Path length 108 with NUL included is accepted, >107 path bytes rejected.
    // (The uncompressed 107 case above already succeeded.)
    let mut bytes = vec![b'z'; 107];
    bytes.push(b'z'); // no NUL within the sockaddr path field
    assert_eq!(
        h.bind_raw(other, &bytes, AF_UNIX as u16, None),
        neg(Errno::NameTooLong)
    );
    // Non-UTF-8 pathname rejected.
    assert_eq!(
        h.bind_raw(other, &[0xff, 0x00], AF_UNIX as u16, None),
        neg(Errno::Inval)
    );
    h.close(other);
    h.close(fd);

    // DAC: unprivileged user cannot bind into a 0700 dir, but can in a 0777 dir.
    let mut fs = MemFs::with_default_devices();
    fs.add_dir("/locked").unwrap();
    fs.set_mode("/locked", 0o700, Timestamp::INITIAL).unwrap();
    fs.add_dir("/open").unwrap();
    fs.set_mode("/open", 0o777, Timestamp::INITIAL).unwrap();
    let mut user =
        H::with_fs_and_creds(fs, Limits::default(), Credentials::new(2000, 2000, vec![]));
    let s = user.socket(SOCK_DGRAM, 0);
    assert_eq!(user.bind_path(s, "/locked/x.sock"), neg(Errno::Acces));
    assert_eq!(user.bind_path(s, "/open/x.sock"), 0);
    let info = user.k.fs().node_info("/open/x.sock").unwrap();
    assert_eq!(info.uid, 2000);
    assert_eq!(info.gid, 2000);
    assert_eq!(info.mode, 0o755);
    user.close(s);
}

fn abstract_addr(name: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(name);
    v
}

#[test]
fn abstract_names_autobind_and_lifetime() {
    let mut h = setup();
    let a = h.socket(SOCK_STREAM, 0);
    let name = abstract_addr(b"svc");
    assert_eq!(h.bind_raw(a, &name, AF_UNIX as u16, None), 0);
    // family/length = 2+1+3=6, bytes = 01 00 00 svc
    let (raw, len) = h.getname(a, false, 160, 160).unwrap();
    assert_eq!(len, 6);
    assert_eq!(raw, vec![1, 0, 0, b's', b'v', b'c']);

    let b = h.socket(SOCK_DGRAM, 0);
    assert_eq!(
        h.bind_raw(b, &name, AF_UNIX as u16, None),
        neg(Errno::AddrInUse)
    );
    h.close(a);
    assert_eq!(h.bind_raw(b, &name, AF_UNIX as u16, None), 0);
    h.close(b);

    // Explicit empty abstract name (addrlen 3) is distinct from autobind (2).
    let e = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(e, b"\0", AF_UNIX as u16, None), 0);
    let (raw, len) = h.getname(e, false, 160, 160).unwrap();
    assert_eq!(len, 3);
    assert_eq!(raw, vec![1, 0, 0]);
    let e2 = h.socket(SOCK_DGRAM, 0);
    assert_eq!(
        h.bind_raw(e2, b"\0", AF_UNIX as u16, None),
        neg(Errno::AddrInUse)
    );
    h.close(e);
    assert_eq!(h.bind_raw(e2, b"\0", AF_UNIX as u16, None), 0);
    h.close(e2);

    // Abstract names may contain embedded NUL bytes and reach 107 bytes.
    let mut embedded = vec![0u8, b'a', 0, b'b'];
    let f = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(f, &embedded, AF_UNIX as u16, None), 0);
    let (raw, len) = h.getname(f, false, 160, 160).unwrap();
    assert_eq!(len, 2 + 4);
    assert_eq!(raw, vec![1, 0, 0, b'a', 0, b'b']);
    h.close(f);
    embedded.clear();

    let mut maxabs = vec![0u8];
    maxabs.extend(std::iter::repeat_n(b'm', 107));
    let m = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(m, &maxabs, AF_UNIX as u16, None), 0);
    let (_, len) = h.getname(m, false, 10, 10).unwrap();
    assert_eq!(len, 2 + 1 + 107);
    h.close(m);
    let mut too_long = vec![0u8];
    too_long.extend(std::iter::repeat_n(b'n', 108));
    let n = h.socket(SOCK_DGRAM, 0);
    assert_eq!(
        h.bind_raw(n, &too_long, AF_UNIX as u16, None),
        neg(Errno::Inval)
    );
    h.close(n);

    // addrlen==2 autobinds deterministically as \0 + five lowercase hex digits.
    let ab1 = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(ab1, b"", AF_UNIX as u16, None), 0);
    let (raw, len) = h.getname(ab1, false, 160, 160).unwrap();
    assert_eq!(len, 8);
    assert_eq!(&raw[..3], &[1, 0, 0]);
    assert_eq!(&raw[3..8], b"00001");
    let ab2 = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(ab2, b"", AF_UNIX as u16, None), 0);
    let (raw, len) = h.getname(ab2, false, 160, 160).unwrap();
    assert_eq!(len, 8);
    assert_eq!(&raw[3..8], b"00002");
    h.close(ab1);
    h.close(ab2);
}

#[test]
fn stream_listen_accept_connect_and_path_lifecycle() {
    let mut h = setup();
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.listen(srv, 1), neg(Errno::Inval), "listen before bind");
    assert_eq!(h.bind_path(srv, "/run/s.sock"), 0);
    assert_eq!(h.accept4(srv, 0), neg(Errno::Inval), "accept before listen");
    assert_eq!(h.listen(srv, 1), 0);
    assert_eq!(h.listen(srv, 1), 0, "listen twice succeeds");
    let dg = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(dg, "/run/d.sock"), 0);
    assert_eq!(h.listen(dg, 1), neg(Errno::NotSup));
    assert_eq!(h.accept4(dg, 0), neg(Errno::NotSup));
    h.close(dg);

    let client = h.socket(SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_path(client, "/run/s.sock"), 0);
    let (raw, len) = h.getname(client, false, 160, 160).unwrap();
    assert_eq!(len, 2);
    assert_eq!(&raw[..2], &[1, 0]);
    let (raw, len) = h.getname(client, true, 160, 160).unwrap();
    assert_eq!(len, H::path_len("/run/s.sock"));
    assert_eq!(&raw[2..len as usize - 1], b"/run/s.sock");
    assert_eq!(h.connect_path(client, "/run/s.sock"), neg(Errno::IsConn));

    assert_eq!(h.accept4(srv, 0x1), neg(Errno::Inval));
    let accepted = h.accept4(srv, SOCK_NONBLOCK | SOCK_CLOEXEC);
    assert!(accepted >= 0);
    assert_eq!(h.fcntl(accepted, 3, 0), i64::from(O_RDWR | O_NONBLOCK));
    assert_eq!(h.fcntl(accepted, 1, 0), 1);
    let (raw, len) = h.getname(accepted, false, 160, 160).unwrap();
    assert_eq!(len, H::path_len("/run/s.sock"));
    assert_eq!(&raw[2..len as usize - 1], b"/run/s.sock");
    let (raw, len) = h.getname(accepted, true, 160, 160).unwrap();
    assert_eq!(len, 2);
    assert_eq!(&raw[..2], &[1, 0]);
    // Listener was never set nonblocking, so empty accept blocks; use fcntl to
    // make it nonblocking and observe EAGAIN.
    assert_eq!(h.fcntl(srv, 4, u64::from(O_NONBLOCK)), 0);
    assert_eq!(h.accept4(srv, 0), neg(Errno::Again));
    assert_eq!(h.connect_path(srv, "/run/s.sock"), neg(Errno::Inval));
    h.close(client);

    // Bound-but-not-listening stream refuses connects.
    let bound = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(bound, "/run/bound.sock"), 0);
    let c = h.socket(SOCK_STREAM, 0);
    assert_eq!(
        h.connect_path(c, "/run/bound.sock"),
        neg(Errno::ConnRefused)
    );
    // Wrong peer type.
    let d2 = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(d2, "/run/d2.sock"), 0);
    assert_eq!(h.connect_path(c, "/run/d2.sock"), neg(Errno::ProtoType));
    let c2 = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.connect_path(c2, "/run/s.sock"), neg(Errno::ProtoType));
    h.close(d2);
    h.close(c2);
    h.close(bound);

    // Traversal and address errors.
    assert_eq!(h.connect_path(c, "/run/missing.sock"), neg(Errno::NoEnt));
    assert_eq!(h.connect_path(c, "/etc/motd"), neg(Errno::ConnRefused));
    assert_eq!(h.connect_path(c, "/run"), neg(Errno::ConnRefused));
    assert_eq!(
        h.connect_raw(c, b"", AF_UNIX as u16, None),
        neg(Errno::Inval)
    );
    assert_eq!(h.connect_raw(c, b"x", 2, None), neg(Errno::Inval));
    assert_eq!(
        h.sys(Sysno::Connect, [c as u64, 0, 3, 0, 0, 0]),
        neg(Errno::Fault)
    );
    h.close(c);

    // Symlinks are followed on connect.
    let target = h.cstr("/run/s.sock");
    let link = h.cstr("/run/link.sock");
    assert_eq!(
        h.sys(Sysno::Symlinkat, [target, AT_FDCWD as u64, link, 0, 0, 0]),
        0
    );
    let via_link = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(via_link, "/run/link.sock"), 0);
    let accepted2 = h.accept4(srv, 0);
    assert!(accepted2 >= 0);
    h.close(via_link);
    h.close(accepted2);

    // Unlink while listener remains open: new connects ENOENT; existing queue
    // and listener still work; name string stays.
    let queued = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(queued, "/run/s.sock"), 0);
    let del = h.cstr("/run/s.sock");
    assert_eq!(
        h.sys(Sysno::Unlinkat, [AT_FDCWD as u64, del, 0, 0, 0, 0]),
        0
    );
    let probe = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(probe, "/run/s.sock"), neg(Errno::NoEnt));
    h.close(probe);
    let accepted3 = h.accept4(srv, 0);
    assert!(accepted3 >= 0, "queued connection survives path unlink");
    let (_, len) = h.getname(srv, false, 160, 160).unwrap();
    assert_eq!(len, H::path_len("/run/s.sock"));

    // Closing the listener leaves a stale path node if recreated; connect is
    // refused and bind still sees EADDRINUSE until unlinked.
    h.close(srv);
    let stale = h.k.fs().node_info("/run/s.sock");
    assert!(stale.is_none(), "unlinked listener path is already gone");
    let old = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(old, "/run/stale.sock"), 0);
    assert_eq!(h.listen(old, 1), 0);
    h.close(old);
    assert_eq!(
        h.k.fs().node_info("/run/stale.sock").unwrap().kind,
        FileKind::Socket
    );
    let c3 = h.socket(SOCK_STREAM, 0);
    assert_eq!(
        h.connect_path(c3, "/run/stale.sock"),
        neg(Errno::ConnRefused)
    );
    let rebinder = h.socket(SOCK_STREAM, 0);
    assert_eq!(
        h.bind_path(rebinder, "/run/stale.sock"),
        neg(Errno::AddrInUse)
    );
    h.close(rebinder);
    h.close(c3);

    // Rebind after unlink; hard link follows the same inode ownership.
    let srv2 = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv2, "/run/s2.sock"), 0);
    assert_eq!(h.listen(srv2, 1), 0);
    let old = h.cstr("/run/s2.sock");
    let new = h.cstr("/run/s2-link.sock");
    assert_eq!(
        h.sys(
            Sysno::Linkat,
            [AT_FDCWD as u64, old, AT_FDCWD as u64, new, 0, 0],
        ),
        0
    );
    let c4 = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(c4, "/run/s2-link.sock"), 0);
    let a4 = h.accept4(srv2, 0);
    assert!(a4 >= 0);
    h.close(c4);
    h.close(a4);
    h.close(srv2);
    // After close, both hard-linked path nodes are stale.
    let stale2 = h.socket(SOCK_STREAM, 0);
    assert_eq!(
        h.connect_path(stale2, "/run/s2-link.sock"),
        neg(Errno::ConnRefused)
    );
    h.close(stale2);
    h.close(accepted);
    h.close(accepted3);
    h.close(queued);
}

#[test]
fn dgram_connect_type_rules_and_connect_permission() {
    let mut h = setup();
    let s1 = h.socket(SOCK_DGRAM, 0);
    let s2 = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(s1, "/run/dg1.sock"), 0);
    assert_eq!(h.bind_path(s2, "/run/dg2.sock"), 0);
    let c = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.getname(c, true, 160, 160).unwrap_err(), Errno::NotConn);
    assert_eq!(h.connect_path(c, "/run/dg1.sock"), 0);
    let (raw, len) = h.getname(c, true, 160, 160).unwrap();
    assert_eq!(len, H::path_len("/run/dg1.sock"));
    assert_eq!(&raw[2..len as usize - 1], b"/run/dg1.sock");
    assert_eq!(h.connect_path(c, "/run/dg2.sock"), 0);
    let (raw, len) = h.getname(c, true, 160, 160).unwrap();
    assert_eq!(&raw[2..len as usize - 1], b"/run/dg2.sock");
    // Dgram connects to an unconnected (bound) listener-free socket and to
    // abstract names; stream listener remains EPROTOTYPE.
    let abs = abstract_addr(b"dgabs");
    let sa = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(sa, &abs, AF_UNIX as u16, None), 0);
    assert_eq!(h.connect_raw(c, &abs, AF_UNIX as u16, None), 0);
    let (raw, len) = h.getname(c, true, 160, 160).unwrap();
    assert_eq!(len, 8);
    assert_eq!(raw, vec![1, 0, 0, b'd', b'g', b'a', b'b', b's']);

    // Upgrade failure keeps prior state per Linux dgram connect; test missing
    // path errors.
    assert_eq!(h.connect_path(c, "/run/nope.sock"), neg(Errno::NoEnt));
    assert_eq!(h.connect_path(c, "/etc/motd"), neg(Errno::ConnRefused));
    let stale = h.socket(SOCK_DGRAM, 0);
    assert!(h.bind_path(stale, "/run/stale-dg.sock") == 0);
    h.close(stale);
    assert_eq!(
        h.connect_path(c, "/run/stale-dg.sock"),
        neg(Errno::ConnRefused)
    );

    // Connect permission uses MAY_WRITE on the socket node. Run as another
    // user and verify connect is EACCES until the write bit is present.
    let fs2 = fs_fixture();
    let mut user =
        H::with_fs_and_creds(fs2, Limits::default(), Credentials::new(2000, 2000, vec![]));
    let srv_u = user.socket(SOCK_DGRAM, 0);
    assert_eq!(user.bind_path(srv_u, "/run/secret-u.sock"), 0);
    let client_u = user.socket(SOCK_DGRAM, 0);
    // Socket owned by user: allowed; now chmod mode to 0000 and expect EACCES.
    let secret = user.cstr("/run/secret-u.sock");
    assert_eq!(
        user.sys(Sysno::Fchmodat, [AT_FDCWD as u64, secret, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        user.connect_path(client_u, "/run/secret-u.sock"),
        neg(Errno::Acces)
    );
    let secret = user.cstr("/run/secret-u.sock");
    assert_eq!(
        user.sys(Sysno::Fchmodat, [AT_FDCWD as u64, secret, 0o200, 0, 0, 0]),
        0
    );
    assert_eq!(user.connect_path(client_u, "/run/secret-u.sock"), 0);
    user.close(client_u);
    user.close(srv_u);
    h.close(sa);
    h.close(c);
    h.close(s2);
    h.close(s1);
}

#[test]
fn peercred_options_and_socket_descriptor_metadata() {
    let mut h = setup();
    let (a, b) = h.socketpair(SOCK_STREAM, 0).unwrap();
    let raw = |h: &mut H, fd: i64, opt: u32| -> Vec<u8> {
        h.mem.write(OUT, &[0u8; 64]).unwrap();
        h.mem.write(LENPTR, &64u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    u64::from(SOL_SOCKET),
                    u64::from(opt),
                    OUT,
                    LENPTR,
                    0
                ],
            ),
            0
        );
        let out_len = u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
        h.mem.read(OUT, out_len as usize).unwrap()
    };
    assert_eq!(raw(&mut h, a, SO_TYPE), 1i32.to_le_bytes());
    assert_eq!(raw(&mut h, a, SO_DOMAIN), 1i32.to_le_bytes());
    assert_eq!(raw(&mut h, a, SO_PROTOCOL), 0i32.to_le_bytes());
    assert_eq!(raw(&mut h, a, SO_ACCEPTCONN), 0i32.to_le_bytes());
    assert_eq!(raw(&mut h, a, SO_ERROR), 0i32.to_le_bytes());
    let cred = raw(&mut h, a, SO_PEERCRED);
    assert_eq!(cred.len(), 12);
    assert_eq!(i32::from_le_bytes(cred[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(cred[4..8].try_into().unwrap()), 1000);
    assert_eq!(u32::from_le_bytes(cred[8..12].try_into().unwrap()), 1000);
    assert_eq!(raw(&mut h, a, SO_RCVBUF), 65536i32.to_le_bytes());
    assert_eq!(raw(&mut h, a, SO_SNDBUF), 65536i32.to_le_bytes());
    h.close(a);
    h.close(b);

    // Fresh unconnected peercred is unset (pid 0, uid/gid u32::MAX).
    let fresh = h.socket(SOCK_STREAM, 0);
    let cred = raw(&mut h, fresh, SO_PEERCRED);
    assert_eq!(
        cred,
        vec![0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
    );
    // Listener captures own credentials on listen and gives them to clients;
    // accepted child receives client credentials.
    assert_eq!(h.bind_path(fresh, "/run/pc.sock"), 0);
    assert_eq!(h.listen(fresh, 1), 0);
    let cred = raw(&mut h, fresh, SO_PEERCRED);
    assert_eq!(u32::from_le_bytes(cred[0..4].try_into().unwrap()), 1);
    let client = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(client, "/run/pc.sock"), 0);
    let acred = raw(&mut h, client, SO_PEERCRED);
    assert_eq!(u32::from_le_bytes(acred[4..8].try_into().unwrap()), 1000);
    let accepted = h.accept4(fresh, 0);
    assert!(accepted >= 0);
    let scred = raw(&mut h, accepted, SO_PEERCRED);
    assert_eq!(u32::from_le_bytes(scred[0..4].try_into().unwrap()), 1);
    // Dgram connect leaves peercred unset.
    let dg = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(dg, "/run/pcd.sock"), 0);
    let dc = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.connect_path(dc, "/run/pcd.sock"), 0);
    let dcred = raw(&mut h, dc, SO_PEERCRED);
    assert_eq!(&dcred[4..], &[0xff; 8]);
    h.close(dc);
    h.close(dg);
    h.close(accepted);
    h.close(client);

    // Descriptor metadata: fstat S_IFSOCK, lseek ESPIPE, shared O_NONBLOCK
    // across dup/F_SETFL, dup3 CLOEXEC.
    let s = h.socket(SOCK_STREAM, 0);
    let buf = DATA + 0x8000;
    assert_eq!(h.sys(Sysno::Fstat, [s as u64, buf, 0, 0, 0, 0]), 0);
    let st = h.mem.read(buf, 128).unwrap();
    let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
    assert_eq!(mode & S_IFMT, S_IFSOCK);
    assert_eq!(mode & 0o7777, 0o777);
    assert_eq!(
        h.sys(Sysno::Lseek, [s as u64, 0, 0, 0, 0, 0]),
        neg(Errno::SPipe)
    );
    assert_eq!(h.fcntl(s, 3, 0), i64::from(O_RDWR));
    assert_eq!(h.fcntl(s, 4, u64::from(O_NONBLOCK)), 0);
    assert_eq!(h.fcntl(s, 3, 0), i64::from(O_RDWR | O_NONBLOCK));
    let d = h.sys(Sysno::Dup, [s as u64, 0, 0, 0, 0, 0]);
    assert!(d >= 0 && d != s);
    assert_eq!(
        h.fcntl(d, 3, 0),
        i64::from(O_RDWR | O_NONBLOCK),
        "dup shares status"
    );
    assert_eq!(h.fcntl(s, 4, 0), 0);
    assert_eq!(
        h.fcntl(d, 3, 0),
        i64::from(O_RDWR),
        "F_SETFL is shared through dup"
    );
    let d2 = h.sys(
        Sysno::Dup3,
        [s as u64, (d + 10) as u64, u64::from(O_CLOEXEC), 0, 0, 0],
    );
    assert_eq!(d2, d + 10);
    assert_eq!(h.fcntl(d2, 1, 0), 1);
    h.close(d2);
    h.close(d);
    h.close(s);
    h.close(fresh);
}
