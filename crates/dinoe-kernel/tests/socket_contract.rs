use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR};
use dinoe_abi::socket::*;
use dinoe_abi::sysno::Sysno;
use dinoe_abi::{AT_FDCWD, PAGE_SIZE};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::vfs::{FileKind, MemFs, Timestamp};
use dinoe_kernel::{CloneOutcome, Kernel, Limits, SyscallOutcome};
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
        mem.map(DATA, 64 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        Self {
            k: Kernel::new_with_credentials(fs, Vec::new(), HEAP, limits, 7, creds),
            cpu: CpuState::new(CODE, DATA + 0xf000),
            mem,
            next: 0,
        }
    }

    fn call_tid(&mut self, tid: u64, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            self.cpu.set_reg(i, *arg);
        }
        let pages = self.mem.page_count();
        self.k
            .service_syscall(tid, &mut self.cpu, &mut self.mem, pages)
    }

    fn call(&mut self, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
        self.call_tid(1, nr, args)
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
    // M3h2a adds AF_INET/AF_INET6 TCP client sockets.
    let inet = h.sys(Sysno::Socket, [2, u64::from(SOCK_STREAM), 0, 0, 0, 0]);
    assert!(inet >= 0, "AF_INET SOCK_STREAM is supported by M3h2a");
    h.close(inet);
    let inet6 = h.sys(Sysno::Socket, [10, u64::from(SOCK_STREAM), 0, 0, 0, 0]);
    assert!(inet6 >= 0, "AF_INET6 SOCK_STREAM is supported by M3h2a");
    h.close(inet6);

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
    let slash = h.socket(SOCK_DGRAM, 0);
    assert_eq!(
        h.bind_path(slash, "/run/a.sock/"),
        neg(Errno::AddrInUse),
        "trailing slash on an existing socket still reports EADDRINUSE"
    );
    h.close(slash);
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

    // Abstract names are scoped by socket type on Linux: stream and dgram can
    // share the same name, while another socket of the same type conflicts.
    let b = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_raw(b, &name, AF_UNIX as u16, None), 0);
    let dup_stream = h.socket(SOCK_STREAM, 0);
    assert_eq!(
        h.bind_raw(dup_stream, &name, AF_UNIX as u16, None),
        neg(Errno::AddrInUse)
    );
    let dup_dgram = h.socket(SOCK_DGRAM, 0);
    assert_eq!(
        h.bind_raw(dup_dgram, &name, AF_UNIX as u16, None),
        neg(Errno::AddrInUse)
    );
    h.close(dup_stream);
    h.close(dup_dgram);
    assert_eq!(h.listen(a, 1), 0);
    let sc = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_raw(sc, &name, AF_UNIX as u16, None), 0);
    let accepted = h.accept4(a, 0);
    assert!(accepted >= 0);
    let dc = h.socket(SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(
        h.sendto_raw(dc, b"mix", 0, Some(&name)),
        3,
        "datagram sendto resolves the datagram socket"
    );
    let (r, data, _) = h.recv_from(b, 8, MSG_DONTWAIT, 0, 0);
    assert_eq!((r, data.as_slice()), (3, b"mix".as_slice()));
    h.close(sc);
    h.close(accepted);
    h.close(dc);
    h.close(a);
    // The stream name is free again while the datagram binding remains live.
    let stream_again = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_raw(stream_again, &name, AF_UNIX as u16, None), 0);
    h.close(stream_again);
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

type AddressOutput = (Vec<u8>, u32);
type RecvResult = (i64, Vec<u8>, Option<AddressOutput>);

const AUX: u64 = DATA + 0x2000;
const POLLBUF: u64 = DATA + 0x3000;
const POLLTS: u64 = DATA + 0x3100;
const IOVBUF: u64 = DATA + 0x9000;
const IOVDATA: u64 = DATA + 0xa000;
const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_DETACHED: u64 = 0x40_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const THREAD_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_DETACHED;
const POLLRDHUP_TEST: i16 = 0x2000;

impl H {
    fn sendto_raw(&mut self, fd: i64, data: &[u8], flags: u32, dest: Option<&[u8]>) -> i64 {
        let buf = if data.len() > 0x1000 {
            let base = DATA + 0x10000;
            self.mem.write(base, data).unwrap();
            base
        } else {
            self.scratch(data)
        };
        let (addr_ptr, addr_len) = match dest {
            Some(raw) => {
                let (p, l) = self.addr(raw, AF_UNIX as u16, None);
                (p, u64::from(l))
            }
            None => (0, 0),
        };
        self.sys(
            Sysno::Sendto,
            [
                fd as u64,
                buf,
                data.len() as u64,
                u64::from(flags),
                addr_ptr,
                addr_len,
            ],
        )
    }

    fn sendto_path(&mut self, fd: i64, data: &[u8], flags: u32, path: &str) -> i64 {
        self.sendto_raw(fd, data, flags, Some(path.as_bytes()))
    }

    fn recv_from(
        &mut self,
        fd: i64,
        buflen: usize,
        flags: u32,
        addr_cap: u32,
        addr_init: u32,
    ) -> RecvResult {
        self.mem.write(OUT, &[0u8; 160]).unwrap();
        let (addr_ptr, len_ptr) = if addr_cap > 0 {
            self.mem.write(LENPTR, &addr_init.to_le_bytes()).unwrap();
            (OUT + 0x80, LENPTR)
        } else {
            (0, 0)
        };
        let r = self.sys(
            Sysno::Recvfrom,
            [
                fd as u64,
                OUT,
                buflen as u64,
                u64::from(flags),
                addr_ptr,
                len_ptr,
            ],
        );
        let copied = if r > 0 {
            self.mem
                .read(OUT, (r as usize).min(buflen))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let addr = if addr_cap > 0 && r >= 0 {
            let out_len = u32::from_le_bytes(self.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
            let raw = self
                .mem
                .read(OUT + 0x80, out_len.min(addr_cap) as usize)
                .unwrap_or_default();
            Some((raw, out_len))
        } else {
            None
        };
        (r, copied, addr)
    }

    fn poll_socket(&mut self, fd: i64, events: i16) -> i16 {
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
        raw[4..6].copy_from_slice(&events.to_le_bytes());
        self.mem.write(POLLBUF, &raw).unwrap();
        self.mem.write(POLLTS, &[0u8; 16]).unwrap();
        let r = self.sys(Sysno::Ppoll, [POLLBUF, 1, POLLTS, 0, 0, 0]);
        assert!(r == 0 || r == 1, "ppoll returned {r}");
        let out = self.mem.read(POLLBUF, 8).unwrap();
        i16::from_le_bytes(out[6..8].try_into().unwrap())
    }

    fn set_nonblock(&mut self, fd: i64, nonblock: bool) {
        assert_eq!(self.fcntl(fd, 4, u64::from(nonblock)), 0);
    }

    fn write_iov(&mut self, fd: i64, parts: &[&[u8]]) -> i64 {
        let mut offset = 0usize;
        let mut iov = Vec::new();
        for part in parts {
            let base = IOVDATA + offset as u64;
            self.mem.write(base, part).unwrap();
            iov.extend_from_slice(&base.to_le_bytes());
            iov.extend_from_slice(&(part.len() as u64).to_le_bytes());
            offset += part.len();
        }
        self.mem.write(IOVBUF, &iov).unwrap();
        self.sys(
            Sysno::Writev,
            [fd as u64, IOVBUF, parts.len() as u64, 0, 0, 0],
        )
    }

    fn read_iov(&mut self, fd: i64, lengths: &[usize]) -> (i64, Vec<Vec<u8>>) {
        let mut offset = 0usize;
        let mut iov = Vec::new();
        self.mem
            .write(IOVDATA, &vec![0u8; lengths.iter().sum::<usize>().max(1)])
            .unwrap();
        for len in lengths {
            let base = IOVDATA + offset as u64;
            iov.extend_from_slice(&base.to_le_bytes());
            iov.extend_from_slice(&(*len as u64).to_le_bytes());
            offset += len;
        }
        self.mem.write(IOVBUF, &iov).unwrap();
        let r = self.sys(
            Sysno::Readv,
            [fd as u64, IOVBUF, lengths.len() as u64, 0, 0, 0],
        );
        let mut out = Vec::new();
        let mut off = 0usize;
        for len in lengths {
            out.push(self.mem.read(IOVDATA + off as u64, *len).unwrap());
            off += len;
        }
        (r, out)
    }

    fn socketpair_flags(&mut self, typ: u32, flags: u32) -> (i64, i64) {
        let sv = DATA + 0x7000;
        self.mem.write(sv, &[0u8; 8]).unwrap();
        let r = self.sys(
            Sysno::Socketpair,
            [u64::from(AF_UNIX), u64::from(typ | flags), 0, sv, 0, 0],
        );
        assert_eq!(r, 0);
        let raw = self.mem.read(sv, 8).unwrap();
        (
            i32::from_le_bytes(raw[0..4].try_into().unwrap()) as i64,
            i32::from_le_bytes(raw[4..8].try_into().unwrap()) as i64,
        )
    }

    fn clone_thread(&mut self, parent_tid: u64) -> CloneOutcome {
        let outcome = self.call_tid(
            parent_tid,
            Sysno::Clone,
            [
                THREAD_FLAGS
                    | CLONE_SETTLS
                    | CLONE_PARENT_SETTID
                    | CLONE_CHILD_CLEARTID
                    | CLONE_CHILD_SETTID,
                DATA + 0x3000,
                AUX,
                0x1234_5678,
                AUX + 8,
                0,
            ],
        );
        let SyscallOutcome::Clone(clone) = outcome else {
            panic!("expected clone outcome, got {outcome:?}");
        };
        clone
    }

    fn call_raw(&mut self, tid: u64, nr: Sysno, args: [u64; 6]) -> (SyscallOutcome, i64) {
        let outcome = self.call_tid(tid, nr, args);
        (outcome, self.cpu.reg(0) as i64)
    }
}

#[test]
fn stream_data_shutdown_sigpipe_and_poll_masks() {
    let mut h = setup();
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    assert_eq!(h.poll_socket(a, 1 | 4 | 0x10 | POLLRDHUP_TEST), 4);
    assert_eq!(
        h.sys(Sysno::Recvfrom, [b as u64, OUT, 16, 0x40, 0, 0]),
        neg(Errno::Again)
    );
    assert_eq!(h.sendto_raw(a, b"", 0, None), 0);
    assert_eq!(h.sendto_raw(a, b"abcdef", 0, None), 6);
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 5);
    let (r, data, _) = h.recv_from(b, 2, MSG_PEEK, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"ab".as_slice()));
    let (r, data, _) = h.recv_from(b, 2, MSG_PEEK, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"ab".as_slice()));
    let (r, data, _) = h.recv_from(b, 2, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"ab".as_slice()));
    let (r, data, _) = h.recv_from(b, 2, MSG_TRUNC, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"cd".as_slice()));
    let (r, data, _) = h.recv_from(b, 2, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"ef".as_slice()));
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [b as u64, OUT, 0, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::Again)
    );
    // MSG_OOB receive is rejected; other flags are tolerated like Linux AF_UNIX.
    h.sendto_raw(a, b"xyz", 0, None);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [b as u64, OUT, 3, u64::from(MSG_OOB | MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [b as u64, OUT, 3, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        3
    );
    // count 0 with data ready returns 0 without consuming.
    h.sendto_raw(a, b"DATA", 0, None);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [b as u64, OUT, 0, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        0
    );
    let (r, data, _) = h.recv_from(b, 4, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (4, b"DATA".as_slice()));
    // Generic read/write and readv/writev work on stream sockets.
    let hello = h.cstr("hello");
    assert_eq!(h.sys(Sysno::Write, [a as u64, hello, 5, 0, 0, 0]), 5);
    assert_eq!(h.sys(Sysno::Read, [b as u64, OUT, 5, 0, 0, 0]), 5);
    assert_eq!(h.mem.read(OUT, 5).unwrap(), b"hello");
    assert_eq!(h.write_iov(a, &[b"AB", b"CD"]), 4);
    let (r, parts) = h.read_iov(b, &[1, 3]);
    assert_eq!(r, 4);
    assert_eq!(parts, vec![b"A".to_vec(), b"BCD".to_vec()]);
    // sendto on a connected stream is EISCONN (destination not even resolved).
    assert_eq!(
        h.sendto_path(a, b"x", 0, "/definitely/missing"),
        neg(Errno::IsConn)
    );
    // Nonblocking stream sends fill partially and report EAGAIN only at zero
    // free space.
    let (p1, p2) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    assert_eq!(
        h.sendto_raw(p1, &vec![b'x'; SOCKET_STREAM_BUFFER_BYTES - 6], 0, None),
        (SOCKET_STREAM_BUFFER_BYTES - 6) as i64
    );
    assert_eq!(h.sendto_raw(p1, b"0123456789", 0, None), 6);
    assert_eq!(
        h.sendto_raw(p1, b"z", MSG_DONTWAIT | MSG_NOSIGNAL, None),
        neg(Errno::Again)
    );
    let (r, _, _) = h.recv_from(p2, SOCKET_STREAM_BUFFER_BYTES, 0, 0, 0);
    assert_eq!(r, SOCKET_STREAM_BUFFER_BYTES as i64);
    h.close(p1);
    h.close(p2);

    // writev partial progress: an error/EAGAIN on a later iovec must return
    // the bytes already written instead of discarding them and reporting an
    // error (which would cause retry duplication).
    let (w1, w2) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    assert_eq!(
        h.sendto_raw(w1, &vec![b'x'; SOCKET_STREAM_BUFFER_BYTES - 4], 0, None),
        (SOCKET_STREAM_BUFFER_BYTES - 4) as i64
    );
    assert_eq!(h.write_iov(w1, &[b"ABCD", b"EFGH"]), 4);
    let (r, parts) = h.read_iov(w2, &[SOCKET_STREAM_BUFFER_BYTES]);
    assert_eq!(r, SOCKET_STREAM_BUFFER_BYTES as i64);
    let tail = &parts[0][SOCKET_STREAM_BUFFER_BYTES - 4..];
    assert_eq!(tail, b"ABCD");
    h.close(w1);
    h.close(w2);
}

#[test]
fn stream_shutdown_states_and_poll_errors() {
    use dinoe_kernel::process::SIGPIPE;
    let mut h = setup();
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    assert_eq!(h.sendto_raw(a, b"DATA1", 0, None), 5);
    assert_eq!(
        h.sys(Sysno::Shutdown, [a as u64, u64::from(SHUT_WR), 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.sys(Sysno::Shutdown, [a as u64, u64::from(SHUT_WR), 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.sendto_raw(a, b"no", MSG_NOSIGNAL, None), neg(Errno::Pipe));
    assert_eq!(
        h.poll_socket(a, 1 | 4 | 0x10 | POLLRDHUP_TEST) & (1 | 0x10 | POLLRDHUP_TEST),
        0
    );
    assert_eq!(h.poll_socket(a, 4), 4);
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2005);
    let (r, data, _) = h.recv_from(b, 10, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (5, b"DATA1".as_slice()));
    let (r, data, _) = h.recv_from(b, 10, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (0, b"".as_slice()));
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2005);
    // Peer can still send back after our SHUT_WR.
    assert_eq!(h.sendto_raw(b, b"BACK", 0, None), 4);
    let (r, data, _) = h.recv_from(a, 10, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (4, b"BACK".as_slice()));

    // SHUT_RD keeps buffered data readable, then returns 0, and rejects peer sends.
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    assert_eq!(h.sendto_raw(b, b"BUFFERED", 0, None), 8);
    assert_eq!(
        h.sys(Sysno::Shutdown, [a as u64, u64::from(SHUT_RD), 0, 0, 0, 0]),
        0
    );
    let (r, data, _) = h.recv_from(a, 20, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (8, b"BUFFERED".as_slice()));
    let (r, _, _) = h.recv_from(a, 20, 0, 0, 0);
    assert_eq!(r, 0);
    assert_eq!(
        h.sendto_raw(b, b"after", MSG_NOSIGNAL, None),
        neg(Errno::Pipe)
    );
    assert_eq!(h.poll_socket(a, 4), 4);

    // SHUT_RDWR gives the peer HUP+RDHUP.
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    assert_eq!(
        h.sys(
            Sysno::Shutdown,
            [a as u64, u64::from(SHUT_RDWR), 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    assert_eq!(h.poll_socket(a, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    assert_eq!(h.sendto_raw(b, b"z", MSG_NOSIGNAL, None), neg(Errno::Pipe));
    assert_eq!(h.recv_from(b, 10, 0, 0, 0).0, 0);
    assert_eq!(
        h.sys(Sysno::Shutdown, [a as u64, 3, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );

    // Peer close with buffered data: drain then EOF, EPIPE + SIGPIPE.
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    h.sendto_raw(a, b"HELD", 0, None);
    h.close(a);
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    let (r, data, _) = h.recv_from(b, 2, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"HE".as_slice()));
    let (r, data, _) = h.recv_from(b, 10, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"LD".as_slice()));
    let (r, _, _) = h.recv_from(b, 10, 0, 0, 0);
    assert_eq!(r, 0);
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    assert_eq!(h.sendto_raw(b, b"x", MSG_NOSIGNAL, None), neg(Errno::Pipe));
    let pending = h.k.thread(1).unwrap().signal.pending;
    assert_eq!(
        pending & (1u64 << (SIGPIPE - 1)),
        0,
        "MSG_NOSIGNAL suppresses SIGPIPE"
    );
    assert_eq!(h.sendto_raw(b, b"x", 0, None), neg(Errno::Pipe));
    let pending = h.k.thread(1).unwrap().signal.pending;
    assert_ne!(pending & (1u64 << (SIGPIPE - 1)), 0, "EPIPE queues SIGPIPE");
    // getpeername survives peer close.
    let (_, len) = h.getname(b, true, 160, 160).unwrap();
    assert_eq!(len, 2);

    // Unconnected stream: poll 0x14, send ENOTCONN, recv EINVAL, sendto ENOTSUP.
    let u = h.socket(SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.poll_socket(u, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x14);
    assert_eq!(h.sendto_raw(u, b"x", 0, None), neg(Errno::NotConn));
    let (r, _, _) = h.recv_from(u, 10, 0, 0, 0);
    assert_eq!(r, neg(Errno::Inval));
    assert_eq!(h.sendto_path(u, b"x", 0, "/tmp/foo"), neg(Errno::NotSup));
    assert_eq!(
        h.sys(Sysno::Shutdown, [u as u64, u64::from(SHUT_WR), 0, 0, 0, 0]),
        0
    );
    h.close(u);
}

#[test]
fn seqpacket_and_dgram_message_semantics_and_bounds() {
    let mut h = setup();
    // Seqpacket message boundaries, truncation, zero-length messages, caps.
    let (a, b) = h.socketpair_flags(SOCK_SEQPACKET, SOCK_NONBLOCK);
    assert_eq!(h.sendto_raw(a, b"aa", 0, None), 2);
    assert_eq!(h.sendto_raw(a, b"bbb", 0, None), 3);
    let (r, data, _) = h.recv_from(b, 2, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"aa".as_slice()));
    let (r, data, _) = h.recv_from(b, 1, MSG_TRUNC, 0, 0);
    assert_eq!((r, data.as_slice()), (3, b"b".as_slice()));
    assert_eq!(h.recv_from(b, 10, 0, 0, 0).0, neg(Errno::Again));
    assert_eq!(h.sendto_raw(a, b"", 0, None), 0);
    let (r, _, _) = h.recv_from(b, 10, 0, 0, 0);
    assert_eq!(r, 0);
    assert_eq!(h.recv_from(b, 10, 0, 0, 0).0, neg(Errno::Again));
    assert_eq!(
        h.sendto_raw(
            a,
            &vec![b'x'; SOCKET_PACKET_MAX_BYTES + 1],
            MSG_NOSIGNAL,
            None
        ),
        neg(Errno::MsgSize)
    );
    // Queue cap: 32 packets, then EAGAIN; draining frees one.
    for _ in 0..SOCKET_PACKET_QUEUE_PACKETS {
        assert_eq!(h.sendto_raw(a, b"p", MSG_DONTWAIT, None), 1);
    }
    assert_eq!(
        h.sendto_raw(a, b"q", MSG_DONTWAIT | MSG_NOSIGNAL, None),
        neg(Errno::Again)
    );
    assert_eq!(h.recv_from(b, 1, 0, 0, 0).0, 1);
    assert_eq!(h.sendto_raw(a, b"q", MSG_DONTWAIT, None), 1);
    // Queue byte cap with large packets (2 x 32 KiB = 64 KiB).
    let (a2, b2) = h.socketpair_flags(SOCK_SEQPACKET, SOCK_NONBLOCK);
    assert_eq!(
        h.sendto_raw(a2, &vec![b'x'; SOCKET_PACKET_MAX_BYTES], 0, None),
        32768
    );
    assert_eq!(
        h.sendto_raw(a2, &vec![b'y'; SOCKET_PACKET_MAX_BYTES], 0, None),
        32768
    );
    assert_eq!(
        h.sendto_raw(a2, b"z", MSG_DONTWAIT | MSG_NOSIGNAL, None),
        neg(Errno::Again)
    );
    assert_eq!(
        h.poll_socket(a2, 4),
        0,
        "poll writable must match a 1-byte packet send at the byte cap"
    );
    h.close(a2);
    h.close(b2);
    // Peer close semantics for seqpacket.
    h.close(a);
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    h.close(b);

    // Datagram socketpair: zero-length packet, boundaries, PEEK/TRUNC.
    let (a, b) = h.socketpair_flags(SOCK_DGRAM, SOCK_NONBLOCK);
    assert_eq!(h.sendto_raw(a, b"", 0, None), 0);
    assert_eq!(h.sendto_raw(a, b"abc", 0, None), 3);
    let (r, data, _) = h.recv_from(b, 10, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (0, b"".as_slice()));
    let (r, data, _) = h.recv_from(b, 2, MSG_PEEK | MSG_TRUNC, 0, 0);
    assert_eq!((r, data.as_slice()), (3, b"ab".as_slice()));
    let (r, data, _) = h.recv_from(b, 2, MSG_TRUNC, 0, 0);
    assert_eq!((r, data.as_slice()), (3, b"ab".as_slice()));
    assert_eq!(h.recv_from(b, 10, 0, 0, 0).0, neg(Errno::Again));
    assert_eq!(h.sendto_raw(a, b"xyz", 0, None), 3);
    let (r, _, _) = h.recv_from(b, 0, 0, 0, 0);
    assert_eq!(r, 0, "zero-length recv consumes one datagram");
    assert_eq!(h.recv_from(b, 10, 0, 0, 0).0, neg(Errno::Again));
    // Datagram size and queue bounds.
    assert_eq!(
        h.sendto_raw(
            a,
            &vec![b'x'; SOCKET_PACKET_MAX_BYTES + 1],
            MSG_DONTWAIT,
            None
        ),
        neg(Errno::MsgSize)
    );
    let (a2, b2) = h.socketpair_flags(SOCK_DGRAM, SOCK_NONBLOCK);
    assert_eq!(
        h.sendto_raw(a2, &vec![b'x'; SOCKET_PACKET_MAX_BYTES], 0, None),
        32768
    );
    assert_eq!(
        h.sendto_raw(a2, &vec![b'y'; SOCKET_PACKET_MAX_BYTES], 0, None),
        32768
    );
    assert_eq!(
        h.sendto_raw(a2, b"z", MSG_DONTWAIT | MSG_NOSIGNAL, None),
        neg(Errno::Again)
    );
    assert_eq!(
        h.poll_socket(a2, 4),
        0,
        "poll writable must match a 1-byte datagram send at the byte cap"
    );
    h.close(a2);
    h.close(b2);
    // writev/readv preserve datagram boundaries.
    assert_eq!(h.write_iov(a, &[b"AB", b"CDE"]), 5);
    let (r, parts) = h.read_iov(b, &[2, 2]);
    assert_eq!(r, 4);
    assert_eq!(parts, vec![b"AB".to_vec(), b"CD".to_vec()]);
    assert_eq!(h.recv_from(b, 10, 0, 0, 0).0, neg(Errno::Again));

    // Pathname datagram: unbound source has length 0, bound source is pathname.
    let srv = h.socket(SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.bind_path(srv, "/run/dg.sock"), 0);
    let cl = h.socket(SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.sendto_raw(cl, b"x", 0, None), neg(Errno::NotConn));
    let (r, _, _) = h.recv_from(cl, 10, 0, 0, 0);
    assert_eq!(r, neg(Errno::Again));
    assert_eq!(h.sendto_path(cl, b"hello", 0, "/run/dg.sock"), 5);
    let (r, data, addr) = h.recv_from(srv, 10, 0, 128, 128);
    assert_eq!((r, data.as_slice()), (5, b"hello".as_slice()));
    assert_eq!(addr.unwrap().1, 0, "unbound datagram source length is zero");
    assert_eq!(
        h.sendto_path(cl, b"x", 0, "/run/missing.sock"),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.sendto_path(cl, b"x", 0, "/etc/motd"),
        neg(Errno::ConnRefused)
    );
    let bad = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(bad, "/run/bads.sock"), 0);
    assert_eq!(
        h.sendto_path(cl, b"x", 0, "/run/bads.sock"),
        neg(Errno::ProtoType)
    );
    h.close(bad);
    let cl2 = h.socket(SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.bind_path(cl2, "/run/dgc.sock"), 0);
    assert_eq!(h.sendto_path(cl2, b"ping", 0, "/run/dg.sock"), 4);
    let (r, data, addr) = h.recv_from(srv, 10, 0, 6, 6);
    assert_eq!((r, data.as_slice()), (4, b"ping".as_slice()));
    let (raw, out_len) = addr.unwrap();
    assert_eq!(out_len, H::path_len("/run/dgc.sock"));
    assert_eq!(raw, vec![1, 0, b'/', b'r', b'u', b'n']);
    // recvfrom NULL source address leaves the addrlen pointer untouched.
    h.sendto_path(cl2, b"hi", 0, "/run/dg.sock");
    h.mem.write(LENPTR, &77u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(Sysno::Recvfrom, [srv as u64, OUT, 2, 0, 0, LENPTR]),
        2
    );
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        77
    );

    // Connected datagram: send without destination, reconnect, explicit
    // destination, peer close -> ECONNREFUSED then ENOTCONN.
    assert_eq!(h.connect_path(cl2, "/run/dg.sock"), 0);
    assert_eq!(h.sendto_raw(cl2, b"conn", 0, None), 4);
    assert_eq!(h.recv_from(srv, 10, 0, 0, 0).0, 4);
    assert_eq!(h.sendto_path(srv, b"reply", 0, "/run/dgc.sock"), 5);
    let (r, data, _) = h.recv_from(cl2, 10, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (5, b"reply".as_slice()));
    h.close(srv);
    assert_eq!(
        h.sendto_raw(cl2, b"x", MSG_DONTWAIT, None),
        neg(Errno::ConnRefused)
    );
    assert_eq!(h.getname(cl2, true, 160, 160).unwrap_err(), Errno::NotConn);
    assert_eq!(
        h.sendto_raw(cl2, b"x", MSG_DONTWAIT, None),
        neg(Errno::NotConn)
    );
    // Unconnected shutdown WR blocks later sends; shutdown RD keeps packets.
    let (a, b) = h.socketpair_flags(SOCK_DGRAM, SOCK_NONBLOCK);
    h.sendto_raw(a, b"data", 0, None);
    assert_eq!(
        h.sys(Sysno::Shutdown, [a as u64, u64::from(SHUT_WR), 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.sendto_raw(a, b"z", MSG_DONTWAIT, None), neg(Errno::Pipe));
    assert_eq!(h.recv_from(b, 4, 0, 0, 0).1.as_slice(), b"data".as_slice());
    assert_eq!(
        h.sys(Sysno::Shutdown, [b as u64, u64::from(SHUT_RD), 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2005);
    // Linux AF_UNIX keeps the SHUT_RD poll mask but empty recv is EAGAIN
    // (the peer is rejected with EPIPE so no read can become ready).
    let (r, _, _) = h.recv_from(b, 8, MSG_DONTWAIT, 0, 0);
    assert_eq!(r, neg(Errno::Again));
    assert_eq!(
        h.sendto_raw(a, b"z", MSG_DONTWAIT | MSG_NOSIGNAL, None),
        neg(Errno::Pipe)
    );
    assert_eq!(h.sendto_raw(a, b"x", MSG_DONTWAIT, None), neg(Errno::Pipe));
    h.close(a);
    h.close(b);
    let (da, db) = h.socketpair_flags(SOCK_DGRAM, SOCK_NONBLOCK);
    assert_eq!(
        h.sys(
            Sysno::Shutdown,
            [da as u64, u64::from(SHUT_RDWR), 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(h.poll_socket(da, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    assert_eq!(h.poll_socket(db, 4), 4);
    assert_eq!(
        h.sendto_raw(db, b"x", MSG_DONTWAIT | MSG_NOSIGNAL, None),
        neg(Errno::Pipe)
    );
    assert_eq!(h.recv_from(da, 8, MSG_DONTWAIT, 0, 0).0, neg(Errno::Again));
    h.close(da);
    h.close(db);
    h.close(cl);
    h.close(cl2);
}

#[test]
fn blocking_socket_waits_wake_and_snapshot_reasons() {
    use dinoe_kernel::BlockReason;
    let mut h = setup();
    // 1. Blocking recv wakes when the other thread writes.
    let (a, b) = h.socketpair_flags(SOCK_STREAM, 0);
    let clone = h.clone_thread(1);
    assert_eq!(clone.child_tid, 2);
    let (outcome, _) = h.call_raw(1, Sysno::Recvfrom, [b as u64, OUT, 5, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::SocketRead { .. })
    ));
    let hello = h.scratch(b"hello");
    let (outcome, sent) = h.call_raw(2, Sysno::Sendto, [a as u64, hello, 5, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(sent, 5);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(h.k.thread(1).unwrap().retry_syscall);
    let (outcome, ret) = h.call_raw(1, Sysno::Recvfrom, [b as u64, OUT, 5, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, 5);
    assert_eq!(h.mem.read(OUT, 5).unwrap(), b"hello");

    // 2. Blocking accept wakes when the other thread connects.
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv, "/run/blk.sock"), 0);
    assert_eq!(h.listen(srv, 1), 0);
    let (outcome, _) = h.call_raw(2, Sysno::Accept4, [srv as u64, 0, 0, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(matches!(
        h.k.thread(2).unwrap().blocked,
        Some(BlockReason::SocketAccept { .. })
    ));
    let cl = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(cl, "/run/blk.sock"), 0);
    h.k.poll_wakeups();
    assert!(h.k.thread(2).unwrap().blocked.is_none());
    let (outcome, accepted) = h.call_raw(2, Sysno::Accept4, [srv as u64, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert!(accepted >= 3);
    h.close(accepted);
    h.close(cl);
    h.close(srv);

    // 3. Full-backlog connect blocks; accept frees a slot.
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv, "/run/full.sock"), 0);
    assert_eq!(h.listen(srv, 0), 0, "effective capacity = backlog + 1 = 1");
    let c1 = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(c1, "/run/full.sock"), 0);
    let c2 = h.socket(SOCK_STREAM, 0);
    let (p, l) = h.addr(b"/run/full.sock", AF_UNIX as u16, None);
    let (outcome, _) = h.call_raw(2, Sysno::Connect, [c2 as u64, p, u64::from(l), 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(matches!(
        h.k.thread(2).unwrap().blocked,
        Some(BlockReason::SocketConnect { .. })
    ));
    let (outcome, a1) = h.call_raw(1, Sysno::Accept4, [srv as u64, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert!(a1 >= 3);
    h.k.poll_wakeups();
    assert!(h.k.thread(2).unwrap().blocked.is_none());
    let (p, l) = h.addr(b"/run/full.sock", AF_UNIX as u16, None);
    let (outcome, ret) = h.call_raw(2, Sysno::Connect, [c2 as u64, p, u64::from(l), 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, 0);
    h.close(a1);
    h.close(c1);
    h.close(c2);
    h.close(srv);

    // 4. Blocking accept on closed listener while fd is closed by another
    // thread follows the existing descriptor-number retry contract (EBADF).
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv, "/run/cls.sock"), 0);
    assert_eq!(h.listen(srv, 0), 0);
    let (outcome, _) = h.call_raw(1, Sysno::Accept4, [srv as u64, 0, 0, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(h.k.sockets().values().any(|s| s.refs >= 2));
    let (closed, ret) = h.call_raw(2, Sysno::Close, [srv as u64, 0, 0, 0, 0, 0]);
    assert_eq!(closed, SyscallOutcome::Completed);
    assert_eq!(ret, 0);
    h.k.poll_wakeups();
    // The pinned listener keeps the intermediate state valid; retrying on the
    // closed descriptor returns EBADF under the existing retry contract.
    let (outcome, ret) = h.call_raw(1, Sysno::Accept4, [srv as u64, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, neg(Errno::BadF));

    // 5. Blocking stream write waits for the full small write and wakes on drain.
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    let mut filled = 0usize;
    loop {
        let r = h.sendto_raw(a, &vec![b'x'; 65536], MSG_DONTWAIT | MSG_NOSIGNAL, None);
        if r < 0 {
            assert_eq!(r, neg(Errno::Again));
            break;
        }
        filled += r as usize;
    }
    assert_eq!(filled, SOCKET_STREAM_BUFFER_BYTES);
    h.set_nonblock(a, false);
    let (r, _, _) = h.recv_from(b, 4, 0, 0, 0);
    assert_eq!(r, 4);
    let payload = h.scratch(b"0123456789");
    let (outcome, _) = h.call_raw(1, Sysno::Sendto, [a as u64, payload, 10, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::SocketWrite { needed: 10, .. })
    ));
    let (recv_outcome, recv_ret) = h.call_raw(2, Sysno::Recvfrom, [b as u64, OUT, 10, 0, 0, 0]);
    assert_eq!(recv_outcome, SyscallOutcome::Completed);
    assert_eq!(recv_ret, 10);
    h.k.poll_wakeups();
    let ptr = h.scratch(b"0123456789");
    let (outcome, ret) = h.call_raw(1, Sysno::Sendto, [a as u64, ptr, 10, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, 10);
    let (recv_outcome, recv_ret) = h.call_raw(2, Sysno::Recvfrom, [b as u64, OUT, 10, 0, 0, 0]);
    assert_eq!(recv_outcome, SyscallOutcome::Completed);
    assert_eq!(recv_ret, 10);

    // 6. Blocking datagram send waits for queue space.
    let (a, b) = h.socketpair_flags(SOCK_DGRAM, SOCK_NONBLOCK);
    for _ in 0..SOCKET_PACKET_QUEUE_PACKETS {
        assert_eq!(h.sendto_raw(a, b"p", 0, None), 1);
    }
    h.set_nonblock(a, false);
    let ptr = h.scratch(b"Q");
    let (outcome, _) = h.call_raw(1, Sysno::Sendto, [a as u64, ptr, 1, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::SocketWrite { needed: 1, .. })
    ));
    let (recv_outcome, recv_ret) = h.call_raw(2, Sysno::Recvfrom, [b as u64, OUT, 1, 0, 0, 0]);
    assert_eq!(recv_outcome, SyscallOutcome::Completed);
    assert_eq!(recv_ret, 1);
    h.k.poll_wakeups();
    let ptr = h.scratch(b"Q");
    let (outcome, ret) = h.call_raw(1, Sysno::Sendto, [a as u64, ptr, 1, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, 1);

    // 7. Signal wakeup clears a blocked socket wait (EINTR is produced by core
    // signal delivery; kernel state after clear remains retryable/snapshotable).
    let (a, b) = h.socketpair_flags(SOCK_STREAM, 0);
    let (outcome, _) = h.call_raw(1, Sysno::Recvfrom, [b as u64, OUT, 3, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    h.k.raise_thread_signal(1, 10).unwrap();
    assert!(h.k.has_deliverable_signal(1));
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    h.close(a);
    h.close(b);
}

#[test]
fn socket_poll_epoll_readiness_and_reset() {
    use dinoe_kernel::epoll::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
    let mut h = setup();
    // epoll over a listener and a connected stream pair.
    let ep = h.sys(Sysno::EpollCreate1, [u64::from(O_CLOEXEC), 0, 0, 0, 0, 0]);
    assert!(ep >= 0);
    let srv = h.socket(SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.bind_path(srv, "/run/ep.sock"), 0);
    assert_eq!(h.listen(srv, 1), 0);
    let ev_addr = DATA + 0x7100;
    let mut ev = [0u8; 16];
    ev[0..4].copy_from_slice(&EPOLLIN.to_le_bytes());
    ev[8..16].copy_from_slice(&0x11u64.to_le_bytes());
    h.mem.write(ev_addr, &ev).unwrap();
    assert_eq!(
        h.sys(Sysno::EpollCtl, [ep as u64, 1, srv as u64, ev_addr, 0, 0]),
        0
    );
    let out_ev = DATA + 0x7200;
    let ret = h.sys(Sysno::EpollPwait, [ep as u64, out_ev, 1, 0, 0, 0]);
    assert_eq!(ret, 0, "empty listener is not readable");
    let cl = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(cl, "/run/ep.sock"), 0);
    let ret = h.sys(Sysno::EpollPwait, [ep as u64, out_ev, 1, 0, 0, 0]);
    assert_eq!(ret, 1);
    let raw = h.mem.read(out_ev, 16).unwrap();
    assert_ne!(
        u32::from_le_bytes(raw[0..4].try_into().unwrap()) & EPOLLIN,
        0
    );
    assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 0x11);
    let accepted = h.accept4(srv, SOCK_NONBLOCK);
    assert!(accepted >= 0);
    // Stream pair epoll: writable initially, data makes readable, full buffer
    // clears EPOLLOUT, EOF sets EPOLLIN|EPOLLRDHUP.
    let (a, b) = h.socketpair_flags(SOCK_STREAM, SOCK_NONBLOCK);
    let ep2 = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(ep2 >= 0);
    let mut ev = [0u8; 16];
    ev[0..4].copy_from_slice(&(EPOLLIN | EPOLLOUT | EPOLLRDHUP).to_le_bytes());
    ev[8..16].copy_from_slice(&7u64.to_le_bytes());
    h.mem.write(ev_addr, &ev).unwrap();
    assert_eq!(
        h.sys(Sysno::EpollCtl, [ep2 as u64, 1, a as u64, ev_addr, 0, 0]),
        0
    );
    let ret = h.sys(Sysno::EpollPwait, [ep2 as u64, out_ev, 1, 0, 0, 0]);
    assert_eq!(ret, 1);
    let raw = h.mem.read(out_ev, 16).unwrap();
    let events = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    assert_eq!(events & (EPOLLIN | EPOLLOUT | EPOLLRDHUP), EPOLLOUT);
    h.sendto_raw(b, b"Z", 0, None);
    let ret = h.sys(Sysno::EpollPwait, [ep2 as u64, out_ev, 1, 0, 0, 0]);
    assert_eq!(ret, 1);
    let events = u32::from_le_bytes(h.mem.read(out_ev, 4).unwrap().try_into().unwrap());
    assert_ne!(events & (EPOLLIN | EPOLLOUT), 0);
    // Drain a's receive side, then fill its peer b's receive queue so a's
    // write side is no longer ready.
    assert_eq!(h.recv_from(a, 1, 0, 0, 0).0, 1);
    let mut total = 0usize;
    loop {
        let r = h.sendto_raw(a, &vec![b'x'; 65536], MSG_DONTWAIT, None);
        if r < 0 {
            break;
        }
        total += r as usize;
    }
    assert_eq!(total, SOCKET_STREAM_BUFFER_BYTES);
    let ret = h.sys(Sysno::EpollPwait, [ep2 as u64, out_ev, 1, 0, 0, 0]);
    assert_eq!(ret, 0);
    h.close(b);
    let ret = h.sys(Sysno::EpollPwait, [ep2 as u64, out_ev, 1, 0, 0, 0]);
    assert_eq!(ret, 1);
    let events = u32::from_le_bytes(h.mem.read(out_ev, 4).unwrap().try_into().unwrap());
    assert_ne!(events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP | EPOLLERR), 0);
    h.close(a);
    h.close(cl);
    h.close(ep);
    h.close(ep2);
    h.close(srv);
    h.close(accepted);

    // Listener reset when closed with a queued client.
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv, "/run/reset.sock"), 0);
    assert_eq!(h.listen(srv, 1), 0);
    let cl = h.socket(SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_path(cl, "/run/reset.sock"), 0);
    h.close(srv);
    assert_eq!(h.poll_socket(cl, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x201d);
    assert_eq!(h.sendto_raw(cl, b"x", MSG_NOSIGNAL, None), neg(Errno::Pipe));
    let (r, _, _) = h.recv_from(cl, 10, 0, 0, 0);
    assert_eq!(r, neg(Errno::ConnReset));
    let (r, _, _) = h.recv_from(cl, 10, 0, 0, 0);
    assert_eq!(r, 0);
    h.close(cl);
}

#[test]
fn socket_option_matrix_and_socket_path_open_error() {
    let mut h = setup();
    let (a, b) = h.socketpair_flags(SOCK_STREAM, 0);
    let gs = |h: &mut H, level: u32, opt: u32, len: u32, ptr: u64| -> i64 {
        h.mem.write(LENPTR, &len.to_le_bytes()).unwrap();
        h.sys(
            Sysno::Getsockopt,
            [a as u64, u64::from(level), u64::from(opt), ptr, LENPTR, 0],
        )
    };
    // Truncated option copies report the copied length, not ERANGE.
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_TYPE, 0, OUT), 0);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        0
    );
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_TYPE, 2, OUT), 0);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        2
    );
    assert_eq!(h.mem.read(OUT, 2).unwrap(), vec![1, 0]);
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_TYPE, 64, OUT), 0);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        4
    );
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_PEERCRED, 5, OUT), 0);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        5
    );
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_PEERCRED, 64, OUT), 0);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        12
    );
    // Unsupported options and levels.
    assert_eq!(
        gs(&mut h, SOL_SOCKET, 9999, 64, OUT),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(gs(&mut h, 2, SO_TYPE, 64, OUT), neg(Errno::NotSup));
    assert_eq!(gs(&mut h, 0, SO_TYPE, 64, OUT), neg(Errno::NotSup));
    // NULL optlen pointer/value and zero-length copy semantics.
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [a as u64, 1, u64::from(SO_TYPE), OUT, 0, 0]
        ),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [a as u64, 1, u64::from(SO_TYPE), 0, LENPTR, 0]
        ),
        neg(Errno::Fault)
    );
    h.mem.write(LENPTR, &0u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [a as u64, 1, u64::from(SO_TYPE), 0, LENPTR, 0]
        ),
        0,
        "zero-length option with NULL value pointer succeeds"
    );
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [a as u64, 1, u64::from(SO_TYPE), 0, 0, 0]
        ),
        neg(Errno::Fault)
    );

    // setsockopt validation order: optlen < 4 -> EINVAL, NULL value -> EFAULT.
    let val = h.scratch(&1i32.to_le_bytes());
    let set = |h: &mut H, level: u32, opt: u32, ptr: u64, len: u64| -> i64 {
        h.sys(
            Sysno::Setsockopt,
            [a as u64, u64::from(level), u64::from(opt), ptr, len, 0],
        )
    };
    assert_eq!(
        set(&mut h, SOL_SOCKET, SO_REUSEADDR, val, 0),
        neg(Errno::Inval)
    );
    assert_eq!(
        set(&mut h, SOL_SOCKET, SO_REUSEADDR, val, 2),
        neg(Errno::Inval)
    );
    assert_eq!(
        set(&mut h, SOL_SOCKET, SO_REUSEADDR, 0, 4),
        neg(Errno::Fault)
    );
    assert_eq!(set(&mut h, SOL_SOCKET, SO_REUSEADDR, val, 4), 0);
    assert_eq!(set(&mut h, SOL_SOCKET, SO_REUSEADDR, val, 8), 0);
    assert_eq!(set(&mut h, SOL_SOCKET, SO_PASSCRED, val, 4), 0);
    assert_eq!(set(&mut h, SOL_SOCKET, SO_SNDBUF, val, 4), 0);
    assert_eq!(set(&mut h, SOL_SOCKET, SO_RCVBUF, val, 4), 0);
    assert_eq!(
        set(&mut h, SOL_SOCKET, SO_TYPE, val, 4),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(
        set(&mut h, SOL_SOCKET, SO_PEERCRED, val, 4),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(
        set(&mut h, SOL_SOCKET, SO_ERROR, val, 4),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(
        set(&mut h, SOL_SOCKET, 9999, val, 4),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(set(&mut h, 2, SO_TYPE, val, 4), neg(Errno::NotSup));
    assert_eq!(set(&mut h, 2, SO_TYPE, val, 0), neg(Errno::Inval));
    // Set flags read back and buffers stay fixed.
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_REUSEADDR, 64, OUT), 0);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), 1i32.to_le_bytes());
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_PASSCRED, 64, OUT), 0);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), 1i32.to_le_bytes());
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_SNDBUF, 64, OUT), 0);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), 65536i32.to_le_bytes());
    assert_eq!(gs(&mut h, SOL_SOCKET, SO_RCVBUF, 64, OUT), 0);
    assert_eq!(h.mem.read(OUT, 4).unwrap(), 65536i32.to_le_bytes());
    // Socket syscalls report ENOTSOCK on a socketpair fd closed then reused?
    // Opening a pathname socket with openat fails with ENXIO.
    let s = h.socket(SOCK_DGRAM, 0);
    assert_eq!(h.bind_path(s, "/run/open.sock"), 0);
    let p = h.cstr("/run/open.sock");
    let r = h.sys(
        Sysno::Openat,
        [AT_FDCWD as u64, p, u64::from(O_RDONLY), 0, 0, 0],
    );
    assert_eq!(r, neg(Errno::NoXio));
    h.close(s);
    h.close(a);
    h.close(b);
}

#[test]
fn blocking_connect_wakes_on_listener_close_or_unlink() {
    use dinoe_kernel::BlockReason;
    let mut h = setup();
    let _ = h.clone_thread(1);
    // Closing the listener (path remains) wakes a blocked connect with
    // ECONNREFUSED.
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv, "/run/fullclose.sock"), 0);
    assert_eq!(h.listen(srv, 0), 0);
    let c1 = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(c1, "/run/fullclose.sock"), 0);
    let c2 = h.socket(SOCK_STREAM, 0);
    let (p, l) = h.addr(b"/run/fullclose.sock", AF_UNIX as u16, None);
    let (outcome, _) = h.call_raw(2, Sysno::Connect, [c2 as u64, p, u64::from(l), 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(matches!(
        h.k.thread(2).unwrap().blocked,
        Some(BlockReason::SocketConnect { .. })
    ));
    h.close(srv);
    assert!(
        h.k.thread(2).unwrap().blocked.is_some(),
        "wait is poll-driven"
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(2).unwrap().blocked.is_none());
    let (p, l) = h.addr(b"/run/fullclose.sock", AF_UNIX as u16, None);
    let (outcome, ret) = h.call_raw(2, Sysno::Connect, [c2 as u64, p, u64::from(l), 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, neg(Errno::ConnRefused));
    h.close(c1);
    h.close(c2);

    // Unlinking the listener path before closing yields ENOENT on retry.
    let srv = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.bind_path(srv, "/run/fullunlink.sock"), 0);
    assert_eq!(h.listen(srv, 0), 0);
    let c1 = h.socket(SOCK_STREAM, 0);
    assert_eq!(h.connect_path(c1, "/run/fullunlink.sock"), 0);
    let c2 = h.socket(SOCK_STREAM, 0);
    let (p, l) = h.addr(b"/run/fullunlink.sock", AF_UNIX as u16, None);
    let (outcome, _) = h.call_raw(2, Sysno::Connect, [c2 as u64, p, u64::from(l), 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    let del = h.cstr("/run/fullunlink.sock");
    assert_eq!(
        h.sys(Sysno::Unlinkat, [AT_FDCWD as u64, del, 0, 0, 0, 0]),
        0
    );
    h.close(srv);
    h.k.poll_wakeups();
    let (p, l) = h.addr(b"/run/fullunlink.sock", AF_UNIX as u16, None);
    let (outcome, ret) = h.call_raw(2, Sysno::Connect, [c2 as u64, p, u64::from(l), 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(ret, neg(Errno::NoEnt));
    h.close(c1);
    h.close(c2);
}

#[test]
fn blocked_socket_read_interrupted_by_signal_returns_eintr_and_releases_pin() {
    use dinoe_kernel::process::SignalDelivery;
    let mut h = setup();
    let (a, b) = h.socketpair_flags(SOCK_STREAM, 0);
    let act_addr = DATA + 0x7400;
    let mut act = [0u8; 32];
    act[0..8].copy_from_slice(&(CODE + 0x100).to_le_bytes());
    act[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    act[16..24].copy_from_slice(&(CODE + 0x200).to_le_bytes());
    h.mem.write(act_addr, &act).unwrap();
    assert_eq!(h.sys(Sysno::RtSigaction, [10, act_addr, 0, 8, 0, 0]), 0);
    let (outcome, _) = h.call_raw(1, Sysno::Recvfrom, [b as u64, OUT, 4, 0, 0, 0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked));
    assert!(h.k.sockets().values().any(|s| s.refs >= 2));
    h.k.raise_signal(1, 10).unwrap();
    assert!(h.k.has_deliverable_signal(1));
    assert!(!h.k.take_syscall_retry(1));
    let delivery = h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem);
    assert_eq!(delivery, SignalDelivery::Handled);
    assert_eq!(h.cpu.pc(), CODE + 0x100);
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    // Signal delivery released the blocked-read pin (only the two fds remain).
    assert_eq!(h.k.sockets().values().map(|s| s.refs).sum::<u32>(), 2);
    assert_eq!(h.k.validate_socket_state(), Ok(()));
    // Returning from the handler completes the interrupted syscall with EINTR.
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::RtSigreturn.as_u64());
    let pages = h.mem.page_count();
    let outcome = h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages);
    assert_eq!(outcome, SyscallOutcome::Sigreturn);
    assert_eq!(h.cpu.pc(), CODE + 4);
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::Intr));
    assert_eq!(h.k.validate_socket_state(), Ok(()));
    h.close(a);
    h.close(b);
}

#[test]
fn socket_fds_fork_refcounts_and_proc_fd_links() {
    let mut h = setup();
    let (a, b) = h.socketpair_flags(SOCK_STREAM | SOCK_NONBLOCK, 0);
    let outcome = h.call(Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    let SyscallOutcome::Clone(clone) = outcome else {
        panic!("expected fork, got {outcome:?}");
    };
    assert_eq!(clone.child_tid, 2);
    assert_eq!(clone.tgid, 2);
    assert_eq!(
        h.k.sockets().values().map(|s| s.refs).sum::<u32>(),
        4,
        "fork clones both socket descriptors"
    );
    assert_eq!(h.k.validate_socket_state(), Ok(()));
    // Child uses its inherited descriptor to send; parent reads it.
    let payload = h.scratch(b"fork");
    let (outcome, sent) = h.call_raw(2, Sysno::Sendto, [a as u64, payload, 4, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(sent, 4);
    let (r, data, _) = h.recv_from(b, 8, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (4, b"fork".as_slice()));
    // Child closes its copies; parent's refs remain one each.
    for fd in [a, b] {
        let (outcome, r) = h.call_raw(2, Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(outcome, SyscallOutcome::Completed);
        assert_eq!(r, 0);
    }
    assert_eq!(h.k.sockets().values().map(|s| s.refs).sum::<u32>(), 2);
    assert_eq!(h.k.validate_socket_state(), Ok(()));
    assert_eq!(h.sendto_raw(a, b"ok", 0, None), 2);
    let (r, data, _) = h.recv_from(b, 4, 0, 0, 0);
    assert_eq!((r, data.as_slice()), (2, b"ok".as_slice()));

    // /proc/self/fd/<n> reports socket:[id] and fdinfo reports shared flags.
    let link_path = h.cstr(&format!("/proc/self/fd/{a}"));
    let link_buf = DATA + 0x7500;
    let len = h.sys(
        Sysno::Readlinkat,
        [AT_FDCWD as u64, link_path, link_buf, 64, 0, 0],
    );
    assert!(len > 0);
    let link = h.mem.read(link_buf, len as usize).unwrap();
    let link = String::from_utf8(link).unwrap();
    assert!(link.starts_with("socket:["), "{link:?}");
    assert!(link.ends_with(']'), "{link:?}");
    let info_path = h.cstr(&format!("/proc/self/fdinfo/{a}"));
    let info_fd = h.sys(
        Sysno::Openat,
        [AT_FDCWD as u64, info_path, u64::from(O_RDONLY), 0, 0, 0],
    );
    assert!(info_fd >= 0);
    let n = h.sys(Sysno::Read, [info_fd as u64, OUT, 128, 0, 0, 0]);
    assert!(n > 0);
    let text = String::from_utf8(h.mem.read(OUT, n as usize).unwrap()).unwrap();
    assert!(text.contains("flags:\t04002"), "{text:?}");
    assert_eq!(h.sys(Sysno::Close, [info_fd as u64, 0, 0, 0, 0, 0]), 0);
    h.close(a);
    h.close(b);
}

#[test]
fn socket_cloexec_descriptor_closed_on_exec_success() {
    let mut h = setup();
    let (a, b) = h.socketpair_flags(SOCK_STREAM, 0);
    assert_eq!(h.fcntl(a, 2, 1), 0, "set FD_CLOEXEC");
    let tid = h.k.on_exec_success(1, HEAP, &mut h.mem).unwrap();
    assert_eq!(tid, 1);
    assert_eq!(
        h.sys(Sysno::Fcntl, [a as u64, 3, 0, 0, 0, 0]),
        neg(Errno::BadF),
        "CLOEXEC socket closed by exec"
    );
    assert_eq!(h.fcntl(b, 3, 0), i64::from(O_RDWR));
    assert_eq!(h.poll_socket(b, 1 | 4 | 0x10 | POLLRDHUP_TEST), 0x2015);
    assert_eq!(h.k.validate_socket_state(), Ok(()));
    h.close(b);
}

#[test]
fn epoll_rdhup_still_maps_pipe_hup() {
    use dinoe_kernel::epoll::{EPOLLHUP, EPOLLIN, EPOLLRDHUP};
    let mut h = setup();
    let pipe = DATA + 0x7800;
    assert_eq!(h.sys(Sysno::Pipe2, [pipe, 0, 0, 0, 0, 0]), 0);
    let raw = h.mem.read(pipe, 8).unwrap();
    let read_fd = i32::from_le_bytes(raw[0..4].try_into().unwrap()) as i64;
    let write_fd = i32::from_le_bytes(raw[4..8].try_into().unwrap()) as i64;
    let ep = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(ep >= 0);
    let ev_addr = DATA + 0x7900;
    let out_ev = DATA + 0x7a00;
    let mut ev = [0u8; 16];
    ev[0..4].copy_from_slice(&(EPOLLIN | EPOLLRDHUP).to_le_bytes());
    ev[8..16].copy_from_slice(&9u64.to_le_bytes());
    h.mem.write(ev_addr, &ev).unwrap();
    assert_eq!(
        h.sys(
            Sysno::EpollCtl,
            [ep as u64, 1, read_fd as u64, ev_addr, 0, 0]
        ),
        0
    );
    h.close(write_fd);
    assert_eq!(h.sys(Sysno::EpollPwait, [ep as u64, out_ev, 1, 0, 0, 0]), 1);
    let events = u32::from_le_bytes(h.mem.read(out_ev, 4).unwrap().try_into().unwrap());
    assert_ne!(events & EPOLLHUP, 0, "pipe write close reports HUP");
    assert_ne!(
        events & EPOLLRDHUP,
        0,
        "EPOLLRDHUP still maps HUP for non-socket targets"
    );
    h.close(read_fd);
    h.close(ep);
}
