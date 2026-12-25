use dinoe_abi::errno::Errno;
use dinoe_abi::socket::*;
use dinoe_abi::sysno::Sysno;
use dinoe_abi::{AT_FDCWD, PAGE_SIZE};
use dinoe_cpu::CpuState;
use dinoe_kernel::net::NET_STREAM_BUFFER_BYTES;
use dinoe_kernel::process::{BlockReason, SIGPIPE};
use dinoe_kernel::vfs::{MemFs, Timestamp};
use dinoe_kernel::{
    Kernel, Limits, NetError, NetIp, NetState, NetworkCompletion, NetworkEndpoint, NetworkPolicy,
    NetworkRequest, SyscallOutcome,
};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const LENPTR: u64 = DATA + 0x6000;
const HEAP: u64 = 0x4_0000;
const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLL_MASK: i16 = POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP;
const POLLRDHUP: i16 = 0x2000;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

fn v4(ip: &str, port: u16) -> NetworkEndpoint {
    NetworkEndpoint::from_ip(ip.parse().unwrap(), port)
}

fn v6(ip: &str, port: u16) -> NetworkEndpoint {
    NetworkEndpoint::from_ip(ip.parse().unwrap(), port)
}

fn policy_v4(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap()
}

fn sockaddr_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&(AF_INET as u16).to_le_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&ip);
    out.extend_from_slice(&[0u8; 8]);
    out
}

fn sockaddr_v6(ip: [u8; 16], port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&(AF_INET6 as u16).to_le_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&ip);
    out.extend_from_slice(&[0u8; 4]);
    out
}

fn v6_loopback() -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[15] = 1;
    ip
}

fn v6_mapped(a: [u8; 4]) -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12..16].copy_from_slice(&a);
    ip
}

fn fs_fixture() -> MemFs {
    let mut fs = MemFs::with_default_devices();
    fs.add_dir("/run").unwrap();
    fs.set_mode("/run", 0o777, Timestamp::INITIAL).unwrap();
    fs
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup(policy: NetworkPolicy) -> H {
    setup_with_limits(policy, Limits::default())
}

fn setup_with_limits(policy: NetworkPolicy, limits: Limits) -> H {
    let mut k = Kernel::new(fs_fixture(), Vec::new(), HEAP, limits, 7);
    k.set_network_policy(policy).unwrap();
    let mut mem = GuestMemory::new();
    mem.map(DATA, 64 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k,
        cpu: CpuState::new(CODE, DATA + 0xf000),
        mem,
        next: 0,
    }
}

impl H {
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
        let addr = SCRATCH + (self.next % 24) as u64 * 0x180;
        self.next += 1;
        self.mem.write(addr, bytes).unwrap();
        addr
    }

    fn socket(&mut self, domain: u32, typ: u32, proto: u32) -> i64 {
        self.sys(
            Sysno::Socket,
            [u64::from(domain), u64::from(typ), u64::from(proto), 0, 0, 0],
        )
    }

    fn net_socket(&mut self) -> i64 {
        self.socket(AF_INET, SOCK_STREAM, 0)
    }

    fn close(&mut self, fd: i64) {
        assert_eq!(self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }

    fn connect(&mut self, fd: i64, raw: &[u8]) -> SyscallOutcome {
        let addr = self.scratch(raw);
        self.call(Sysno::Connect, [fd as u64, addr, raw.len() as u64, 0, 0, 0])
    }

    fn connect_sys(&mut self, fd: i64, raw: &[u8]) -> i64 {
        assert_eq!(self.connect(fd, raw), SyscallOutcome::Completed);
        self.cpu.reg(0) as i64
    }

    fn pending(&self) -> Vec<NetworkRequest> {
        self.k.pending_network_requests()
    }

    fn complete(&mut self, completion: NetworkCompletion) -> Result<bool, String> {
        self.k.complete_network_request(completion)
    }

    fn connect_ok(&mut self, fd: i64, raw: &[u8], local: NetworkEndpoint) -> u64 {
        let outcome = self.connect(fd, raw);
        let was_blocked = match outcome {
            SyscallOutcome::Completed => {
                assert_eq!(self.cpu.reg(0) as i64, neg(Errno::InProgress));
                false
            }
            SyscallOutcome::Blocked => true,
            other => panic!("unexpected connect outcome {other:?}"),
        };
        let req = self
            .pending()
            .into_iter()
            .find(|r| matches!(r, NetworkRequest::Connect { .. }))
            .expect("connect request");
        let request_id = req.request_id();
        assert!(
            self.complete(NetworkCompletion::Connect {
                request_id,
                result: Ok(local),
            })
            .unwrap()
        );
        self.k.poll_wakeups();
        if was_blocked {
            let addr = self.scratch(raw);
            assert_eq!(
                self.call(Sysno::Connect, [fd as u64, addr, raw.len() as u64, 0, 0, 0]),
                SyscallOutcome::Completed
            );
            assert_eq!(self.cpu.reg(0), 0, "blocked connect retry succeeds");
        }
        request_id
    }

    fn recv_req(&self) -> (u64, u64, u32) {
        match self
            .pending()
            .into_iter()
            .find(|r| matches!(r, NetworkRequest::Recv { .. }))
            .expect("recv request")
        {
            NetworkRequest::Recv {
                request_id,
                socket_id,
                max_len,
            } => (request_id, socket_id, max_len),
            _ => unreachable!(),
        }
    }

    fn send_req(&self) -> (u64, Vec<u8>) {
        match self
            .pending()
            .into_iter()
            .find(|r| matches!(r, NetworkRequest::Send { .. }))
            .expect("send request")
        {
            NetworkRequest::Send {
                request_id, data, ..
            } => (request_id, data),
            _ => unreachable!(),
        }
    }

    fn revents(&mut self, fd: i64, events: i16) -> i16 {
        let fds = self.scratch(&[0u8; 8]);
        let timeout = self.scratch(&[0u8; 16]);
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
        raw[4..6].copy_from_slice(&events.to_le_bytes());
        self.mem.write(fds, &raw).unwrap();
        let r = self.sys(Sysno::Ppoll, [fds, 1, timeout, 0, 0, 0]);
        let revents = {
            let out = self.mem.read(fds, 8).unwrap();
            i16::from_le_bytes([out[6], out[7]])
        };
        assert_eq!(r, i64::from(revents != 0));
        revents
    }

    fn getsockopt(
        &mut self,
        fd: i64,
        level: u32,
        opt: u32,
        cap: u32,
    ) -> Result<(Vec<u8>, u32), Errno> {
        let val = DATA + 0x8000;
        self.mem.write(val, &[0xa5u8; 64]).unwrap();
        self.mem.write(LENPTR, &cap.to_le_bytes()).unwrap();
        let r = self.sys(
            Sysno::Getsockopt,
            [fd as u64, u64::from(level), u64::from(opt), val, LENPTR, 0],
        );
        if r < 0 {
            return Err(Errno::from_return_value(r).unwrap());
        }
        let len = u32::from_le_bytes(self.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
        Ok((self.mem.read(val, len as usize).unwrap().to_vec(), len))
    }

    fn setsockopt(&mut self, fd: i64, level: u32, opt: u32, raw: &[u8]) -> i64 {
        let val = self.scratch(raw);
        self.sys(
            Sysno::Setsockopt,
            [
                fd as u64,
                u64::from(level),
                u64::from(opt),
                val,
                raw.len() as u64,
                0,
            ],
        )
    }

    fn getname(&mut self, fd: i64, peer: bool, cap: u32) -> Result<(Vec<u8>, u32), Errno> {
        let out = DATA + 0x9000;
        self.mem.write(out, &[0xccu8; 64]).unwrap();
        self.mem.write(LENPTR, &cap.to_le_bytes()).unwrap();
        let nr = if peer {
            Sysno::Getpeername
        } else {
            Sysno::Getsockname
        };
        let r = self.sys(nr, [fd as u64, out, LENPTR, 0, 0, 0]);
        if r < 0 {
            return Err(Errno::from_return_value(r).unwrap());
        }
        let len = u32::from_le_bytes(self.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
        Ok((
            self.mem.read(out, cap.min(len) as usize).unwrap().to_vec(),
            len,
        ))
    }
}

#[test]
fn socket_creation_validation_family_type_protocol_and_limits() {
    let mut h = setup(NetworkPolicy::new());
    let fd = h.socket(AF_INET, SOCK_STREAM, 0);
    assert_eq!(fd, 3);
    let fstat = |h: &mut H, fd: i64| -> (u32, u64) {
        let buf = DATA + 0x7000;
        assert_eq!(h.sys(Sysno::Fstat, [fd as u64, buf, 0, 0, 0, 0]), 0);
        let raw = h.mem.read(buf, 128).unwrap();
        let mode = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let ino = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        (mode, ino)
    };
    let (mode, ino) = fstat(&mut h, fd);
    assert_eq!(mode & S_IFMT, S_IFSOCK);
    assert_eq!(ino, 0x800 + 1);
    assert_eq!(h.k.net_sockets()[&1].domain, dinoe_kernel::NetDomain::Ipv4);
    assert_eq!(
        h.sys(Sysno::Lseek, [fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::SPipe)
    );
    // M3h2c: TCP bind requires an explicit inbound rule (default deny), while
    // listen on an unbound socket and accept on a fresh socket are invalid.
    let addr = h.scratch(&sockaddr_v4([127, 0, 0, 1], 8080));
    assert_eq!(
        h.sys(Sysno::Bind, [fd as u64, addr, 16, 0, 0, 0]),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.sys(Sysno::Listen, [fd as u64, 1, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys(Sysno::Accept4, [fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.close(fd);

    assert!(h.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) >= 0);
    assert!(h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) >= 0);
    assert!(h.socket(AF_INET6, SOCK_STREAM, 0) >= 0);
    assert_eq!(
        h.socket(AF_INET, SOCK_STREAM, 17),
        neg(Errno::ProtoNoSupport)
    );
    assert_eq!(
        h.socket(AF_INET6, SOCK_STREAM, 100),
        neg(Errno::ProtoNoSupport)
    );
    for typ in [SOCK_SEQPACKET, SOCK_RAW] {
        assert_eq!(
            h.socket(AF_INET, typ, 0),
            neg(Errno::SockTypeNoSupport),
            "{typ}"
        );
    }
    for domain in [AF_INET, AF_INET6] {
        let dgram = h.socket(domain, SOCK_DGRAM, 0);
        assert!(dgram >= 0);
        h.close(dgram);
        let dgram = h.socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 17);
        assert!(dgram >= 0);
        h.close(dgram);
        assert_eq!(
            h.socket(domain, SOCK_DGRAM, IPPROTO_TCP),
            neg(Errno::ProtoNoSupport)
        );
    }
    assert_eq!(
        h.socket(AF_INET, SOCK_STREAM | 0x8000000, 0),
        neg(Errno::Inval)
    );
    assert_eq!(h.socket(3, SOCK_STREAM, 0), neg(Errno::AddrFamilySupport));
    let sv = DATA + 0x7800;
    assert_eq!(
        h.sys(
            Sysno::Socketpair,
            [AF_INET as u64, SOCK_STREAM as u64, 0, sv, 0, 0]
        ),
        neg(Errno::NotSup)
    );

    // Shared max_sockets across AF_UNIX and network sockets.
    let mut small = setup_with_limits(
        NetworkPolicy::new(),
        Limits {
            max_sockets: 2,
            ..Limits::default()
        },
    );
    let a = small.net_socket();
    let b = small.net_socket();
    assert!(a >= 0 && b >= 0);
    assert_eq!(small.net_socket(), neg(Errno::NFile));
    let c = small.socket(AF_UNIX, SOCK_STREAM, 0);
    assert_eq!(c, neg(Errno::NFile));
    small.close(a);
    assert!(small.net_socket() >= 0);
}

#[test]
fn address_parsing_validation_and_default_deny_policy() {
    let mut h = setup(policy_v4(8080));
    let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    // Malformed lengths and family mismatch.
    for (raw, expected) in [
        (vec![], Errno::Inval),
        (vec![2, 0, 0, 80], Errno::Inval),
        (
            sockaddr_v4([127, 0, 0, 1], 8080)[..15].to_vec(),
            Errno::Inval,
        ),
        (sockaddr_v6(v6_loopback(), 8080), Errno::AddrFamilySupport),
    ] {
        let a = h.scratch(&raw);
        let outcome = h.call(Sysno::Connect, [fd as u64, a, raw.len() as u64, 0, 0, 0]);
        assert_eq!(outcome, SyscallOutcome::Completed, "{raw:?}");
        assert_eq!(h.cpu.reg(0) as i64, neg(expected), "raw len {}", raw.len());
    }
    // Null pointer -> EFAULT.
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, 0, 16, 0, 0, 0]),
        neg(Errno::Fault)
    );
    // Invalid remote destinations fail before policy/transport.
    for (raw, expected) in [
        (sockaddr_v4([127, 0, 0, 1], 0), Errno::Inval),
        (sockaddr_v4([0, 0, 0, 0], 80), Errno::NetUnreach),
        (sockaddr_v4([224, 0, 0, 1], 80), Errno::NetUnreach),
        (sockaddr_v4([255, 255, 255, 255], 80), Errno::NetUnreach),
    ] {
        assert_eq!(h.connect_sys(fd, &raw), neg(expected));
        assert!(h.pending().is_empty());
    }
    // Default deny / wrong endpoint returns EACCES without any request.
    assert_eq!(
        h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8081)),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 2], 8080)),
        neg(Errno::Acces)
    );
    assert!(h.pending().is_empty());
    assert!(matches!(h.k.net_sockets()[&1].state, NetState::Unconnected));
    // Valid v4 extra address length bytes are ignored.
    let mut long = sockaddr_v4([127, 0, 0, 1], 8080);
    long.extend_from_slice(&[0xaa; 32]);
    assert_eq!(h.connect_sys(fd, &long), neg(Errno::InProgress));
    let req = h.pending().remove(0);
    match req {
        NetworkRequest::Connect {
            endpoint,
            nodelay,
            keepalive,
            ..
        } => {
            assert_eq!(endpoint, v4("127.0.0.1", 8080));
            assert!(!nodelay && !keepalive);
        }
        other => panic!("unexpected {other:?}"),
    }
    h.close(fd);
}

#[test]
fn ipv6_connect_mapped_canonicalization_and_v6only() {
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap()
        .allow_tcp("::1".parse().unwrap(), 9090)
        .unwrap();
    let mut h = setup(policy);
    // AF_INET6 mapped connect is allowed by the IPv4 policy and dials IPv4.
    let fd = h.socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(
        h.connect_sys(fd, &sockaddr_v6(v6_mapped([127, 0, 0, 1]), 8080)),
        neg(Errno::InProgress)
    );
    let req = h.pending().remove(0);
    let request_id = req.request_id();
    assert!(matches!(
        &req,
        NetworkRequest::Connect { endpoint, .. } if *endpoint == v4("127.0.0.1", 8080)
    ));
    // Local v4 is formatted as IPv4-mapped in AF_INET6 sockaddr_in6.
    h.complete(NetworkCompletion::Connect {
        request_id,
        result: Ok(v4("127.0.0.1", 40000)),
    })
    .unwrap();
    let (local, len) = h.getname(fd, false, 64).unwrap();
    assert_eq!(len, 28);
    assert_eq!(local[0..2], (AF_INET6 as u16).to_le_bytes());
    assert_eq!(&local[8..24], &v6_mapped([127, 0, 0, 1]));
    assert_eq!(u16::from_be_bytes([local[2], local[3]]), 40000);
    let (peer, len) = h.getname(fd, true, 4).unwrap();
    assert_eq!(len, 28);
    assert_eq!(peer.len(), 4, "peer name truncates to cap");
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Close { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id()
        })
        .unwrap()
    );

    // IPV6_V6ONLY=1 rejects mapped destinations with ENETUNREACH.
    let fd = h.socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(
        h.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(
        h.getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 4).unwrap().0,
        1i32.to_le_bytes()
    );
    assert_eq!(
        h.connect_sys(fd, &sockaddr_v6(v6_mapped([127, 0, 0, 1]), 8080)),
        neg(Errno::NetUnreach)
    );
    assert!(h.pending().is_empty());
    // Native IPv6 connect uses V6 endpoint and formats V6 local/peer.
    assert_eq!(
        h.connect_sys(fd, &sockaddr_v6(v6_loopback(), 9090)),
        neg(Errno::InProgress)
    );
    let req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Connect { .. }))
        .unwrap();
    let request_id = req.request_id();
    assert!(matches!(
        &req,
        NetworkRequest::Connect { endpoint, .. } if endpoint.ip == NetIp::V6(v6_loopback())
    ));
    h.complete(NetworkCompletion::Connect {
        request_id,
        result: Ok(v6("::1", 41000)),
    })
    .unwrap();
    let (local, len) = h.getname(fd, false, 64).unwrap();
    assert_eq!(len, 28);
    assert_eq!(&local[8..24], &v6_loopback());
    let (peer, len) = h.getname(fd, true, 64).unwrap();
    assert_eq!(len, 28);
    assert_eq!(&peer[8..24], &v6_loopback());
    assert_eq!(u16::from_be_bytes([peer[2], peer[3]]), 9090);
    h.close(fd);

    // IPv6 loopback/unspecified/multicast/link-local validation.
    let fd = h.socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    for (ip, port, expected) in [
        (v6_mapped([127, 0, 0, 1]), 0, Errno::Inval),
        ([0u8; 16], 80, Errno::NetUnreach),
        (v6_mapped([224, 0, 0, 1]), 80, Errno::NetUnreach),
        (v6_mapped([255, 255, 255, 255]), 80, Errno::NetUnreach),
    ] {
        assert_eq!(
            h.connect_sys(fd, &sockaddr_v6(ip, port)),
            neg(expected),
            "{ip:?}"
        );
    }
    let mut link_local = [0u8; 16];
    link_local[0] = 0xfe;
    link_local[1] = 0x80;
    link_local[15] = 1;
    // Linux accepts 24 bytes for in6_addr without scope; flow/scope ignored.
    let short = &sockaddr_v6(link_local, 80)[..24];
    assert_eq!(h.connect_sys(fd, short), neg(Errno::NetUnreach));
    assert!(
        h.pending()
            .iter()
            .all(|r| matches!(r, NetworkRequest::Close { .. }))
    );
    h.close(fd);
}

#[test]
fn connect_state_machine_blocking_nonblocking_failure_and_names() {
    let mut h = setup(policy_v4(8080));
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    // Initial names and errors.
    let (local, len) = h.getname(fd, false, 64).unwrap();
    assert_eq!(len, 16);
    assert_eq!(local, sockaddr_v4([0, 0, 0, 0], 0));
    assert_eq!(h.getname(fd, true, 64), Err(Errno::NotConn));
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    // cap 0 with valid addr succeeds and reports full length; NULL addr with cap>0 faults.
    assert_eq!(h.getname(fd, false, 0).unwrap(), (Vec::new(), 16));
    let len_addr = DATA + 0x9100;
    h.mem.write(len_addr, &16u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(Sysno::Getsockname, [fd as u64, 0, len_addr, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.sys(Sysno::Getpeername, [fd as u64, DATA + 0x9000, 0, 0, 0, 0]),
        neg(Errno::NotConn)
    );

    // Blocking connect: request is emitted, thread blocks, completion wakes it.
    let addr = h.scratch(&target);
    let outcome = h.call(Sysno::Connect, [fd as u64, addr, 16, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    let req = h.pending().remove(0);
    let request_id = req.request_id();
    assert!(matches!(
        req,
        NetworkRequest::Connect { endpoint, .. } if endpoint == v4("127.0.0.1", 8080)
    ));
    assert!(matches!(
        h.k.net_sockets()[&1].state,
        NetState::Connecting { request_id: r } if r == request_id
    ));
    // (Name/error probes while connecting are done on the nonblocking socket below
    // because issuing syscalls on a blocked kernel thread clears its wait state.)
    h.complete(NetworkCompletion::Connect {
        request_id,
        result: Ok(v4("127.0.0.1", 40001)),
    })
    .unwrap();
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    let outcome = h.call(Sysno::Connect, [fd as u64, addr, 16, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(h.cpu.reg(0), 0, "blocked connect retry returns success");
    let (local, len) = h.getname(fd, false, 64).unwrap();
    assert_eq!(len, 16);
    assert_eq!(local, sockaddr_v4([127, 0, 0, 1], 40001));
    let (peer, len) = h.getname(fd, true, 64).unwrap();
    assert_eq!(len, 16);
    assert_eq!(peer, sockaddr_v4([127, 0, 0, 1], 8080));
    // Fresh connect on connected socket returns EISCONN.
    assert_eq!(h.connect_sys(fd, &target), neg(Errno::IsConn));
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Close { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id()
        })
        .unwrap()
    );

    // Nonblocking connect success/failure state transitions.
    let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    let addr = h.scratch(&target);
    assert_eq!(
        h.call(Sysno::Connect, [fd as u64, addr, 16, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::InProgress));
    // Immediately calling connect again while still Connecting returns EALREADY.
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, addr, 16, 0, 0, 0]),
        neg(Errno::Already)
    );
    assert_eq!(h.getname(fd, true, 64), Err(Errno::NotConn));
    assert_eq!(
        h.getname(fd, false, 64).unwrap().0,
        sockaddr_v4([0, 0, 0, 0], 0)
    );
    assert_eq!(h.revents(fd, POLL_MASK), 0);
    let req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Connect { .. }))
        .unwrap();
    h.complete(NetworkCompletion::Connect {
        request_id: req.request_id(),
        result: Err(NetError::Refused),
    })
    .unwrap();
    // Failed nonblocking connect reports POLLIN|OUT|ERR|HUP|RDHUP and SO_ERROR once.
    assert_eq!(h.revents(fd, POLL_MASK), 0x201d);
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_ERROR, 4).unwrap().0,
        111i32.to_le_bytes()
    );
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_ERROR, 4).unwrap().0,
        0i32.to_le_bytes()
    );
    assert_eq!(h.revents(fd, POLL_MASK), 0x14);
    assert!(matches!(h.k.net_sockets()[&2].state, NetState::Unconnected));
    // A failed connect does not require a Close request: failed host connection is gone.
    h.close(fd);
    assert!(h.pending().is_empty());

    // Blocking connect refused returns ECONNREFUSED and resets to Unconnected.
    let fd = h.socket(AF_INET, SOCK_STREAM, 0);
    let addr = h.scratch(&target);
    assert_eq!(
        h.call(Sysno::Connect, [fd as u64, addr, 16, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    let req = h.pending().remove(0);
    h.complete(NetworkCompletion::Connect {
        request_id: req.request_id(),
        result: Err(NetError::Refused),
    })
    .unwrap();
    h.k.poll_wakeups();
    assert_eq!(
        h.call(Sysno::Connect, [fd as u64, addr, 16, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::ConnRefused));
    assert!(matches!(h.k.net_sockets()[&3].state, NetState::Unconnected));
    assert!(h.pending().is_empty());
    h.close(fd);
    // Never-connected socket close emits no Close request.
    let fd = h.net_socket();
    h.close(fd);
    assert!(h.pending().is_empty());
}

#[test]
fn options_matrix_defaults_timeouts_tcp_nodelay_and_errors() {
    let mut h = setup(NetworkPolicy::new());
    let fd = h.net_socket();
    let i32opt = |h: &mut H, level, opt| {
        let (raw, len) = h.getsockopt(fd, level, opt, 4).unwrap();
        assert_eq!(len, 4);
        i32::from_le_bytes(raw.try_into().unwrap())
    };
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_TYPE), 1);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_DOMAIN), 2);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_PROTOCOL), 6);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_ERROR), 0);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_ACCEPTCONN), 0);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_SNDBUF), 65536);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_RCVBUF), 65536);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_REUSEADDR), 0);
    assert_eq!(i32opt(&mut h, SOL_SOCKET, SO_KEEPALIVE), 0);
    assert_eq!(i32opt(&mut h, IPPROTO_TCP, TCP_NODELAY), 0);
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, 64).unwrap(),
        (vec![0u8; 16], 16)
    );
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, 64).unwrap(),
        (vec![0u8; 16], 16)
    );

    for (level, opt) in [
        (SOL_SOCKET, SO_REUSEADDR),
        (SOL_SOCKET, SO_KEEPALIVE),
        (IPPROTO_TCP, TCP_NODELAY),
    ] {
        assert_eq!(h.setsockopt(fd, level, opt, &1i32.to_le_bytes()), 0);
        assert_eq!(i32opt(&mut h, level, opt), 1);
        assert_eq!(h.setsockopt(fd, level, opt, &0i32.to_le_bytes()), 0);
        assert_eq!(i32opt(&mut h, level, opt), 0);
        // optlen 5+ accepted; <4 EINVAL; NULL value EFAULT.
        assert_eq!(h.setsockopt(fd, level, opt, &[1, 0, 0, 0, 99]), 0);
        assert_eq!(i32opt(&mut h, level, opt), 1);
        assert_eq!(h.setsockopt(fd, level, opt, &[1, 0, 0]), neg(Errno::Inval));
        let addr = h.scratch(&[0u8; 4]);
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, u64::from(level), u64::from(opt), 0, 4, 0]
            ),
            neg(Errno::Fault)
        );
        let _ = addr;
    }
    for opt in [SO_SNDBUF, SO_RCVBUF] {
        assert_eq!(h.setsockopt(fd, SOL_SOCKET, opt, &(-1i32).to_le_bytes()), 0);
        assert_eq!(i32opt(&mut h, SOL_SOCKET, opt), 65536);
    }
    // Timeouts: 1.5s stored exactly; invalid usec EDOM; negative seconds -> zero.
    let tv = [1i64, 500_000i64];
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&tv[0].to_le_bytes());
    raw[8..16].copy_from_slice(&tv[1].to_le_bytes());
    for opt in [SO_RCVTIMEO, SO_SNDTIMEO] {
        assert_eq!(h.setsockopt(fd, SOL_SOCKET, opt, &raw), 0);
        assert_eq!(h.getsockopt(fd, SOL_SOCKET, opt, 64).unwrap().0, raw);
        assert_eq!(
            h.setsockopt(fd, SOL_SOCKET, opt, &[0u8; 8]),
            neg(Errno::Inval)
        );
        assert_eq!(
            h.setsockopt(fd, SOL_SOCKET, opt, &[0u8; 15]),
            neg(Errno::Inval)
        );
        let mut bad_usec = [0u8; 16];
        bad_usec[8..16].copy_from_slice(&1_000_000i64.to_le_bytes());
        assert_eq!(
            h.setsockopt(fd, SOL_SOCKET, opt, &bad_usec),
            neg(Errno::Dom)
        );
        let mut neg_sec = [0u8; 16];
        neg_sec[0..8].copy_from_slice(&(-1i64).to_le_bytes());
        assert_eq!(h.setsockopt(fd, SOL_SOCKET, opt, &neg_sec), 0);
        assert_eq!(h.getsockopt(fd, SOL_SOCKET, opt, 64).unwrap().0, [0u8; 16]);
        // Longer than 16 bytes accepted.
        let mut longer = raw.to_vec();
        longer.extend_from_slice(&[7u8; 8]);
        assert_eq!(h.setsockopt(fd, SOL_SOCKET, opt, &longer), 0);
    }
    // Unsupported options/levels/family options and truncation.
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, 4),
        Err(Errno::NoProtoOpt)
    );
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_PEERCRED, 12),
        Err(Errno::NoProtoOpt)
    );
    assert_eq!(
        h.getsockopt(fd, IPPROTO_TCP, TCP_INFO, 64),
        Err(Errno::NoProtoOpt)
    );
    assert_eq!(
        h.getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 4),
        Err(Errno::NotSup)
    );
    assert_eq!(h.getsockopt(fd, 0x99, 1, 4), Err(Errno::NotSup));
    assert_eq!(
        h.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &1i32.to_le_bytes()),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_TYPE, 1).unwrap(),
        (vec![1], 1)
    );
    assert_eq!(
        h.getsockopt(fd, SOL_SOCKET, SO_TYPE, 0).unwrap(),
        (Vec::new(), 0)
    );
    let len = DATA + 0x9200;
    h.mem.write(len, &4u32.to_le_bytes()).unwrap();
    let val = DATA + 0x9300;
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [fd as u64, SOL_SOCKET as u64, SO_TYPE as u64, 0, len, 0]
        ),
        neg(Errno::Fault)
    );
    let _ = val;
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [fd as u64, SOL_SOCKET as u64, SO_TYPE as u64, val, 0, 0]
        ),
        neg(Errno::Fault)
    );
    h.close(fd);
}

#[test]
fn send_recv_peek_waitall_readv_writev_partial_and_close() {
    let mut h = setup(policy_v4(8080));
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd, &target, v4("127.0.0.1", 40010));
    // Connect completion queues standing Recv(max 64K).
    let (rid, sid, max_len) = h.recv_req();
    assert_eq!(sid, 1);
    assert_eq!(max_len, NET_STREAM_BUFFER_BYTES as u32);
    h.complete(NetworkCompletion::Recv {
        request_id: rid,
        result: Ok(Some(b"hello".to_vec())),
    })
    .unwrap();
    assert_eq!(h.revents(fd, POLL_MASK), POLLIN | POLLOUT);
    let buf = DATA + 0xa000;
    let src = DATA + 0xa100;
    let srclen = DATA + 0xa200;
    // Non-null source address with null length pointer faults while data is available.
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, buf, 5, 0, src, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, buf, 5, u64::from(MSG_PEEK), 0, 0]
        ),
        5
    );
    assert_eq!(h.mem.read(buf, 5).unwrap(), b"hello");
    assert_eq!(h.revents(fd, POLL_MASK), POLLIN | POLLOUT);
    h.mem.write(srclen, &16u32.to_le_bytes()).unwrap();
    h.mem.write(src, &[0xaa; 16]).unwrap();
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, buf, 5, 0, src, srclen]),
        5
    );
    assert_eq!(h.mem.read(buf, 5).unwrap(), b"hello");
    // Linux TCP recvfrom reports a zero source address length and leaves the
    // caller's sockaddr storage untouched.
    assert_eq!(h.mem.read(src, 16).unwrap(), vec![0xaa; 16]);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(srclen, 4).unwrap().try_into().unwrap()),
        0
    );
    assert_eq!(h.revents(fd, POLL_MASK), POLLOUT);
    assert!(!h.pending().is_empty());
    // Nonblocking recv on an empty buffer returns EAGAIN while a Recv request
    // remains outstanding for later readiness.
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, buf, 4, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::Again)
    );
    // Small send + partial completion re-queues the remainder.
    let payload = h.scratch(b"abcdef");
    assert_eq!(h.sys(Sysno::Write, [fd as u64, payload, 6, 0, 0, 0]), 6);
    let (send_id, data) = h.send_req();
    assert_eq!(data, b"abcdef");
    h.complete(NetworkCompletion::Send {
        request_id: send_id,
        result: Ok(2),
    })
    .unwrap();
    assert_eq!(h.k.net_sockets()[&1].send_buf.len(), 4);
    let (send_id2, data2) = h.send_req();
    assert_eq!(data2, b"cdef");
    h.complete(NetworkCompletion::Send {
        request_id: send_id2,
        result: Ok(4),
    })
    .unwrap();
    assert!(h.k.net_sockets()[&1].send_buf.is_empty());
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::Send { .. }))
    );
    assert_eq!(h.sys(Sysno::Sendto, [fd as u64, 0, 0, 0, 0, 0]), 0);

    // writev partial progress: fill buffer leaving 4 bytes, then 4+4 writev
    // returns 4 and keeps the second iovec for a later call.
    let fill = vec![b'x'; NET_STREAM_BUFFER_BYTES - 4];
    let fill_ptr = h.scratch(&fill);
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [
                fd as u64,
                fill_ptr,
                fill.len() as u64,
                u64::from(MSG_DONTWAIT),
                0,
                0
            ]
        ),
        fill.len() as i64
    );
    let (fill_send, fill_data) = h.send_req();
    assert_eq!(fill_data.len(), NET_STREAM_BUFFER_BYTES - 4);
    let iov = DATA + 0xa300;
    let p1 = h.scratch(b"ABCD");
    let p2 = h.scratch(b"EFGH");
    let mut raw_iov = [0u8; 32];
    raw_iov[0..8].copy_from_slice(&p1.to_le_bytes());
    raw_iov[8..16].copy_from_slice(&4u64.to_le_bytes());
    raw_iov[16..24].copy_from_slice(&p2.to_le_bytes());
    raw_iov[24..32].copy_from_slice(&4u64.to_le_bytes());
    h.mem.write(iov, &raw_iov).unwrap();
    assert_eq!(h.sys(Sysno::Writev, [fd as u64, iov, 2, 0, 0, 0]), 4);
    h.complete(NetworkCompletion::Send {
        request_id: fill_send,
        result: Ok((NET_STREAM_BUFFER_BYTES - 4) as u32),
    })
    .unwrap();
    let (abcd_id, abcd) = h.send_req();
    assert_eq!(abcd, b"ABCD");
    h.complete(NetworkCompletion::Send {
        request_id: abcd_id,
        result: Ok(4),
    })
    .unwrap();
    assert!(h.k.net_sockets()[&1].send_buf.is_empty());

    // Blocking write on a full buffer blocks NetWrite and wakes when a host
    // Send completion frees space.
    let full = vec![b'f'; NET_STREAM_BUFFER_BYTES];
    let full_ptr = h.scratch(&full);
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [
                fd as u64,
                full_ptr,
                full.len() as u64,
                u64::from(MSG_DONTWAIT),
                0,
                0
            ]
        ),
        full.len() as i64
    );
    let (full_send, full_data) = h.send_req();
    let z = h.scratch(b"ZZZZ");
    let pages = h.mem.page_count();
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::Write.as_u64());
    h.cpu.set_reg(0, fd as u64);
    h.cpu.set_reg(1, z);
    h.cpu.set_reg(2, 4);
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetWrite {
            sock: 1,
            needed: 4,
            deadline: None
        })
    ));
    h.complete(NetworkCompletion::Send {
        request_id: full_send,
        result: Ok(full_data.len() as u32),
    })
    .unwrap();
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0), 4);
    let (z_id, z_data) = h.send_req();
    assert_eq!(z_data, b"ZZZZ");
    h.complete(NetworkCompletion::Send {
        request_id: z_id,
        result: Ok(4),
    })
    .unwrap();

    // Blocking write timeout: SO_SNDTIMEO virtual deadline expires -> EAGAIN.
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [
                fd as u64,
                full_ptr,
                full.len() as u64,
                u64::from(MSG_DONTWAIT),
                0,
                0
            ]
        ),
        full.len() as i64
    );
    let (full_send, full_data) = h.send_req();
    let mut tvraw = [0u8; 16];
    tvraw[0..8].copy_from_slice(&1i64.to_le_bytes());
    assert_eq!(h.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tvraw), 0);
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::Write.as_u64());
    h.cpu.set_reg(0, fd as u64);
    h.cpu.set_reg(1, z);
    h.cpu.set_reg(2, 4);
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetWrite {
            sock: 1,
            needed: 4,
            deadline: Some(1_000_000_000)
        })
    ));
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 1_000_000_000);
    h.k.poll_wakeups();
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::Again));
    h.complete(NetworkCompletion::Send {
        request_id: full_send,
        result: Ok(full_data.len() as u32),
    })
    .unwrap();
    assert!(h.k.net_sockets()[&1].send_buf.is_empty());

    // readv scatters available bytes across iovecs.
    let (rq, _, _) = h.recv_req();
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Ok(Some(b"abcdef".to_vec())),
    })
    .unwrap();
    let iov2 = DATA + 0xa400;
    let q1 = DATA + 0xb000;
    let q2 = DATA + 0xb100;
    let mut raw_iov = [0u8; 32];
    raw_iov[0..8].copy_from_slice(&q1.to_le_bytes());
    raw_iov[8..16].copy_from_slice(&2u64.to_le_bytes());
    raw_iov[16..24].copy_from_slice(&q2.to_le_bytes());
    raw_iov[24..32].copy_from_slice(&4u64.to_le_bytes());
    h.mem.write(iov2, &raw_iov).unwrap();
    assert_eq!(h.sys(Sysno::Readv, [fd as u64, iov2, 2, 0, 0, 0]), 6);
    assert_eq!(h.mem.read(q1, 2).unwrap(), b"ab");
    assert_eq!(h.mem.read(q2, 4).unwrap(), b"cdef");

    // MSG_WAITALL partial data waits for more, then timeout returns partial bytes.
    let (rq, _, _) = h.recv_req();
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Ok(Some(b"ab".to_vec())),
    })
    .unwrap();
    let mut tvraw = [0u8; 16];
    tvraw[0..8].copy_from_slice(&1i64.to_le_bytes());
    assert_eq!(h.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tvraw), 0);
    let buf2 = DATA + 0xb200;
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::Recvfrom.as_u64());
    h.cpu.set_reg(0, fd as u64);
    h.cpu.set_reg(1, buf2);
    h.cpu.set_reg(2, 5);
    h.cpu.set_reg(3, u64::from(MSG_WAITALL));
    h.cpu.set_reg(4, 0);
    h.cpu.set_reg(5, 0);
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetRead {
            sock: 1,
            needed: 5,
            deadline: Some(2_000_000_000)
        })
    ));
    // Partial data below the waitall target must not wake the blocked retry.
    h.k.poll_wakeups();
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetRead {
            sock: 1,
            needed: 5,
            deadline: Some(2_000_000_000)
        })
    ));
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 2_000_000_000);
    h.k.poll_wakeups();
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0), 2);
    assert_eq!(h.mem.read(buf2, 2).unwrap(), b"ab");

    // Next empty blocking recv times out with EAGAIN.
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::Recvfrom.as_u64());
    h.cpu.set_reg(0, fd as u64);
    h.cpu.set_reg(1, buf2);
    h.cpu.set_reg(2, 5);
    h.cpu.set_reg(3, 0);
    h.cpu.set_reg(4, 0);
    h.cpu.set_reg(5, 0);
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetRead {
            sock: 1,
            needed: 1,
            deadline: Some(3_000_000_000)
        })
    ));
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 3_000_000_000);
    h.k.poll_wakeups();
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::Again));

    // Reset is delivered once, then EOF; poll masks follow the probe.
    let (rq, _, _) = h.recv_req();
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Err(NetError::Reset),
    })
    .unwrap();
    assert_eq!(h.revents(fd, POLL_MASK), 0x201d);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, buf2, 8, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::ConnReset)
    );
    assert_eq!(h.revents(fd, POLL_MASK), 0x2015);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, buf2, 8, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        0
    );
    h.close(fd);
    assert!(
        h.pending()
            .iter()
            .any(|r| matches!(r, NetworkRequest::Close { .. }))
    );
}

#[test]
fn shutdown_semantics_sigpipe_poll_and_host_close_request() {
    let mut h = setup(policy_v4(8080));
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd, &target, v4("127.0.0.1", 40020));
    // Pending standing Recv exists; complete EOF to test peer close masks.
    let (rq, _, _) = h.recv_req();
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Err(NetError::Reset),
    })
    .unwrap();
    assert_eq!(h.revents(fd, POLL_MASK), 0x201d);
    let sink = h.scratch(&[0u8; 8]);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, sink, 8, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::ConnReset)
    );
    assert_eq!(h.revents(fd, POLL_MASK), 0x2015);
    h.close(fd);

    // Normal shutdown WR: buffered send flushed, then ShutdownWrite request.
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd, &target, v4("127.0.0.1", 40021));
    let (rq, _, _) = h.recv_req();
    // Queue send then shutdown WR.
    let p = h.scratch(b"fin");
    assert_eq!(h.sys(Sysno::Write, [fd as u64, p, 3, 0, 0, 0]), 3);
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, SHUT_WR as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.revents(fd, POLL_MASK), POLLOUT);
    // Complete Send -> ShutdownWrite request appears.
    let (sid, data) = h.send_req();
    assert_eq!(data, b"fin");
    h.complete(NetworkCompletion::Send {
        request_id: sid,
        result: Ok(3),
    })
    .unwrap();
    let shutdown_req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::ShutdownWrite { .. }))
        .expect("shutdown write request");
    assert_eq!(
        h.revents(fd, POLL_MASK),
        POLLOUT,
        "write shutdown keeps POLLOUT on Linux"
    );
    // send after shutdown -> EPIPE without SIGPIPE when MSG_NOSIGNAL is set.
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, p, 3, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        neg(Errno::Pipe)
    );
    assert_eq!(
        h.k.thread(1).unwrap().signal.pending & (1u64 << (SIGPIPE - 1)),
        0
    );
    // Peer EOF after write shutdown -> HUP|RDHUP|IN|OUT.
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Ok(None),
    })
    .unwrap();
    assert_eq!(h.revents(fd, POLL_MASK), 0x2015);
    h.complete(NetworkCompletion::ShutdownWrite {
        request_id: shutdown_req.request_id(),
        result: Ok(()),
    })
    .unwrap();
    assert!(h.k.net_sockets()[&2].write_shutdown_sent);
    // read shutdown yields EOF and flags; SHUT_RDWR sets HUP.
    let fd2 = h.net_socket();
    let target2 = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd2, &target2, v4("127.0.0.1", 40022));
    let sock2_id = (h.k.net_sockets().keys().max().copied()).unwrap();
    let rq2 = h
        .pending()
        .into_iter()
        .find_map(|r| match r {
            NetworkRequest::Recv {
                request_id,
                socket_id,
                ..
            } if socket_id == sock2_id => Some(request_id),
            _ => None,
        })
        .unwrap();
    let _ = rq2;
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd2 as u64, SHUT_RD as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.revents(fd2, POLL_MASK), 0x2005);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd2 as u64, sink, 4, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        0
    );
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd2 as u64, SHUT_RDWR as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.revents(fd2, POLL_MASK), 0x2015);
    // Complete outstanding Recv for socket 2: discarded safely.
    if let Some(req) = h.pending().into_iter().find(|r| match r {
        NetworkRequest::Recv { socket_id, .. } => *socket_id == sock2_id,
        _ => false,
    }) {
        h.complete(NetworkCompletion::Recv {
            request_id: req.request_id(),
            result: Ok(Some(b"late".to_vec())),
        })
        .unwrap();
    }
    h.close(fd);
    h.close(fd2);
    // Closing connected sockets with host attachment enqueues Close requests.
    let closes = h
        .pending()
        .into_iter()
        .filter(|r| matches!(r, NetworkRequest::Close { .. }))
        .count();
    assert_eq!(closes, 3);
}

#[test]
fn poll_masks_epoll_and_epipe_unconnected_states() {
    let mut h = setup(policy_v4(8080));
    let fd = h.net_socket();
    assert_eq!(h.revents(fd, POLL_MASK), 0x14);
    // unconnected send EPIPE (SIGPIPE queued), recv ENOTCONN, shutdown ENOTCONN.
    let p = h.scratch(b"x");
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, p, 1, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        neg(Errno::Pipe)
    );
    assert_eq!(
        h.k.thread(1).unwrap().signal.pending & (1u64 << (SIGPIPE - 1)),
        0,
        "MSG_NOSIGNAL suppresses SIGPIPE"
    );
    assert_eq!(
        h.sys(Sysno::Sendto, [fd as u64, p, 1, 0, 0, 0]),
        neg(Errno::Pipe)
    );
    assert_ne!(
        h.k.thread(1).unwrap().signal.pending & (1u64 << (SIGPIPE - 1)),
        0
    );
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, p, 1, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::NotConn)
    );
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    // Epoll registration + readiness mapping.
    let ep = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(ep >= 0);
    let ev = DATA + 0xc000;
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&(0x2000u32 | 0x8 | 0x10 | 1).to_le_bytes()); // RDHUP|ERR|HUP|IN
    raw[8..16].copy_from_slice(&77u64.to_le_bytes());
    h.mem.write(ev, &raw).unwrap();
    assert_eq!(
        h.sys(Sysno::EpollCtl, [ep as u64, 1, fd as u64, ev, 0, 0]),
        0
    );
    let out = DATA + 0xc100;
    assert_eq!(h.sys(Sysno::EpollPwait, [ep as u64, out, 1, 0, 0, 0]), 1);
    let events = u32::from_le_bytes(h.mem.read(out, 4).unwrap().try_into().unwrap());
    assert_ne!(events & 0x10, 0, "fresh unconnected exposes EPOLLHUP");
    assert_eq!(
        u64::from_le_bytes(h.mem.read(out + 8, 8).unwrap().try_into().unwrap()),
        77
    );
    h.close(ep);
    // Failed-connect state mask with errno.
    let fdb = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    assert_eq!(h.connect_sys(fdb, &target), neg(Errno::InProgress));
    let req = h.pending().remove(0);
    h.complete(NetworkCompletion::Connect {
        request_id: req.request_id(),
        result: Err(NetError::TimedOut),
    })
    .unwrap();
    assert_eq!(h.revents(fdb, POLL_MASK), 0x201d);
    assert_eq!(
        h.getsockopt(fdb, SOL_SOCKET, SO_ERROR, 4).unwrap().0,
        110i32.to_le_bytes()
    );
    // Connected full send buffer hides POLLOUT.
    let fdc = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fdc, &target), neg(Errno::InProgress));
    let req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Connect { .. }))
        .unwrap();
    // Clear previous pending? There should be only fdc's connect since fd's unconnected and fdb failed.
    h.complete(NetworkCompletion::Connect {
        request_id: req.request_id(),
        result: Ok(v4("127.0.0.1", 40030)),
    })
    .unwrap();
    let big = vec![b'q'; NET_STREAM_BUFFER_BYTES];
    let bp = h.scratch(&big);
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [
                fdc as u64,
                bp,
                big.len() as u64,
                u64::from(MSG_DONTWAIT),
                0,
                0
            ]
        ),
        big.len() as i64
    );
    // Full send buffer hides POLLOUT; no receive data yet so POLLIN is absent too.
    assert_eq!(h.revents(fdc, POLL_MASK), 0);
    assert_eq!(h.revents(fdc, POLLOUT), 0);
    let send = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Send { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Send {
            request_id: send.request_id(),
            result: Ok(1),
        })
        .unwrap()
    );
    assert_eq!(h.revents(fdc, POLLOUT), POLLOUT);
    h.close(fdc);
    h.close(fdb);
    h.close(fd);
}

#[test]
fn malformed_stale_and_conflicting_completions_are_rejected() {
    let mut h = setup(policy_v4(8080));
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd, &target, v4("127.0.0.1", 40040));
    let (rid, _, max_len) = h.recv_req();
    assert_eq!(max_len, NET_STREAM_BUFFER_BYTES as u32);
    // Mismatched completion type.
    let err = h
        .complete(NetworkCompletion::Send {
            request_id: rid,
            result: Ok(1),
        })
        .unwrap_err();
    assert!(err.contains("does not match"), "{err}");
    // Recv data too long for max_len.
    let err = h
        .complete(NetworkCompletion::Recv {
            request_id: rid,
            result: Ok(Some(vec![1u8; max_len as usize + 1])),
        })
        .unwrap_err();
    assert!(err.contains("exceeds request max_len"), "{err}");
    // Empty recv data rejected (EOF uses Ok(None)).
    assert!(
        h.complete(NetworkCompletion::Recv {
            request_id: rid,
            result: Ok(Some(Vec::new())),
        })
        .is_err()
    );
    // Unknown future id rejected.
    assert!(
        h.complete(NetworkCompletion::Recv {
            request_id: 999,
            result: Ok(None),
        })
        .is_err()
    );
    // Zero id rejected.
    assert!(
        h.complete(NetworkCompletion::Close { request_id: 0 })
            .is_err()
    );
    // Original request remains pending and can still complete validly.
    let data = vec![b'k'; max_len as usize];
    assert!(
        h.complete(NetworkCompletion::Recv {
            request_id: rid,
            result: Ok(Some(data)),
        })
        .unwrap()
    );
    // Stale completion for completed request is ignored.
    assert!(
        !h.complete(NetworkCompletion::Recv {
            request_id: rid,
            result: Ok(None),
        })
        .unwrap()
    );
    // Send completion length bounds.
    let p = h.scratch(b"xy");
    assert_eq!(h.sys(Sysno::Write, [fd as u64, p, 2, 0, 0, 0]), 2);
    let (sid, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::Send {
            request_id: sid,
            result: Ok(3),
        })
        .is_err()
    );
    assert!(
        h.complete(NetworkCompletion::Send {
            request_id: sid,
            result: Ok(0),
        })
        .is_err()
    );
    assert!(
        h.complete(NetworkCompletion::Send {
            request_id: sid,
            result: Ok(2),
        })
        .unwrap()
    );
    // Unknown future request id rejected.
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: 1_000_000,
        })
        .is_err()
    );
    // Connect completion local family mismatch rejected without consuming request.
    let fd2 = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fd2, &target), neg(Errno::InProgress));
    let req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Connect { .. }))
        .unwrap();
    let cid = req.request_id();
    let err = h
        .complete(NetworkCompletion::Connect {
            request_id: cid,
            result: Ok(v6("::1", 40041)),
        })
        .unwrap_err();
    assert!(err.contains("family"), "{err}");
    assert!(h.pending().iter().any(|r| r.request_id() == cid));
    assert!(
        h.complete(NetworkCompletion::Connect {
            request_id: cid,
            result: Ok(v4("127.0.0.1", 40041)),
        })
        .unwrap()
    );
    // Snapshotability rejects live sockets and pending requests; unconnected options are allowed.
    assert!(h.k.validate_network_snapshotable().is_err());
    h.close(fd);
    h.close(fd2);
    // Close requests pending still rejected.
    assert!(h.k.validate_network_snapshotable().is_err());
    let closes: Vec<u64> = h
        .pending()
        .into_iter()
        .filter_map(|r| match r {
            NetworkRequest::Close { request_id, .. } => Some(request_id),
            _ => None,
        })
        .collect();
    assert_eq!(closes.len(), 2);
    for id in closes {
        assert!(
            h.complete(NetworkCompletion::Close { request_id: id })
                .unwrap()
        );
    }
    // With no sockets and no pending requests, snapshot is allowed again.
    assert_eq!(h.k.validate_network_snapshotable(), Ok(()));
    // Unconnected network sockets with options are snapshot-safe.
    let clean = h.net_socket();
    assert_eq!(
        h.setsockopt(clean, IPPROTO_TCP, TCP_NODELAY, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(h.k.validate_network_snapshotable(), Ok(()));
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(clean);
    assert!(
        h.pending().is_empty(),
        "unconnected socket close needs no host Close"
    );
}

#[test]
fn descriptors_procfs_dup_cloexec_and_validation_lifecycle() {
    use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
    let mut h = setup(policy_v4(8080));
    let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    assert_eq!(h.sys(Sysno::Fcntl, [fd as u64, 3, 0, 0, 0, 0]), 0x800 | 0x2);
    assert_eq!(h.sys(Sysno::Fcntl, [fd as u64, 1, 0, 0, 0, 0]), 1);
    // readlink /proc/self/fd/<fd> uses the network socket inode range.
    let path = h.scratch(b"/proc/self/fd/3\0");
    let out = DATA + 0x7000;
    assert_eq!(
        h.sys(Sysno::Readlinkat, [AT_FDCWD as u64, path, out, 32, 0, 0]) as usize,
        "socket:[2049]".len()
    );
    assert_eq!(
        h.mem.read(out, "socket:[2049]".len()).unwrap(),
        b"socket:[2049]"
    );
    // dup shares O_NONBLOCK, dup3 clears CLOEXEC unless requested.
    let dup = h.sys(Sysno::Dup, [fd as u64, 0, 0, 0, 0, 0]);
    assert_eq!(dup, 4);
    assert_eq!(h.sys(Sysno::Fcntl, [dup as u64, 1, 0, 0, 0, 0]), 0);
    assert_eq!(
        h.sys(Sysno::Fcntl, [dup as u64, 3, 0, 0, 0, 0]),
        0x800 | 0x2
    );
    let dup3 = h.sys(Sysno::Dup3, [fd as u64, 5, u64::from(O_CLOEXEC), 0, 0, 0]);
    assert_eq!(dup3, 5);
    assert_eq!(h.sys(Sysno::Fcntl, [5, 1, 0, 0, 0, 0]), 1);
    // F_SETFL updates nonblock for all duplicated descriptors (open file description).
    assert_eq!(h.sys(Sysno::Fcntl, [fd as u64, 4, 0, 0, 0, 0]), 0);
    assert_eq!(h.sys(Sysno::Fcntl, [dup as u64, 3, 0, 0, 0, 0]), 0x2);
    assert_eq!(
        h.sys(Sysno::Fcntl, [fd as u64, 4, u64::from(O_NONBLOCK), 0, 0, 0]),
        0
    );
    assert_eq!(
        h.sys(Sysno::Fcntl, [dup as u64, 3, 0, 0, 0, 0]),
        0x2 | 0x800
    );
    assert_eq!(h.k.net_sockets()[&1].refs, 3);
    h.close(dup);
    h.close(dup3);
    h.close(fd);
    assert!(h.k.net_sockets().is_empty());
    assert!(
        h.pending().is_empty(),
        "unconnected socket close has no host request"
    );

    // Full lifecycle validation.
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd, &target, v4("127.0.0.1", 40050));
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (rq, _, _) = h.recv_req();
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Ok(Some(b"ok".to_vec())),
    })
    .unwrap();
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let p = h.scratch(b"hi");
    assert_eq!(h.sys(Sysno::Write, [fd as u64, p, 2, 0, 0, 0]), 2);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (sid, _) = h.send_req();
    h.complete(NetworkCompletion::Send {
        request_id: sid,
        result: Ok(2),
    })
    .unwrap();
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, SHUT_WR as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let shutdown = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::ShutdownWrite { .. }))
        .unwrap();
    h.complete(NetworkCompletion::ShutdownWrite {
        request_id: shutdown.request_id(),
        result: Ok(()),
    })
    .unwrap();
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::Close { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id()
        })
        .unwrap()
    );
    assert_eq!(h.k.validate_network_state(), Ok(()));
}

#[test]
fn connect_close_loop_requests_stay_bounded_and_exhaust_with_enobufs() {
    use dinoe_kernel::net::NET_MAX_PENDING_REQUESTS;

    let mut h = setup(policy_v4(8080));
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    let mut hit_cap = false;
    for _ in 0..5000 {
        let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        assert!(fd >= 0);
        let r = h.connect_sys(fd, &target);
        if r == neg(Errno::NoBufs) {
            hit_cap = true;
            h.close(fd);
            break;
        }
        assert_eq!(r, neg(Errno::InProgress));
        h.close(fd);
        assert!(
            h.k.pending_network_requests().len() <= NET_MAX_PENDING_REQUESTS,
            "pending requests exceeded codec bound"
        );
    }
    assert!(
        hit_cap,
        "connect/close loop must fail with ENOBUFS at the cap"
    );
    let pending = h.k.pending_network_requests();
    assert!(pending.len() <= NET_MAX_PENDING_REQUESTS);
    assert!(pending.len() > 4000, "expected reserved close tombstones");
    let encoded = dinoe_kernel::encode_requests(&pending).unwrap();
    assert!(encoded.len() > 4);
    assert_eq!(h.k.validate_network_state(), Ok(()));
}

#[test]
fn write_completion_errors_preserve_read_side_and_deliver_write_errno() {
    let mut h = setup(policy_v4(8080));
    let target = sockaddr_v4([127, 0, 0, 1], 8080);

    let fd = h.net_socket();
    h.connect_ok(fd, &target, v4("127.0.0.1", 40060));
    let (recv_id, _, _) = h.recv_req();
    h.complete(NetworkCompletion::Recv {
        request_id: recv_id,
        result: Ok(Some(b"keep".to_vec())),
    })
    .unwrap();
    let inbuf = DATA + 0xa000;
    let outbuf = DATA + 0xa100;
    h.mem.write(inbuf, b"data").unwrap();
    h.mem.write(outbuf, &[0u8; 8]).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, inbuf, 4, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        4
    );
    let (send_id, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::Send {
            request_id: send_id,
            result: Err(NetError::Aborted),
        })
        .unwrap()
    );
    // The write-side failure must not poison recv or discard buffered bytes.
    assert_eq!(h.sys(Sysno::Recvfrom, [fd as u64, outbuf, 4, 0, 0, 0]), 4);
    assert_eq!(h.mem.read(outbuf, 4).unwrap(), b"keep");
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, inbuf, 4, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        neg(Errno::ConnAborted)
    );
    h.close(fd);

    // ShutdownWrite failure is also write-side only.
    let fd2 = h.net_socket();
    h.connect_ok(fd2, &target, v4("127.0.0.1", 40061));
    let (rid2, _, _) = h.recv_req();
    h.complete(NetworkCompletion::Recv {
        request_id: rid2,
        result: Ok(Some(b"tail".to_vec())),
    })
    .unwrap();
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd2 as u64, SHUT_WR as u64, 0, 0, 0, 0]),
        0
    );
    let shutdown_id = h
        .pending()
        .into_iter()
        .find_map(|request| match request {
            NetworkRequest::ShutdownWrite { request_id, .. } => Some(request_id),
            _ => None,
        })
        .expect("shutdown write request");
    assert!(
        h.complete(NetworkCompletion::ShutdownWrite {
            request_id: shutdown_id,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    assert_eq!(h.sys(Sysno::Recvfrom, [fd2 as u64, outbuf, 4, 0, 0, 0]), 4);
    assert_eq!(h.mem.read(outbuf, 4).unwrap(), b"tail");
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd2 as u64, inbuf, 4, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        neg(Errno::ConnReset)
    );
    h.close(fd2);
}

#[test]
fn stale_timed_out_marker_clears_across_non_network_dispatch() {
    let mut h = setup(policy_v4(8080));
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    let fd = h.net_socket();
    h.connect_ok(fd, &target, v4("127.0.0.1", 40062));
    let mut tv = [0u8; 16];
    tv[0..8].copy_from_slice(&1i64.to_le_bytes());
    assert_eq!(h.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv), 0);
    let buf = DATA + 0xa200;
    h.mem.write(buf, &[0u8; 8]).unwrap();
    assert_eq!(
        h.call(Sysno::Recvfrom, [fd as u64, buf, 1, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().retry_timed_out);
    // Close is a non-network dispatch that does not consume the timeout flag.
    h.close(fd);
    assert!(!h.k.thread(1).unwrap().retry_timed_out);

    let fd2 = h.net_socket();
    h.connect_ok(fd2, &target, v4("127.0.0.1", 40063));
    assert_eq!(
        h.call(Sysno::Recvfrom, [fd2 as u64, buf, 1, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetRead { needed: 1, .. })
    ));
}

#[test]
fn peer_read_eof_does_not_block_future_sends_or_queue_sigpipe() {
    let mut h = setup(policy_v4(8080));
    let fd = h.net_socket();
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    h.connect_ok(fd, &target, v4("127.0.0.1", 40030));
    let (rq, sid, _) = h.recv_req();
    assert_eq!(sid, 1);
    h.complete(NetworkCompletion::Recv {
        request_id: rq,
        result: Ok(None),
    })
    .unwrap();
    h.k.poll_wakeups();
    let rev = h.revents(fd, POLL_MASK);
    assert!(
        rev & POLLOUT != 0,
        "POLLOUT expected after peer EOF, got {rev:#x}"
    );
    assert!(
        rev & (POLLIN | POLLRDHUP) == (POLLIN | POLLRDHUP),
        "read side should report EOF/RDHUP, got {rev:#x}"
    );
    // Writing after peer EOF is permitted until the host send reports a real
    // write-side failure; no SIGPIPE is queued by the EOF itself.
    let p = h.scratch(b"reply");
    assert_eq!(h.sys(Sysno::Sendto, [fd as u64, p, 5, 0, 0, 0]), 5);
    let (send_id, data) = h.send_req();
    assert_eq!(data, b"reply");
    assert_eq!(
        h.k.thread(1).unwrap().signal.pending & (1u64 << (SIGPIPE - 1)),
        0
    );
    h.complete(NetworkCompletion::Send {
        request_id: send_id,
        result: Ok(5),
    })
    .unwrap();
    let p2 = h.scratch(b"more");
    assert_eq!(h.sys(Sysno::Sendto, [fd as u64, p2, 4, 0, 0, 0]), 4);
    let (send_id2, _) = h.send_req();
    h.complete(NetworkCompletion::Send {
        request_id: send_id2,
        result: Err(NetError::BrokenPipe),
    })
    .unwrap();
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, p2, 4, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        neg(Errno::Pipe)
    );
    h.close(fd);
}
