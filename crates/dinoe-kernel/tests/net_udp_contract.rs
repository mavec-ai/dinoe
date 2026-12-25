use dinoe_abi::PAGE_SIZE;
use dinoe_abi::errno::Errno;
use dinoe_abi::socket::*;
use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_kernel::net::NET_UDP_MAX_PAYLOAD_V4;
use dinoe_kernel::process::{BlockReason, SIGPIPE};
use dinoe_kernel::vfs::MemFs;
use dinoe_kernel::{
    Kernel, Limits, NetError, NetIp, NetworkCompletion, NetworkEndpoint, NetworkPolicy,
    NetworkRequest, SyscallOutcome, UdpDatagram,
};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const HEAP: u64 = 0x4_0000;
const BUF: u64 = DATA + 0x1000;
const BUF2: u64 = DATA + 0x2000;
const ADDRBUF: u64 = DATA + 0x3000;
const LENPTR: u64 = DATA + 0x4000;
const IOV: u64 = DATA + 0x5000;

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLLRDHUP: i16 = 0x2000;

type RecvFromResult = (i64, Vec<u8>, Option<(Vec<u8>, u32)>);

fn neg(e: Errno) -> i64 {
    e.return_value()
}

fn v4(octets: [u8; 4], port: u16) -> NetworkEndpoint {
    NetworkEndpoint::new(NetIp::V4(octets), port)
}

fn remote_v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> NetworkEndpoint {
    NetworkEndpoint::from_ip(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
        port,
    )
}

fn policy_v4(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), port)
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

fn v6_mapped(v4: [u8; 4]) -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12..16].copy_from_slice(&v4);
    ip
}

fn fs_fixture() -> MemFs {
    MemFs::with_default_devices()
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup(policy: NetworkPolicy) -> H {
    let limits = Limits::default();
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
        let addr = DATA + 0x8000 + (self.next % 64) as u64 * 0x200;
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

    fn close(&mut self, fd: i64) {
        assert_eq!(self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }

    fn connect_sys(&mut self, fd: i64, raw: &[u8]) -> i64 {
        let addr = self.scratch(raw);
        self.sys(Sysno::Connect, [fd as u64, addr, raw.len() as u64, 0, 0, 0])
    }

    fn sendto(&mut self, fd: i64, data: &[u8], flags: u32, raw: Option<&[u8]>) -> i64 {
        let buf = self.scratch(data);
        let (addr, len) = match raw {
            Some(raw) => (self.scratch(raw), raw.len()),
            None => (0, 0),
        };
        self.sys(
            Sysno::Sendto,
            [
                fd as u64,
                buf,
                data.len() as u64,
                u64::from(flags),
                addr,
                len as u64,
            ],
        )
    }

    fn recvfrom(&mut self, fd: i64, count: u64, flags: u32, with_addr: bool) -> RecvFromResult {
        let mut args = [fd as u64, BUF, count, u64::from(flags), 0, 0];
        if with_addr {
            self.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
            self.mem.write(ADDRBUF, &[0xaa; 32]).unwrap();
            args[4] = ADDRBUF;
            args[5] = LENPTR;
        }
        let r = self.sys(Sysno::Recvfrom, args);
        if r < 0 {
            return (r, Vec::new(), None);
        }
        let data = self.mem.read(BUF, r as usize).unwrap_or_default();
        let src = if with_addr {
            let len = u32::from_le_bytes(self.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
            let raw = self.mem.read(ADDRBUF, (len as usize).min(32)).unwrap();
            Some((raw, len))
        } else {
            None
        };
        (r, data, src)
    }

    fn pending(&self) -> Vec<NetworkRequest> {
        self.k.pending_network_requests()
    }

    fn complete(&mut self, completion: NetworkCompletion) -> Result<bool, String> {
        self.k.complete_network_request(completion)
    }

    fn poll_revents(&mut self, fd: i64, events: i16) -> i16 {
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
        raw[4..6].copy_from_slice(&events.to_le_bytes());
        self.mem.write(BUF2, &raw).unwrap();
        let timeout = self.scratch(&[0u8; 16]);
        let r = self.sys(Sysno::Ppoll, [BUF2, 1, timeout, 0, 0, 0]);
        let out = self.mem.read(BUF2, 8).unwrap();
        let revents = i16::from_le_bytes([out[6], out[7]]);
        assert_eq!(r, i64::from(revents != 0));
        revents
    }

    fn open_udp(&mut self, fd: i64, local: NetworkEndpoint) -> u64 {
        let req = self
            .pending()
            .into_iter()
            .find(|r| matches!(r, NetworkRequest::UdpOpen { .. }))
            .expect("UdpOpen request");
        let id = req.request_id();
        assert!(matches!(
            req,
            NetworkRequest::UdpOpen { socket_id, .. } if socket_id > 0
        ));
        assert!(
            self.complete(NetworkCompletion::UdpOpen {
                request_id: id,
                result: Ok(local),
            })
            .unwrap()
        );
        self.k.poll_wakeups();
        let _ = fd;
        id
    }

    fn recv_req(&self) -> (u64, u32) {
        match self
            .pending()
            .into_iter()
            .find(|r| matches!(r, NetworkRequest::UdpRecv { .. }))
            .expect("UdpRecv request")
        {
            NetworkRequest::UdpRecv {
                request_id,
                max_len,
                ..
            } => (request_id, max_len),
            _ => unreachable!(),
        }
    }

    fn send_req(&self) -> (u64, NetworkEndpoint, Vec<u8>) {
        match self
            .pending()
            .into_iter()
            .find(|r| matches!(r, NetworkRequest::UdpSend { .. }))
            .expect("UdpSend request")
        {
            NetworkRequest::UdpSend {
                request_id,
                endpoint,
                data,
                ..
            } => (request_id, endpoint, data),
            _ => unreachable!(),
        }
    }

    fn deliver(&mut self, source: NetworkEndpoint, data: &[u8]) {
        let (id, _) = self.recv_req();
        assert!(
            self.complete(NetworkCompletion::UdpRecv {
                request_id: id,
                result: Ok(UdpDatagram {
                    source,
                    data: data.to_vec(),
                }),
            })
            .unwrap()
        );
        self.k.poll_wakeups();
    }
}

#[test]
fn creation_options_names_and_malformed_addresses() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_udp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9090)
            .unwrap()
            .allow_udp("::1".parse().unwrap(), 8080)
            .unwrap(),
    );
    for domain in [AF_INET, AF_INET6] {
        let fd = h.socket(domain, SOCK_DGRAM, 0);
        assert!(fd >= 0);
        h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [fd as u64, SOL_SOCKET as u64, SO_TYPE as u64, BUF, LENPTR, 0]
            ),
            0
        );
        let len = u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
        assert_eq!(len, 4);
        assert_eq!(
            i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
            SOCK_DGRAM as i32
        );
        h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_PROTOCOL as u64,
                    BUF,
                    LENPTR,
                    0
                ]
            ),
            0
        );
        assert_eq!(
            i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
            17
        );
        h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_DOMAIN as u64,
                    BUF,
                    LENPTR,
                    0
                ]
            ),
            0
        );
        assert_eq!(
            i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()) as u32,
            domain
        );
        for (opt, expected) in [
            (SO_ACCEPTCONN, 0),
            (SO_ERROR, 0),
            (SO_REUSEADDR, 0),
            (SO_BROADCAST, 0),
            (SO_KEEPALIVE, 0),
            (SO_SNDBUF, 65536),
            (SO_RCVBUF, 65536),
        ] {
            h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
            assert_eq!(
                h.sys(
                    Sysno::Getsockopt,
                    [fd as u64, SOL_SOCKET as u64, opt as u64, BUF, LENPTR, 0]
                ),
                0
            );
            assert_eq!(
                i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
                expected,
                "opt {opt}"
            );
        }
        for opt in [SO_REUSEADDR, SO_BROADCAST, SO_KEEPALIVE] {
            let val = h.scratch(&1i32.to_le_bytes());
            assert_eq!(
                h.sys(
                    Sysno::Setsockopt,
                    [fd as u64, SOL_SOCKET as u64, opt as u64, val, 4, 0]
                ),
                0
            );
            h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
            assert_eq!(
                h.sys(
                    Sysno::Getsockopt,
                    [fd as u64, SOL_SOCKET as u64, opt as u64, BUF, LENPTR, 0]
                ),
                0
            );
            assert_eq!(
                i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
                1
            );
        }
        let buf4 = h.scratch(&65536i32.to_le_bytes());
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, SOL_SOCKET as u64, SO_SNDBUF as u64, buf4, 4, 0]
            ),
            0
        );
        h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_SNDBUF as u64,
                    BUF,
                    LENPTR,
                    0
                ]
            ),
            0
        );
        assert_eq!(
            i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
            65536
        );
        // TCP options on UDP.
        let one = h.scratch(&1i32.to_le_bytes());
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, IPPROTO_TCP as u64, TCP_NODELAY as u64, one, 4, 0]
            ),
            neg(Errno::NoProtoOpt)
        );
        h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    IPPROTO_TCP as u64,
                    TCP_NODELAY as u64,
                    BUF,
                    LENPTR,
                    0
                ]
            ),
            neg(Errno::NoProtoOpt)
        );
        // Timeout validation.
        let tv = h.scratch(&[0u8; 16]);
        h.mem.write(tv, &1i64.to_le_bytes()).unwrap();
        h.mem.write(tv + 8, &500_000i64.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, SOL_SOCKET as u64, SO_RCVTIMEO as u64, tv, 16, 0]
            ),
            0
        );
        h.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_RCVTIMEO as u64,
                    BUF,
                    LENPTR,
                    0
                ]
            ),
            0
        );
        assert_eq!(h.mem.read(BUF, 16).unwrap(), h.mem.read(tv, 16).unwrap());
        let bad = h.scratch(&[0u8; 16]);
        h.mem.write(bad + 8, &1_000_000i64.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, SOL_SOCKET as u64, SO_RCVTIMEO as u64, bad, 16, 0]
            ),
            neg(Errno::Dom)
        );
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, SOL_SOCKET as u64, SO_RCVTIMEO as u64, tv, 8, 0]
            ),
            neg(Errno::Inval)
        );
        // Fresh names.
        h.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
        assert_eq!(
            h.sys(Sysno::Getsockname, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]),
            0
        );
        let raw = h.mem.read(ADDRBUF, 16).unwrap();
        assert_eq!(&raw[2..4], &[0, 0]);
        assert!(raw[4..8].iter().all(|b| *b == 0));
        assert_eq!(
            h.sys(Sysno::Getpeername, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]),
            neg(Errno::NotConn)
        );
        // UDP bind is policy-gated (port 0 is never allowed); listen/accept
        // remain unsupported for datagram sockets.
        let (addr, addrlen) = if domain == AF_INET {
            (h.scratch(&sockaddr_v4([127, 0, 0, 1], 0)), 16u64)
        } else {
            let mut ip = [0u8; 16];
            ip[15] = 1;
            (h.scratch(&sockaddr_v6(ip, 0)), 28u64)
        };
        assert_eq!(
            h.sys(Sysno::Bind, [fd as u64, addr, addrlen, 0, 0, 0]),
            neg(Errno::Acces)
        );
        assert_eq!(
            h.sys(Sysno::Listen, [fd as u64, 1, 0, 0, 0, 0]),
            neg(Errno::NotSup)
        );
        assert_eq!(
            h.sys(Sysno::Accept4, [fd as u64, 0, 0, 0, 0, 0]),
            neg(Errno::NotSup)
        );
        let sv = h.scratch(&[0u8; 8]);
        assert_eq!(
            h.sys(
                Sysno::Socketpair,
                [domain as u64, SOCK_DGRAM as u64, 0, sv, 0, 0]
            ),
            neg(Errno::NotSup)
        );
        h.close(fd);
    }
    assert_eq!(
        h.socket(AF_INET, SOCK_DGRAM, IPPROTO_TCP),
        neg(Errno::ProtoNoSupport)
    );
    assert_eq!(
        h.socket(AF_INET6, SOCK_DGRAM, 99),
        neg(Errno::ProtoNoSupport)
    );
    assert_eq!(
        h.socket(AF_INET, SOCK_STREAM, IPPROTO_UDP),
        neg(Errno::ProtoNoSupport)
    );
    assert_eq!(
        h.socket(AF_INET, SOCK_SEQPACKET, 0),
        neg(Errno::SockTypeNoSupport)
    );
    assert_eq!(
        h.socket(AF_INET, SOCK_RAW, 0),
        neg(Errno::SockTypeNoSupport)
    );

    // IPv6-only options.
    let v6 = h.socket(AF_INET6, SOCK_DGRAM, 0);
    h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [
                v6 as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                BUF,
                LENPTR,
                0
            ]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        0
    );
    let one = h.scratch(&1i32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                v6 as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                one,
                4,
                0
            ]
        ),
        0
    );
    h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [
                v6 as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                BUF,
                LENPTR,
                0
            ]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        1
    );
    h.close(v6);

    // Malformed sockaddr/connect/sendto matrices on a nonblocking v4 UDP socket.
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    // NULL connect: len0 EINVAL, len>=2 EFAULT.
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, 0, 16, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let cases: Vec<(Vec<u8>, usize, Errno)> = vec![
        (sockaddr_v4([127, 0, 0, 1], 8080), 15, Errno::Inval),
        (sockaddr_v4([127, 0, 0, 1], 0), 16, Errno::Inval),
        (sockaddr_v6(v6_loopback(), 8080), 16, Errno::Inval),
        (sockaddr_v6(v6_loopback(), 8080), 23, Errno::Inval),
        (
            sockaddr_v6(v6_loopback(), 8080),
            24,
            Errno::AddrFamilySupport,
        ),
        (sockaddr_v4([0, 0, 0, 0], 8080), 16, Errno::NetUnreach),
        (sockaddr_v4([224, 0, 0, 1], 8080), 16, Errno::NetUnreach),
        (
            sockaddr_v4([255, 255, 255, 255], 8080),
            16,
            Errno::NetUnreach,
        ),
        (sockaddr_v4([127, 0, 0, 1], 8081), 16, Errno::Acces),
    ];
    for (raw, len, expected) in cases {
        let addr = h.scratch(&raw);
        assert_eq!(
            h.sys(Sysno::Connect, [fd as u64, addr, len as u64, 0, 0, 0]),
            neg(expected),
            "connect len {len} raw {raw:?}"
        );
    }
    let mut badfamily = sockaddr_v4([127, 0, 0, 1], 8080);
    badfamily[0] = AF_UNIX as u8;
    badfamily[1] = 0;
    assert_eq!(h.connect_sys(fd, &badfamily), neg(Errno::AddrFamilySupport));
    // sendto null destination unconnected -> EDESTADDRREQ; nonnull malformed -> errors.
    assert_eq!(h.sendto(fd, b"x", 0, None), neg(Errno::DestAddrReq));
    let unspec = sockaddr_v4([0, 0, 0, 0], 8080);
    let addr = h.scratch(&unspec);
    let data = h.scratch(b"x");
    assert_eq!(
        h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, addr, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, addr, 15]),
        neg(Errno::Inval)
    );
    let mut af_unspec = vec![0u8; 16];
    af_unspec[0] = 0;
    af_unspec[1] = 0;
    let uaddr = h.scratch(&af_unspec);
    assert_eq!(
        h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, uaddr, 16]),
        neg(Errno::AddrFamilySupport)
    );
    let v6addr = h.scratch(&sockaddr_v6(v6_loopback(), 8080));
    assert_eq!(
        h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, v6addr, 24]),
        neg(Errno::AddrFamilySupport)
    );
    assert_eq!(
        h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, v6addr, 16]),
        neg(Errno::Inval)
    );
    // sendto port0 / unspecified / multicast / broadcast / port0 / policy.
    for (raw, expected) in [
        (sockaddr_v4([127, 0, 0, 1], 0), Errno::Inval),
        (sockaddr_v4([0, 0, 0, 0], 8080), Errno::NetUnreach),
        (sockaddr_v4([224, 0, 0, 1], 8080), Errno::NetUnreach),
        (sockaddr_v4([255, 255, 255, 255], 8080), Errno::NetUnreach),
        (sockaddr_v4([127, 0, 0, 1], 8081), Errno::Acces),
    ] {
        let a = h.scratch(&raw);
        assert_eq!(
            h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, a, raw.len() as u64]),
            neg(expected)
        );
    }
    assert!(
        h.pending().is_empty(),
        "rejected calls must not enqueue requests"
    );
    // v6 dual-stack accepts v4 sockaddr; v6only rejects per probe matrix.
    h.close(fd);
    let v6dual = h.socket(AF_INET6, SOCK_DGRAM, 0);
    assert_eq!(h.connect_sys(v6dual, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    let req = h.pending().remove(0);
    assert!(matches!(
        req,
        NetworkRequest::UdpOpen {
            family: dinoe_kernel::NetDomain::Ipv6,
            v6only: false,
            ..
        }
    ));
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: req.request_id(),
            result: Ok(NetworkEndpoint::new(NetIp::V6([0; 16]), 40000)),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    h.mem.write(LENPTR, &28u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getpeername,
            [v6dual as u64, ADDRBUF, LENPTR, 0, 0, 0]
        ),
        0
    );
    let peer = h.mem.read(ADDRBUF, 28).unwrap();
    assert_eq!(&peer[2..4], &8080u16.to_be_bytes());
    assert_eq!(&peer[8..10], &[0, 0]);
    assert_eq!(&peer[18..20], &[0xff, 0xff]);
    assert_eq!(&peer[20..24], &[127, 0, 0, 1]);
    // v6only socket errors.
    let vo = h.socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let one = h.scratch(&1i32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                vo as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                one,
                4,
                0
            ]
        ),
        0
    );
    assert_eq!(
        h.connect_sys(vo, &sockaddr_v4([127, 0, 0, 1], 8080)),
        neg(Errno::AddrFamilySupport)
    );
    assert_eq!(
        h.sendto(vo, b"x", 0, Some(&sockaddr_v4([127, 0, 0, 1], 8080))),
        neg(Errno::NetUnreach)
    );
    let mapped = sockaddr_v6(v6_mapped([127, 0, 0, 1]), 8080);
    assert_eq!(h.connect_sys(vo, &mapped), neg(Errno::NetUnreach));
    assert_eq!(h.sendto(vo, b"x", 0, Some(&mapped)), neg(Errno::NetUnreach));
    // Toggle v6only after host open -> EINVAL.
    assert_eq!(h.connect_sys(vo, &sockaddr_v6(v6_loopback(), 8080)), 0);
    let req = h
        .pending()
        .into_iter()
        .find(|r| {
            matches!(
                r,
                NetworkRequest::UdpOpen {
                    family: dinoe_kernel::NetDomain::Ipv6,
                    v6only: true,
                    ..
                }
            )
        })
        .expect("vo open");
    let zero = h.scratch(&0i32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                vo as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                zero,
                4,
                0
            ]
        ),
        neg(Errno::Inval)
    );
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: req.request_id(),
            result: Ok(NetworkEndpoint::new(NetIp::V6([0; 16]), 40001)),
        })
        .unwrap()
    );
    h.close(vo);
    h.close(v6dual);
}

#[test]
fn connect_send_recv_zero_trunc_peek_source_and_filter() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_udp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9090)
            .unwrap(),
    );
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let peer = remote_v4(127, 0, 0, 1, 8080);
    let other = remote_v4(127, 0, 0, 1, 9090);
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    assert!(matches!(h.pending()[0], NetworkRequest::UdpOpen { .. }));
    let xbuf = h.scratch(b"x");
    assert_eq!(h.sys(Sysno::Sendto, [fd as u64, xbuf, 1, 0, 0, 0]), 1);
    h.open_udp(fd, v4([0, 0, 0, 0], 40000));
    assert!(matches!(h.pending()[0], NetworkRequest::UdpRecv { .. }));
    h.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(Sysno::Getsockname, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]),
        0
    );
    let name = h.mem.read(ADDRBUF, 16).unwrap();
    assert_eq!(&name[2..4], &40000u16.to_be_bytes());
    assert!(name[4..8].iter().all(|b| *b == 0));

    // Send request carries destination and zero-length datagram is allowed.
    let (sid, dest, data) = h.send_req();
    assert_eq!(dest, peer);
    assert_eq!(data, b"x");
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );
    assert_eq!(h.sendto(fd, b"", 0, None), 0);
    let (sid, dest, data) = h.send_req();
    assert_eq!(dest, peer);
    assert!(data.is_empty());
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );
    // Explicit destination override while connected does not change peer.
    assert_eq!(
        h.sendto(fd, b"yz", 0, Some(&sockaddr_v4([127, 0, 0, 1], 9090))),
        2
    );
    let (sid, dest, data) = h.send_req();
    assert_eq!(dest, other);
    assert_eq!(data, b"yz");
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );
    h.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(Sysno::Getpeername, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.mem.read(ADDRBUF, 16).unwrap(),
        sockaddr_v4([127, 0, 0, 1], 8080)
    );

    // Receive: truncation consumes, MSG_TRUNC returns full length, PEEK preserves.
    h.deliver(peer, b"abcdef");
    let (r, data, src) = h.recvfrom(fd, 3, 0, true);
    assert_eq!((r, data.as_slice()), (3, b"abc".as_slice()));
    let (raw, len) = src.unwrap();
    assert_eq!(len, 16);
    assert_eq!(raw, sockaddr_v4([127, 0, 0, 1], 8080));
    assert_eq!(h.recvfrom(fd, 3, MSG_DONTWAIT, false).0, neg(Errno::Again));
    h.deliver(peer, b"abcdefgh");
    let (r, _, _) = h.recvfrom(fd, 3, MSG_TRUNC, false);
    assert_eq!(r, 8);
    assert_eq!(h.mem.read(BUF, 3).unwrap(), b"abc");
    h.deliver(peer, b"abcdefgh");
    let (r, _, _) = h.recvfrom(fd, 3, MSG_TRUNC | MSG_PEEK, false);
    assert_eq!(r, 8);
    assert_eq!(h.mem.read(BUF, 3).unwrap(), b"abc");
    let (r, data, _) = h.recvfrom(fd, 8, 0, false);
    assert_eq!((r, data.as_slice()), (8, b"abcdefgh".as_slice()));
    // count0 consumes and returns 0 (or full length with MSG_TRUNC).
    h.deliver(peer, b"abcd");
    assert_eq!(h.recvfrom(fd, 0, 0, true).0, 0);
    h.deliver(peer, b"abcd");
    assert_eq!(h.recvfrom(fd, 0, MSG_TRUNC, false).0, 4);
    // Zero-length datagram vs empty queue.
    h.deliver(peer, b"");
    assert_eq!(h.recvfrom(fd, 8, 0, false).0, 0);
    assert_eq!(h.recvfrom(fd, 8, MSG_DONTWAIT, false).0, neg(Errno::Again));
    // Source addr NULL ignores lenptr; bad data/src pointers consume datagram.
    h.deliver(peer, b"src");
    h.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
    let r = h.sys(Sysno::Recvfrom, [fd as u64, BUF, 3, 0, 0, LENPTR]);
    assert_eq!(r, 3);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(LENPTR, 4).unwrap().try_into().unwrap()),
        16
    );
    h.deliver(peer, b"bad");
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, BUF, 3, 0, ADDRBUF, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.recvfrom(fd, 3, MSG_DONTWAIT, false).0, neg(Errno::Again));
    h.deliver(peer, b"ptr");
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, 0, 3, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.recvfrom(fd, 3, MSG_DONTWAIT, false).0, neg(Errno::Again));
    // MSG_WAITALL ignored; MSG_ERRQUEUE EAGAIN leaves data.
    h.deliver(peer, b"abc");
    assert_eq!(h.recvfrom(fd, 10, MSG_WAITALL, false).0, 3);
    h.deliver(peer, b"abc");
    assert_eq!(h.recvfrom(fd, 8, MSG_ERRQUEUE, false).0, neg(Errno::Again));
    assert_eq!(h.recvfrom(fd, 3, 0, false).0, 3);
    // Connected peer filter: non-peer is dropped and receive re-armed.
    let (id, _) = h.recv_req();
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: id,
            result: Ok(UdpDatagram {
                source: other,
                data: b"nonpeer".to_vec(),
            }),
        })
        .unwrap()
    );
    assert!(matches!(h.pending()[0], NetworkRequest::UdpRecv { .. }));
    assert_eq!(h.recvfrom(fd, 8, MSG_DONTWAIT, false).0, neg(Errno::Again));
    h.deliver(other, b"still-nonpeer");
    assert_eq!(h.recvfrom(fd, 8, MSG_DONTWAIT, false).0, neg(Errno::Again));
    h.deliver(peer, b"ok");
    assert_eq!(h.recvfrom(fd, 2, 0, false).0, 2);
    // Disconnect clears peer/flags, keeps local binding; send requires dest.
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, SHUT_RD as u64, 0, 0, 0, 0]),
        0
    );
    let af = h.scratch(&[0u8; 16]);
    assert_eq!(h.sys(Sysno::Connect, [fd as u64, af, 16, 0, 0, 0]), 0);
    assert_eq!(
        h.sys(Sysno::Getpeername, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    assert_eq!(h.sendto(fd, b"x", 0, None), neg(Errno::DestAddrReq));
    h.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(Sysno::Getsockname, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]),
        0
    );
    assert_eq!(
        &h.mem.read(ADDRBUF, 16).unwrap()[2..4],
        &40000u16.to_be_bytes()
    );
    // Unconnected source policy filter also drops disallowed sources.
    let (id, _) = h.recv_req();
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: id,
            result: Ok(UdpDatagram {
                source: remote_v4(127, 0, 0, 1, 7777),
                data: b"denied".to_vec(),
            }),
        })
        .unwrap()
    );
    assert!(matches!(h.pending()[0], NetworkRequest::UdpRecv { .. }));
    h.deliver(other, b"allowed-other");
    assert_eq!(h.recvfrom(fd, 20, 0, false).0, 13);
    // Readv scatter discards remainder; writev gathers; empty writev sends nothing.
    h.deliver(other, b"abcdef");
    let mut iov = [0u8; 32];
    iov[0..8].copy_from_slice(&BUF.to_le_bytes());
    iov[8..16].copy_from_slice(&2u64.to_le_bytes());
    iov[16..24].copy_from_slice(&BUF2.to_le_bytes());
    iov[24..32].copy_from_slice(&2u64.to_le_bytes());
    h.mem.write(IOV, &iov).unwrap();
    assert_eq!(h.sys(Sysno::Readv, [fd as u64, IOV, 2, 0, 0, 0]), 4);
    assert_eq!(h.mem.read(BUF, 2).unwrap(), b"ab");
    assert_eq!(h.mem.read(BUF2, 2).unwrap(), b"cd");
    // Connected writev with peer; write on unconnected returns EDESTADDRREQ.
    let xbuf = h.scratch(b"x");
    assert_eq!(
        h.sys(Sysno::Write, [fd as u64, xbuf, 1, 0, 0, 0]),
        neg(Errno::DestAddrReq)
    );
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    let mut iov2 = [0u8; 32];
    iov2[0..8].copy_from_slice(&BUF.to_le_bytes());
    iov2[8..16].copy_from_slice(&2u64.to_le_bytes());
    iov2[16..24].copy_from_slice(&BUF2.to_le_bytes());
    iov2[24..32].copy_from_slice(&2u64.to_le_bytes());
    h.mem.write(BUF, b"ab").unwrap();
    h.mem.write(BUF2, b"cd").unwrap();
    h.mem.write(IOV, &iov2).unwrap();
    // Make room by completing any pending send? none yet; open already attached.
    assert_eq!(h.sys(Sysno::Writev, [fd as u64, IOV, 2, 0, 0, 0]), 4);
    let (sid, _, data) = h.send_req();
    assert_eq!(data, b"abcd");
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );
    let mut empty_iov = [0u8; 16];
    empty_iov[0..8].copy_from_slice(&BUF.to_le_bytes());
    empty_iov[8..16].copy_from_slice(&0u64.to_le_bytes());
    h.mem.write(IOV, &empty_iov).unwrap();
    assert_eq!(h.sys(Sysno::Writev, [fd as u64, IOV, 1, 0, 0, 0]), 0);
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpSend { .. }))
    );
    // Payload bounds.
    let huge = vec![0u8; NET_UDP_MAX_PAYLOAD_V4 + 1];
    assert_eq!(h.sendto(fd, &huge, 0, None), neg(Errno::MsgSize));
    let max = vec![0u8; NET_UDP_MAX_PAYLOAD_V4];
    assert_eq!(h.sendto(fd, &max, 0, None), NET_UDP_MAX_PAYLOAD_V4 as i64);
    let (sid, _, data) = h.send_req();
    assert_eq!(data.len(), NET_UDP_MAX_PAYLOAD_V4);
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );
    // Unconnected/bound shutdown returns ENOTCONN without state change.
    h.close(fd);
    // Drain UdpClose request.
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );
    let fresh = h.socket(AF_INET, SOCK_DGRAM, 0);
    assert_eq!(
        h.recvfrom(fresh, 4, MSG_DONTWAIT, false).0,
        neg(Errno::Again)
    );
    assert_eq!(
        h.recvfrom(fresh, 4, MSG_OOB | MSG_DONTWAIT, false).0,
        neg(Errno::Again)
    );
    let mut shutdown_seen = false;
    for how in [SHUT_RD, SHUT_WR, SHUT_RDWR] {
        let r = h.sys(Sysno::Shutdown, [fresh as u64, how as u64, 0, 0, 0, 0]);
        assert_eq!(r, neg(Errno::NotConn));
        shutdown_seen = true;
    }
    assert!(shutdown_seen);
    assert_eq!(
        h.poll_revents(fresh, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLOUT
    );
    // MSG_OOB send returns EOPNOTSUPP.
    assert_eq!(h.sendto(fresh, b"x", MSG_OOB, None), neg(Errno::NotSup));
    h.close(fresh);
}

#[test]
fn reconnect_disconnect_keep_queued_data_read_write_and_blocking_recv() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_udp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_udp("127.0.0.1".parse().unwrap(), 9090)
            .unwrap(),
    );
    let peer = remote_v4(127, 0, 0, 1, 8080);
    let other = remote_v4(127, 0, 0, 1, 9090);
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(fd, v4([0, 0, 0, 0], 41000));

    // write() on connected UDP sends one datagram.
    let wbuf = h.scratch(b"write");
    assert_eq!(h.sys(Sysno::Write, [fd as u64, wbuf, 5, 0, 0, 0]), 5);
    let (sid, dest, data) = h.send_req();
    assert_eq!(dest, peer);
    assert_eq!(data, b"write");
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );

    // Reconnecting purges datagrams queued from the previous peer so a
    // connected socket never delivers a non-peer source and remains valid.
    h.deliver(peer, b"oldpeer");
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 9090)), 0);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (r, data, _) = h.recvfrom(fd, 16, 0, true);
    assert_eq!((r, data.as_slice()), (neg(Errno::Again), [].as_slice()));
    h.deliver(other, b"newpeer");
    let (r, data, src) = h.recvfrom(fd, 16, 0, true);
    assert_eq!((r, data.as_slice()), (7, b"newpeer".as_slice()));
    assert_eq!(src.unwrap().0, sockaddr_v4([127, 0, 0, 1], 9090));

    // Queued datagram stays readable after AF_UNSPEC disconnect.
    h.deliver(other, b"afterdisc");
    let af = h.scratch(&[0u8; 16]);
    assert_eq!(h.sys(Sysno::Connect, [fd as u64, af, 16, 0, 0, 0]), 0);
    let (r, data, _) = h.recvfrom(fd, 16, 0, true);
    assert_eq!((r, data.as_slice()), (9, b"afterdisc".as_slice()));

    // read() truncates and consumes the datagram; remainder is discarded.
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.deliver(peer, b"read-data");
    assert_eq!(h.sys(Sysno::Read, [fd as u64, BUF, 4, 0, 0, 0]), 4);
    assert_eq!(h.mem.read(BUF, 4).unwrap(), b"read");
    assert_eq!(
        h.sys(Sysno::Read, [fd as u64, BUF, 8, 0, 0, 0]),
        neg(Errno::Again)
    );
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );

    // Blocking recv timeout returns EAGAIN; blocking recv wakes on data.
    let fd2 = h.socket(AF_INET, SOCK_DGRAM, 0);
    assert_eq!(h.connect_sys(fd2, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(fd2, v4([0, 0, 0, 0], 41001));
    let fd2_sock =
        *h.k.net_sockets()
            .iter()
            .find(|(_, socket)| socket.local == Some(v4([0, 0, 0, 0], 41001)))
            .map(|(id, _)| id)
            .unwrap();
    let tv = h.scratch(&[0u8; 16]);
    h.mem.write(tv, &1i64.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [fd2 as u64, SOL_SOCKET as u64, SO_RCVTIMEO as u64, tv, 16, 0]
        ),
        0
    );
    assert_eq!(
        h.call(Sysno::Read, [fd2 as u64, BUF, 8, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetRead { sock, needed: 1, deadline: Some(1_000_000_000) })
            if sock == fd2_sock
    ));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(
        h.call(Sysno::Read, [fd2 as u64, BUF, 8, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::Again));

    let zero = h.scratch(&[0u8; 16]);
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                fd2 as u64,
                SOL_SOCKET as u64,
                SO_RCVTIMEO as u64,
                zero,
                16,
                0
            ]
        ),
        0
    );
    assert_eq!(
        h.call(Sysno::Read, [fd2 as u64, BUF, 8, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetRead { sock, needed: 1, deadline: None }) if sock == fd2_sock
    ));
    h.deliver(peer, b"hi");
    h.k.poll_wakeups();
    assert_eq!(
        h.call(Sysno::Read, [fd2 as u64, BUF, 8, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, 2);
    assert_eq!(h.mem.read(BUF, 2).unwrap(), b"hi");
    h.close(fd2);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );
}

#[test]
fn receive_queue_packet_and_byte_bounds_and_fault_consume_nonpeek() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_udp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap(),
    );
    let peer = remote_v4(127, 0, 0, 1, 8080);
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(fd, v4([0, 0, 0, 0], 41002));

    // Packet bound: 32 zero-length datagrams fill the receive queue and stop
    // further standing UdpRecv requests until guest progress frees room.
    for _ in 0..32 {
        h.deliver(peer, b"");
    }
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpRecv { .. }))
    );
    assert_eq!(h.k.validate_network_state(), Ok(()));
    assert_eq!(h.recvfrom(fd, 1, 0, false).0, 0);
    let _ = h.recv_req();

    // Drain remaining zero-length packets, then check the byte bound.
    for _ in 0..31 {
        assert_eq!(h.recvfrom(fd, 1, 0, false).0, 0);
        let _ = h.recv_req();
    }
    h.deliver(peer, &vec![7u8; NET_UDP_MAX_PAYLOAD_V4]);
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpRecv { .. }))
    );
    assert_eq!(
        h.recvfrom(fd, NET_UDP_MAX_PAYLOAD_V4 as u64, 0, false).0,
        NET_UDP_MAX_PAYLOAD_V4 as i64
    );
    let _ = h.recv_req();

    // PEEK EFAULT leaves the datagram queued; non-PEEK EFAULT consumes it.
    h.deliver(peer, b"abcdef");
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, 0, 4, u64::from(MSG_PEEK), 0, 0]
        ),
        neg(Errno::Fault)
    );
    let (r, data, _) = h.recvfrom(fd, 3, 0, false);
    assert_eq!((r, data.as_slice()), (3, b"abc".as_slice()));
    let _ = h.recv_req();
    h.deliver(peer, b"abcdef");
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, 0, 4, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.recvfrom(fd, 4, MSG_DONTWAIT, false).0, neg(Errno::Again));
    // Wrong-family completion source is rejected before state mutation.
    h.deliver(peer, b"ok");
    let (rid, _) = h.recv_req();
    let bad_source = NetworkEndpoint::new(NetIp::V6(v6_loopback()), 8080);
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid,
            result: Ok(UdpDatagram {
                source: bad_source,
                data: vec![1],
            }),
        })
        .is_err()
    );
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );
}

#[test]
fn shutdown_poll_readv_writev_queue_bounds_timeouts_and_completions() {
    let mut h = setup(policy_v4(8080));
    let peer = remote_v4(127, 0, 0, 1, 8080);
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(
        h.poll_revents(fd, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLOUT
    );
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(fd, v4([0, 0, 0, 0], 40000));
    // Standing recv request exists.
    let (_recv_id, max_len) = h.recv_req();
    assert_eq!(max_len, 65536);
    // Shutdown combinations and poll masks.
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, SHUT_RD as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.poll_revents(fd, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLIN | POLLOUT | POLLRDHUP
    );
    // Queued data still delivered after SHUT_RD; empty recv returns 0 with zero source length.
    h.deliver(peer, b"after-rd");
    let (r, data, _) = h.recvfrom(fd, 16, 0, true);
    assert_eq!((r, data.as_slice()), (8, b"after-rd".as_slice()));
    let (r, _, src) = h.recvfrom(fd, 8, 0, true);
    assert_eq!(r, 0);
    let (_, len) = src.unwrap();
    assert_eq!(len, 0);
    assert_eq!(
        h.poll_revents(fd, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLIN | POLLOUT | POLLRDHUP
    );
    // SHUT_WR after SHUT_RD adds HUP (Linux RD+WR poll 0x2015).
    assert_eq!(
        h.sys(Sysno::Shutdown, [fd as u64, SHUT_WR as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.poll_revents(fd, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLIN | POLLOUT | POLLHUP | POLLRDHUP
    );
    assert_eq!(h.sendto(fd, b"x", 0, None), neg(Errno::Pipe));
    assert!(h.k.thread(1).unwrap().signal.pending & (1u64 << (SIGPIPE - 1)) != 0);
    assert_eq!(h.sendto(fd, b"x", MSG_NOSIGNAL, None), neg(Errno::Pipe));
    // Ignore SIGPIPE so the pending signal does not mask later wakeups.
    let mut act = [0u8; 32];
    act[0..8].copy_from_slice(&1u64.to_le_bytes());
    act[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    act[16..24].copy_from_slice(&(CODE + 0x200).to_le_bytes());
    let act_addr = h.scratch(&act);
    assert_eq!(
        h.sys(
            Sysno::RtSigaction,
            [u64::from(SIGPIPE), act_addr, 0, 8, 0, 0]
        ),
        0
    );
    assert_eq!(
        h.k.thread(1).unwrap().signal.pending & (1u64 << (SIGPIPE - 1)),
        0
    );
    h.deliver(peer, b"still");
    assert_eq!(h.recvfrom(fd, 8, 0, false).0, 5);
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    h.complete(NetworkCompletion::Close {
        request_id: close.request_id(),
    })
    .unwrap();
    // SHUT_WR alone: send EPIPE, recv still works, poll stays 0x4 (no HUP/RDHUP).
    let wr = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(wr, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(wr, v4([0, 0, 0, 0], 40002));
    assert_eq!(
        h.sys(Sysno::Shutdown, [wr as u64, SHUT_WR as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.poll_revents(wr, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLOUT
    );
    assert_eq!(h.sendto(wr, b"x", MSG_NOSIGNAL, None), neg(Errno::Pipe));
    h.deliver(peer, b"after-wr");
    assert_eq!(h.recvfrom(wr, 16, 0, false).0, 8);
    h.close(wr);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    h.complete(NetworkCompletion::Close {
        request_id: close.request_id(),
    })
    .unwrap();
    // Error completions are one-shot via SO_ERROR / poll ERR.
    let req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpSend { .. }));
    assert!(req.is_none());
    // Send queue bounds: fill with zero-length datagrams to 32 packets.
    let f2 = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(f2, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(f2, v4([0, 0, 0, 0], 40001));
    // Blocked send queue: 32 zero-length datagrams fill queue without pumping.
    for _ in 0..32 {
        assert_eq!(h.sendto(f2, b"", MSG_NOSIGNAL, None), 0);
        // Drain host sends to keep queue empty? We want full queue; no completion yet.
        // First send enqueues UdpSend request; queue retains head, so 32 still fit.
    }
    assert_eq!(h.sendto(f2, b"x", MSG_NOSIGNAL, None), neg(Errno::Again));
    // Complete in-flight sends one by one; queue shrinks and next send fits.
    let req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpSend { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: req.request_id(),
            result: Ok(()),
        })
        .unwrap()
    );
    assert_eq!(h.sendto(f2, b"ok", MSG_NOSIGNAL, None), 2);
    // Complete all sends.
    while let Some(req) = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpSend { .. }))
    {
        assert!(
            h.complete(NetworkCompletion::UdpSend {
                request_id: req.request_id(),
                result: Ok(()),
            })
            .unwrap()
        );
    }
    // Byte bound: 65507 + 29 = 65536 bytes fill queue; next byte EAGAIN.
    let max = vec![0u8; NET_UDP_MAX_PAYLOAD_V4];
    assert_eq!(
        h.sendto(f2, &max, MSG_NOSIGNAL, None),
        NET_UDP_MAX_PAYLOAD_V4 as i64
    );
    assert_eq!(h.sendto(f2, &[0u8; 29], MSG_NOSIGNAL, None), 29);
    assert_eq!(h.sendto(f2, b"x", MSG_NOSIGNAL, None), neg(Errno::Again));
    while let Some(req) = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpSend { .. }))
    {
        assert!(
            h.complete(NetworkCompletion::UdpSend {
                request_id: req.request_id(),
                result: Ok(()),
            })
            .unwrap()
        );
    }
    // Blocking send timeout on full queue: fill again then set SNDTIMEO 1s.
    assert_eq!(
        h.sendto(f2, &max, MSG_NOSIGNAL, None),
        NET_UDP_MAX_PAYLOAD_V4 as i64
    );
    assert_eq!(h.sendto(f2, &[0u8; 29], MSG_NOSIGNAL, None), 29);
    let tv = h.scratch(&[0u8; 16]);
    h.mem.write(tv, &1i64.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [f2 as u64, SOL_SOCKET as u64, SO_SNDTIMEO as u64, tv, 16, 0]
        ),
        0
    );
    // Blocking socket needed for blocking sendto; clear O_NONBLOCK.
    let flags =
        h.k.net_sockets()
            .values()
            .find(|s| s.local == Some(v4([0, 0, 0, 0], 40001)))
            .unwrap()
            .nonblock;
    assert!(flags);
    // Use fcntl to clear O_NONBLOCK.
    assert_eq!(h.sys(Sysno::Fcntl, [f2 as u64, 4, 0, 0, 0, 0]), 0);
    let xbuf = h.scratch(b"x");
    let call = h.call(Sysno::Sendto, [f2 as u64, xbuf, 1, 0, 0, 0]);
    assert_eq!(call, SyscallOutcome::Blocked);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetWrite { sock, needed: 1, deadline: Some(1_000_000_000) })
            if sock == f2 as u64
    ));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(
        h.call(Sysno::Sendto, [f2 as u64, xbuf, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::Again));
    // Complete queued max send to unblock; then error completion and SO_ERROR path.
    while let Some(req) = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpSend { .. }))
    {
        assert!(
            h.complete(NetworkCompletion::UdpSend {
                request_id: req.request_id(),
                result: Ok(()),
            })
            .unwrap()
        );
    }
    // Async send error sets one-shot udp_error and poll ERR.
    assert_eq!(h.sendto(f2, b"x", MSG_NOSIGNAL, None), 1);
    let (sid, _, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    assert_eq!(
        h.poll_revents(f2, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLOUT | POLLERR
    );
    h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [
                f2 as u64,
                SOL_SOCKET as u64,
                SO_ERROR as u64,
                BUF,
                LENPTR,
                0
            ]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        Errno::ConnReset as i32
    );
    h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [
                f2 as u64,
                SOL_SOCKET as u64,
                SO_ERROR as u64,
                BUF,
                LENPTR,
                0
            ]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        0
    );
    // Async recv error wakes blocking recv and is consumed once.
    let (rid, _) = h.recv_req();
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    assert_eq!(h.recvfrom(f2, 4, 0, false).0, neg(Errno::ConnReset));
    assert_eq!(h.recvfrom(f2, 4, MSG_DONTWAIT, false).0, neg(Errno::Again));
    // Open failure sets error and clears queue; next SO_ERROR reports it.
    h.close(f2);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    h.complete(NetworkCompletion::Close {
        request_id: close.request_id(),
    })
    .unwrap();
    let f3 = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(f3, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    assert_eq!(h.sendto(f3, b"queued", MSG_NOSIGNAL, None), 6);
    let open = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpOpen { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: open.request_id(),
            result: Err(NetError::NoBuffer),
        })
        .unwrap()
    );
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpSend { .. }))
    );
    assert_eq!(
        h.poll_revents(f3, POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP),
        POLLOUT | POLLERR
    );
    h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [
                f3 as u64,
                SOL_SOCKET as u64,
                SO_ERROR as u64,
                BUF,
                LENPTR,
                0
            ]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        Errno::NoBufs as i32
    );
    h.close(f3);
}

#[test]
fn connect_close_loop_requests_stay_bounded_and_completions_validate() {
    use dinoe_kernel::net::NET_MAX_PENDING_REQUESTS;

    let mut h = setup(policy_v4(8080));
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    let mut hit_cap = false;
    for _ in 0..5000 {
        let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        let r = h.connect_sys(fd, &target);
        if r == neg(Errno::NoBufs) {
            hit_cap = true;
            h.close(fd);
            break;
        }
        assert_eq!(r, 0);
        h.close(fd);
        assert!(h.k.pending_network_requests().len() <= NET_MAX_PENDING_REQUESTS);
    }
    assert!(hit_cap);
    let pending = h.k.pending_network_requests();
    assert!(pending.len() <= NET_MAX_PENDING_REQUESTS);
    assert!(
        pending
            .iter()
            .all(|r| matches!(r, NetworkRequest::UdpClose { .. }))
    );
    let encoded = dinoe_kernel::encode_requests(&pending).unwrap();
    assert!(encoded.len() > 4);
    assert_eq!(h.k.validate_network_state(), Ok(()));

    // Fresh validation/complete tests with a single live UDP socket.
    let mut h = setup(
        policy_v4(8080)
            .allow_udp("::1".parse().unwrap(), 8080)
            .unwrap(),
    );
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fd, &target), 0);
    h.open_udp(fd, v4([0, 0, 0, 0], 40000));
    // Invalid open completion: noncanonical mapped local, zero port, wrong family.
    let idle = h.socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(idle, &sockaddr_v6(v6_loopback(), 8080)), 0);
    let open_req = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpOpen { .. }))
        .unwrap();
    let oid = open_req.request_id();
    for bad in [
        NetworkEndpoint::new(NetIp::V6(v6_mapped([127, 0, 0, 1])), 40000),
        v4([0, 0, 0, 0], 0),
        v4([224, 0, 0, 1], 40000),
    ] {
        assert!(
            h.complete(NetworkCompletion::UdpOpen {
                request_id: oid,
                result: Ok(bad),
            })
            .is_err()
        );
    }
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: oid,
            result: Ok(NetworkEndpoint::new(NetIp::V6([0; 16]), 40001)),
        })
        .unwrap()
    );
    // Malformed/stale/mismatched completions for UDP requests.
    let (rid, _) = h.recv_req();
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid,
            result: Ok(UdpDatagram {
                source: v4([0, 0, 0, 0], 53),
                data: vec![1],
            }),
        })
        .is_err()
    );
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid,
            result: Ok(UdpDatagram {
                source: v4([224, 0, 0, 1], 53),
                data: vec![1],
            }),
        })
        .is_err()
    );
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid,
            result: Ok(UdpDatagram {
                source: v4([127, 0, 0, 1], 8080),
                data: vec![0; 65528],
            }),
        })
        .is_err()
    );
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: rid,
            result: Ok(()),
        })
        .is_err()
    );
    assert!(matches!(
        h.complete(NetworkCompletion::Close { request_id: oid }),
        Ok(false)
    ));
    // Send an oversized/direct invalid UDP request through kernel completion error.
    assert_eq!(h.sendto(fd, b"a", MSG_NOSIGNAL, None), 1);
    let (sid, _, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: sid,
            result: Err(NetError::Denied),
        })
        .is_err()
    );
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: sid,
            result: Ok(()),
        })
        .unwrap()
    );
    // Close fd: UdpClose request; stale send/recv completions ignored.
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    let cid = close.request_id();
    assert!(
        h.complete(NetworkCompletion::Close { request_id: cid })
            .unwrap()
    );
    // Error code 12/13 are valid; malformed validation checks socket state.
    assert_eq!(NetError::from_code(12), Some(NetError::MessageTooLarge));
    assert_eq!(NetError::from_code(13), Some(NetError::AddrInUse));
    assert_eq!(NetError::from_code(14), None);
    // Clean idle socket close.
    h.close(idle);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn consumed_async_error_rearms_receive_and_send_requests() {
    let mut h = setup(policy_v4(8080));
    let peer = remote_v4(127, 0, 0, 1, 8080);
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(fd, v4([0, 0, 0, 0], 40020));

    // A UdpRecv error completion leaves the standing receive unarmed until the
    // one-shot error is consumed.
    let (rid, _) = h.recv_req();
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpRecv { .. }))
    );
    assert!(h.poll_revents(fd, POLLIN | POLLOUT | POLLERR) & POLLERR != 0);

    // SO_ERROR read-clear consumes the error and immediately re-arms UdpRecv.
    h.mem.write(LENPTR, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [
                fd as u64,
                SOL_SOCKET as u64,
                SO_ERROR as u64,
                BUF,
                LENPTR,
                0
            ]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        Errno::ConnReset as i32
    );
    assert!(matches!(
        h.pending().as_slice(),
        [NetworkRequest::UdpRecv { .. }]
    ));
    assert_eq!(h.poll_revents(fd, POLLIN | POLLOUT | POLLERR), POLLOUT);
    h.deliver(peer, b"data");
    let (r, data, _) = h.recvfrom(fd, 8, 0, false);
    assert_eq!((r, data.as_slice()), (4, b"data".as_slice()));
    assert!(matches!(
        h.pending().as_slice(),
        [NetworkRequest::UdpRecv { .. }]
    ));

    // Consuming an error via send also re-arms the standing receive (and any
    // queued send work) without enqueueing the failed datagram.
    let (rid2, _) = h.recv_req();
    assert!(
        h.complete(NetworkCompletion::UdpRecv {
            request_id: rid2,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    assert!(h.pending().is_empty());
    let xbuf = h.scratch(b"x");
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, xbuf, 1, u64::from(MSG_NOSIGNAL), 0, 0]
        ),
        neg(Errno::ConnReset)
    );
    assert!(matches!(
        h.pending().as_slice(),
        [NetworkRequest::UdpRecv { .. }]
    ));
    h.deliver(peer, b"ok");
    assert_eq!(h.recvfrom(fd, 4, 0, false).0, 2);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );
}

#[test]
fn readv_writev_validate_iovec_descriptors_before_state_and_consumption() {
    let mut h = setup(policy_v4(8080));
    let peer = remote_v4(127, 0, 0, 1, 8080);

    // Unconnected writev with an invalid iovec array wins with EFAULT rather
    // than EDESTADDRREQ (Linux imports iovecs before socket checks).
    let unconnected = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(
        h.sys(Sysno::Writev, [unconnected as u64, 0, 1, 0, 0, 0]),
        neg(Errno::Fault)
    );
    h.close(unconnected);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }));
    assert!(close.is_none());

    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert_eq!(h.connect_sys(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    h.open_udp(fd, v4([0, 0, 0, 0], 40021));

    // Empty queue + invalid iovec pointer: EFAULT instead of EAGAIN.
    assert_eq!(
        h.sys(Sysno::Readv, [fd as u64, 0, 1, 0, 0, 0]),
        neg(Errno::Fault)
    );

    // Zero-length datagram + invalid iovec pointer: EFAULT and the datagram
    // remains queued/readable.
    h.deliver(peer, b"");
    assert_eq!(
        h.sys(Sysno::Readv, [fd as u64, 0, 1, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.recvfrom(fd, 1, MSG_DONTWAIT, false).0, 0);

    // First iovec descriptor readable at the last 16 mapped bytes, second
    // descriptor crosses the mapped-page end: EFAULT without consuming data.
    let last_iov = DATA + 64 * PAGE_SIZE as u64 - 16;
    let mut first = [0u8; 16];
    first[0..8].copy_from_slice(&BUF.to_le_bytes());
    first[8..16].copy_from_slice(&4u64.to_le_bytes());
    h.mem.write(last_iov, &first).unwrap();
    h.deliver(peer, b"abcd");
    assert_eq!(
        h.sys(Sysno::Readv, [fd as u64, last_iov, 2, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let (r, data, _) = h.recvfrom(fd, 4, MSG_DONTWAIT, false);
    assert_eq!((r, data.as_slice()), (4, b"abcd".as_slice()));

    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );
}

#[test]
fn udp_sockaddr_length_bounds_signed_int_and_full_copy_faults() {
    let mut h = setup(policy_v4(8080));
    let fd = h.socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let valid = h.scratch(&sockaddr_v4([127, 0, 0, 1], 8080));
    let data = h.scratch(b"x");
    for len in [129u64, u64::from(u32::MAX), u64::MAX] {
        assert_eq!(
            h.sys(Sysno::Connect, [fd as u64, valid, len, 0, 0, 0]),
            neg(Errno::Inval),
            "connect len {len}"
        );
        assert_eq!(
            h.sys(Sysno::Sendto, [fd as u64, data, 1, 0, valid, len]),
            neg(Errno::Inval),
            "sendto len {len}"
        );
    }
    // Length range is validated before a NULL pointer fault.
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, 0, 129, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, 0, 2, 0, 0, 0]),
        neg(Errno::Fault)
    );
    // sockaddr_storage maximum length (128) is accepted when fully readable.
    let mut full = vec![0u8; 128];
    full[..16].copy_from_slice(&sockaddr_v4([127, 0, 0, 1], 8080));
    let full_addr = h.scratch(&full);
    assert_eq!(
        h.sys(Sysno::Connect, [fd as u64, full_addr, 128, 0, 0, 0]),
        0
    );
    let open = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpOpen { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: open.request_id(),
            result: Ok(v4([0, 0, 0, 0], 40030)),
        })
        .unwrap()
    );
    h.close(fd);
    let close = h
        .pending()
        .into_iter()
        .find(|r| matches!(r, NetworkRequest::UdpClose { .. }))
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close.request_id(),
        })
        .unwrap()
    );

    // Full declared-length copy: a 28-byte AF_INET6 sockaddr at the very end
    // of mapped memory with addrlen 64 crosses the page boundary -> EFAULT.
    let mut h2 = setup(
        NetworkPolicy::new()
            .allow_udp("::1".parse().unwrap(), 8080)
            .unwrap(),
    );
    let v6 = h2.socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let end = DATA + 64 * PAGE_SIZE as u64;
    let near = end - 28;
    let raw = sockaddr_v6(v6_loopback(), 8080);
    assert_eq!(raw.len(), 28);
    h2.mem.write(near, &raw).unwrap();
    assert_eq!(
        h2.sys(Sysno::Connect, [v6 as u64, near, 64, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let d = h2.scratch(b"x");
    assert_eq!(
        h2.sys(Sysno::Sendto, [v6 as u64, d, 1, 0, near, 64]),
        neg(Errno::Fault)
    );
    assert!(h2.pending().is_empty());
}
