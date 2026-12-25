use dinoe_abi::PAGE_SIZE;
use dinoe_abi::errno::Errno;
use dinoe_abi::socket::*;
use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_kernel::net::NET_UDP_MAX_LEARNED_PEERS;
use dinoe_kernel::process::BlockReason;
use dinoe_kernel::vfs::MemFs;
use dinoe_kernel::{
    Kernel, Limits, NetError, NetIp, NetworkCompletion, NetworkEndpoint, NetworkPolicy,
    NetworkRequest, SyscallOutcome, UdpDatagram,
};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const HEAP: u64 = 0x4_0000;
const ADDRBUF: u64 = DATA + 0x3000;
const LENPTR: u64 = DATA + 0x4000;
const BUF: u64 = DATA + 0x1000;
const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLLRDHUP: i16 = 0x2000;
const POLL_MASK: i16 = POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

fn v4(ip: u8, port: u16) -> NetworkEndpoint {
    NetworkEndpoint::new(NetIp::V4([127, 0, 0, ip]), port)
}

fn v4_bytes(ip: [u8; 4], port: u16) -> NetworkEndpoint {
    NetworkEndpoint::new(NetIp::V4(ip), port)
}

fn v6_loopback(port: u16) -> NetworkEndpoint {
    let mut ip = [0u8; 16];
    ip[15] = 1;
    NetworkEndpoint::new(NetIp::V6(ip), port)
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

fn policy_udp_in(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap()
}

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup(policy: NetworkPolicy) -> H {
    let mut k = Kernel::new(
        MemFs::with_default_devices(),
        Vec::new(),
        HEAP,
        Limits::default(),
        7,
    );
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

    fn udp(&mut self) -> i64 {
        self.socket(AF_INET, SOCK_DGRAM, 0)
    }

    fn udp6(&mut self) -> i64 {
        self.socket(AF_INET6, SOCK_DGRAM, 0)
    }

    fn close(&mut self, fd: i64) {
        assert_eq!(self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }

    fn bind_call(&mut self, fd: i64, addr: u64, len: u64) -> (SyscallOutcome, i64) {
        let out = self.call(Sysno::Bind, [fd as u64, addr, len, 0, 0, 0]);
        (out, self.cpu.reg(0) as i64)
    }

    fn bind_raw(&mut self, fd: i64, raw: &[u8]) -> (SyscallOutcome, i64) {
        let addr = self.scratch(raw);
        self.bind_call(fd, addr, raw.len() as u64)
    }

    fn bind_sys(&mut self, fd: i64, raw: &[u8]) -> i64 {
        let (out, r) = self.bind_raw(fd, raw);
        assert_eq!(out, SyscallOutcome::Completed);
        r
    }

    fn pending(&self) -> Vec<NetworkRequest> {
        self.k.pending_network_requests()
    }

    fn complete(&mut self, completion: NetworkCompletion) -> Result<bool, String> {
        self.k.complete_network_request(completion)
    }

    fn bind_req(&self) -> (u64, u64, NetworkEndpoint) {
        self.pending()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::UdpBind {
                    request_id,
                    socket_id,
                    endpoint,
                } => Some((request_id, socket_id, endpoint)),
                _ => None,
            })
            .expect("UdpBind request")
    }

    fn start_bind(&mut self, fd: i64, raw: &[u8]) -> (u64, u64, NetworkEndpoint, u64) {
        let addr = self.scratch(raw);
        let (out, _) = self.bind_call(fd, addr, raw.len() as u64);
        assert_eq!(out, SyscallOutcome::Blocked, "bind must block on host");
        assert!(matches!(
            self.k.thread(1).unwrap().blocked,
            Some(BlockReason::NetBind { .. })
        ));
        let (rid, sid, ep) = self.bind_req();
        (rid, sid, ep, addr)
    }

    fn finish_bind(&mut self, fd: i64, addr: u64, len: u64, result: Result<(), NetError>) -> i64 {
        let (rid, _, _) = self.bind_req();
        assert!(
            self.complete(NetworkCompletion::UdpBind {
                request_id: rid,
                result,
            })
            .unwrap()
        );
        self.k.poll_wakeups();
        let (out, r) = self.bind_call(fd, addr, len);
        assert_eq!(out, SyscallOutcome::Completed);
        r
    }

    fn bind_ok(&mut self, fd: i64, raw: &[u8]) -> (u64, NetworkEndpoint) {
        let (_, sid, ep, addr) = self.start_bind(fd, raw);
        assert_eq!(self.finish_bind(fd, addr, raw.len() as u64, Ok(())), 0);
        (sid, ep)
    }

    fn getname(&mut self, fd: i64, peer: bool) -> Result<(Vec<u8>, u32), i64> {
        self.mem.write(LENPTR, &128u32.to_le_bytes()).unwrap();
        self.mem.write(ADDRBUF, &[0xaa; 32]).unwrap();
        let nr = if peer {
            Sysno::Getpeername
        } else {
            Sysno::Getsockname
        };
        let r = self.sys(nr, [fd as u64, ADDRBUF, LENPTR, 0, 0, 0]);
        if r < 0 {
            return Err(r);
        }
        let len = u32::from_le_bytes(self.mem.read(LENPTR, 4).unwrap().try_into().unwrap());
        Ok((self.mem.read(ADDRBUF, len as usize).unwrap(), len))
    }

    fn connect_raw(&mut self, fd: i64, raw: &[u8]) -> i64 {
        let addr = self.scratch(raw);
        self.sys(Sysno::Connect, [fd as u64, addr, raw.len() as u64, 0, 0, 0])
    }

    fn send_to(&mut self, fd: i64, data: &[u8], dest: Option<&[u8]>) -> i64 {
        let buf = self.scratch(data);
        let (addr, len) = match dest {
            Some(raw) => (self.scratch(raw), raw.len() as u64),
            None => (0, 0),
        };
        self.sys(
            Sysno::Sendto,
            [fd as u64, buf, data.len() as u64, 0, addr, len],
        )
    }

    fn recv_from(
        &mut self,
        fd: i64,
        count: usize,
        flags: u32,
        with_addr: bool,
    ) -> (i64, Vec<u8>, Vec<u8>) {
        let mut args = [fd as u64, BUF, count as u64, u64::from(flags), 0, 0];
        if with_addr {
            self.mem.write(LENPTR, &16u32.to_le_bytes()).unwrap();
            self.mem.write(ADDRBUF, &[0xaa; 32]).unwrap();
            args[4] = ADDRBUF;
            args[5] = LENPTR;
        }
        let r = self.sys(Sysno::Recvfrom, args);
        if r < 0 {
            return (r, Vec::new(), Vec::new());
        }
        let data = self.mem.read(BUF, r as usize).unwrap_or_default();
        let addr = if with_addr {
            self.mem.read(ADDRBUF, 16).unwrap()
        } else {
            Vec::new()
        };
        (r, data, addr)
    }

    fn revents(&mut self, fd: i64, events: i16) -> i16 {
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
        raw[4..6].copy_from_slice(&events.to_le_bytes());
        self.mem.write(DATA + 0x2000, &raw).unwrap();
        let timeout = self.scratch(&[0u8; 16]);
        let r = self.sys(Sysno::Ppoll, [DATA + 0x2000, 1, timeout, 0, 0, 0]);
        let out = self.mem.read(DATA + 0x2000, 8).unwrap();
        let revents = i16::from_le_bytes([out[6], out[7]]);
        assert_eq!(r, i64::from(revents != 0));
        revents
    }

    fn recv_req(&self) -> (u64, u64, u32) {
        self.pending()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::UdpRecv {
                    request_id,
                    socket_id,
                    max_len,
                } => Some((request_id, socket_id, max_len)),
                _ => None,
            })
            .expect("UdpRecv request")
    }

    fn send_req(&self) -> (u64, u64, NetworkEndpoint, Vec<u8>) {
        self.pending()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::UdpSend {
                    request_id,
                    socket_id,
                    endpoint,
                    data,
                } => Some((request_id, socket_id, endpoint, data)),
                _ => None,
            })
            .expect("UdpSend request")
    }

    fn deliver(&mut self, socket_id: u64, source: NetworkEndpoint, data: &[u8]) {
        let (rid, sid, _) = self.recv_req();
        assert_eq!(sid, socket_id);
        assert!(
            self.complete(NetworkCompletion::UdpRecv {
                request_id: rid,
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
fn udp_bind_blocks_reports_names_and_arms_receive() {
    let mut h = setup(policy_udp_in(5353));
    let fd = h.udp();
    let raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let addr = h.scratch(&raw);
    let (out, _) = h.bind_call(fd, addr, 16);
    assert_eq!(out, SyscallOutcome::Blocked);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetBind { .. })
    ));
    let (rid, sid, endpoint) = h.bind_req();
    assert_eq!(endpoint, v4(1, 5353));
    let socket = &h.k.net_sockets()[&sid];
    assert_eq!(socket.bind_request, Some(rid));
    assert_eq!(socket.local, Some(endpoint));
    assert!(socket.inbound_bound);
    assert!(socket.host_attached);
    assert!(socket.learned_peers.is_empty());
    assert!(socket.udp_bind_error.is_none());
    assert!(h.k.validate_network_state().is_ok());
    assert!(h.k.validate_network_snapshotable().is_err());
    assert_eq!(h.finish_bind(fd, addr, 16, Ok(())), 0);
    let (name, len) = h.getname(fd, false).unwrap();
    assert_eq!(len, 16);
    assert_eq!(name, raw);
    assert_eq!(h.getname(fd, true), Err(neg(Errno::NotConn)));
    assert_eq!(
        h.sys(Sysno::Listen, [fd as u64, 4, 0, 0, 0, 0]),
        neg(Errno::NotSup)
    );
    assert_eq!(
        h.sys(Sysno::Accept4, [fd as u64, 0, 0, 0, 0, 0]),
        neg(Errno::NotSup)
    );
    assert_eq!(
        h.sys(Sysno::Accept4, [fd as u64, 0, 0, 0x10, 0, 0]),
        neg(Errno::Inval)
    );
    assert!(matches!(
        h.pending().as_slice(),
        [NetworkRequest::UdpRecv { socket_id, .. }] if *socket_id == sid
    ));
    assert!(h.k.net_sockets()[&sid].bind_request.is_none());
    assert!(h.k.net_sockets()[&sid].inbound_bound);
    assert!(h.k.validate_network_state().is_ok());
    assert!(!h.k.thread(1).unwrap().net_bind_completed);
    // A second bind is EINVAL.
    assert_eq!(h.bind_sys(fd, &raw), neg(Errno::Inval));
    // Receive a datagram, inspect source, and reply to the learned peer.
    let source = v4(1, 40001);
    h.deliver(sid, source, b"ping");
    assert_eq!(h.revents(fd, POLL_MASK), POLLIN | POLLOUT);
    let (r, data, src) = h.recv_from(fd, 16, 0, true);
    assert_eq!(r, 4);
    assert_eq!(data, b"ping");
    assert_eq!(u16::from_be_bytes([src[2], src[3]]), 40001);
    assert_eq!(&src[4..8], &[127, 0, 0, 1]);
    assert_eq!(h.revents(fd, POLL_MASK), POLLOUT);
    // Outbound-only policy has no rule for the ephemeral source; learned
    // replies allow it.
    assert_eq!(
        h.send_to(fd, b"pong", Some(&sockaddr_v4([127, 0, 0, 1], 40001))),
        4
    );
    let (srid, ssid, dest, payload) = h.send_req();
    assert_eq!(ssid, sid);
    assert_eq!(dest, source);
    assert_eq!(payload, b"pong");
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: srid,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    // Unknown destination is denied without a host request.
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 41002))),
        neg(Errno::Acces)
    );
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpSend { .. }))
    );
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn udp_bind_policy_parsing_conflicts_and_tcp_independence() {
    // Empty/outbound/TCP-inbound policies deny UDP bind without host request.
    for policy in [
        NetworkPolicy::new(),
        NetworkPolicy::new()
            .allow_udp("127.0.0.1".parse().unwrap(), 5353)
            .unwrap(),
        NetworkPolicy::new()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 5353)
            .unwrap(),
    ] {
        let mut h = setup(policy);
        let fd = h.udp();
        for raw in [
            sockaddr_v4([127, 0, 0, 1], 5353),
            sockaddr_v4([0, 0, 0, 0], 5353),
            sockaddr_v4([127, 0, 0, 1], 0),
            sockaddr_v4([224, 0, 0, 1], 5353),
            sockaddr_v4([255, 255, 255, 255], 5353),
        ] {
            assert_eq!(h.bind_sys(fd, &raw), neg(Errno::Acces), "{raw:?}");
            assert!(h.pending().is_empty());
        }
        // Malformed sockaddr ordering/copy errors precede policy.
        let v6 = sockaddr_v6([0; 16], 5353);
        let addr = h.scratch(&v6);
        let (out, r) = h.bind_call(fd, addr, 15);
        assert_eq!(out, SyscallOutcome::Completed);
        assert_eq!(r, neg(Errno::Inval));
        let (out, r) = h.bind_call(fd, addr, 16);
        assert_eq!(out, SyscallOutcome::Completed);
        assert_eq!(r, neg(Errno::AddrFamilySupport));
        assert_eq!(h.bind_raw(fd, &v6[..15]).1, neg(Errno::Inval));
        let (out, r) = h.bind_call(fd, 0, 16);
        assert_eq!(out, SyscallOutcome::Completed);
        assert_eq!(r, neg(Errno::Fault));
        let (out, r) = h.bind_call(fd, 0, 0);
        assert_eq!(out, SyscallOutcome::Completed);
        assert_eq!(r, neg(Errno::Inval));
        h.close(fd);
    }

    // Mapped IPv6 and IPv6 v4-mapped literals are denied EACCES.
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_udp_inbound("::1".parse().unwrap(), 5354)
        .unwrap()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 5355)
        .unwrap();
    let mut h = setup(policy);
    let fd = h.udp();
    assert_eq!(
        h.bind_sys(fd, &sockaddr_v4([0, 0, 0, 0], 5353)),
        neg(Errno::Acces)
    );
    // Nonlocal syntactically valid endpoint passes policy and surfaces host error.
    let nonlocal_policy = NetworkPolicy::new()
        .allow_udp_inbound("192.0.2.1".parse().unwrap(), 5353)
        .unwrap();
    let mut h2 = setup(nonlocal_policy);
    let fd2 = h2.udp();
    let raw = sockaddr_v4([192, 0, 2, 1], 5353);
    let (_, _, ep, addr) = h2.start_bind(fd2, &raw);
    assert_eq!(ep, v4_bytes([192, 0, 2, 1], 5353));
    assert_eq!(
        h2.finish_bind(fd2, addr, 16, Err(NetError::AddrNotAvail)),
        neg(Errno::AddrNotAvail)
    );
    assert!(
        h2.k.net_sockets()
            .values()
            .all(|s| s.udp_bind_error.is_none())
    );
    assert_eq!(
        h2.getname(fd2, false).unwrap().0,
        sockaddr_v4([0, 0, 0, 0], 0)
    );
    h2.close(fd2);

    // Guest endpoint conflict EADDRINUSE regardless of SO_REUSEADDR; TCP and
    // UDP endpoint spaces are independent.
    let conflict_policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap();
    let mut h = setup(conflict_policy);
    let a = h.udp();
    let b = h.udp();
    for fd in [a, b] {
        let one = h.scratch(&1i32.to_le_bytes());
        assert_eq!(
            h.sys(
                Sysno::Setsockopt,
                [fd as u64, SOL_SOCKET as u64, SO_REUSEADDR as u64, one, 4, 0]
            ),
            0
        );
    }
    let raw = sockaddr_v4([127, 0, 0, 1], 5353);
    h.bind_ok(a, &raw);
    let (out, r) = h.bind_raw(b, &raw);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::AddrInUse));
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpBind { .. }))
    );
    // TCP kernel bind at the same endpoint is allowed alongside UDP.
    let t = h.socket(AF_INET, SOCK_STREAM, 0);
    let taddr = h.scratch(&raw);
    assert_eq!(h.sys(Sysno::Bind, [t as u64, taddr, 16, 0, 0, 0]), 0);
    // A pending UDP bind reserves its endpoint against another guest bind.
    let c = h.udp();
    let c_raw = sockaddr_v4([127, 0, 0, 1], 5353);
    assert_eq!(h.bind_sys(c, &c_raw), neg(Errno::AddrInUse));
    h.close(b);
    h.close(t);
    h.close(c);
    h.close(a);

    // TCP bound first does not block UDP bind / host request.
    let mut h = setup(
        NetworkPolicy::new()
            .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
            .unwrap()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 5353)
            .unwrap(),
    );
    let t = h.socket(AF_INET, SOCK_STREAM, 0);
    let raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let taddr = h.scratch(&raw);
    assert_eq!(h.sys(Sysno::Bind, [t as u64, taddr, 16, 0, 0, 0]), 0);
    let u = h.udp();
    h.bind_ok(u, &raw);
    h.close(t);
    h.close(u);
}

#[test]
fn udp_bind_failure_retry_and_close_pending_cleanup() {
    let mut h = setup(policy_udp_in(5353));
    let fd = h.udp();
    let raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let (_, sid, _, addr) = h.start_bind(fd, &raw);
    assert_eq!(
        h.finish_bind(fd, addr, 16, Err(NetError::AddrInUse)),
        neg(Errno::AddrInUse)
    );
    let socket = &h.k.net_sockets()[&sid];
    assert!(socket.udp_bind_error.is_none());
    assert!(!socket.host_attached);
    assert!(socket.local.is_none());
    assert!(!socket.inbound_bound);
    assert!(socket.bind_request.is_none());
    assert!(h.getname(fd, false).is_ok());
    assert_eq!(
        h.getname(fd, false).unwrap().0,
        sockaddr_v4([0, 0, 0, 0], 0)
    );
    assert!(h.k.validate_network_state().is_ok());
    // Retry after failure starts a fresh host request and can succeed.
    h.bind_ok(fd, &raw);
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);

    // Closing while bind is pending cancels UdpBind and queues UdpClose.
    let fd = h.udp();
    let (rid, sid, _, _) = h.start_bind(fd, &raw);
    h.close(fd);
    assert!(h.k.net_sockets().get(&sid).is_none());
    let pending = h.pending();
    assert!(
        !pending
            .iter()
            .any(|r| matches!(r, NetworkRequest::UdpBind { .. }))
    );
    assert!(pending.iter().any(|r| matches!(
        r,
        NetworkRequest::UdpClose { socket_id, .. } if *socket_id == sid
    )));
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(!h.k.thread(1).unwrap().net_bind_completed);
    assert!(h.k.validate_network_state().is_ok());
    // A late completion for the cancelled bind request is ignored as stale.
    assert_eq!(
        h.complete(NetworkCompletion::UdpBind {
            request_id: rid,
            result: Ok(()),
        }),
        Ok(false)
    );
    // Consume the UdpClose acknowledgement.
    let close_id = h
        .pending()
        .into_iter()
        .find_map(|r| match r {
            NetworkRequest::UdpClose { request_id, .. } => Some(request_id),
            _ => None,
        })
        .unwrap();
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close_id
        })
        .unwrap()
    );
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn udp_bind_budget_gate_and_v6only_normalization() {
    // Request-budget exhaustion gates UDP bind with ENOBUFS.
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap();
    let mut h = setup(policy);
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    let mut hit_cap = false;
    for _ in 0..5000 {
        let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        assert!(fd >= 0);
        let r = h.connect_raw(fd, &target);
        if r == neg(Errno::NoBufs) {
            hit_cap = true;
            h.close(fd);
            break;
        }
        assert_eq!(r, neg(Errno::InProgress));
        h.close(fd);
    }
    assert!(hit_cap);
    let u = h.udp();
    assert_eq!(
        h.bind_sys(u, &sockaddr_v4([127, 0, 0, 1], 5353)),
        neg(Errno::NoBufs)
    );
    assert!(
        h.pending()
            .iter()
            .all(|r| !matches!(r, NetworkRequest::UdpBind { .. }))
    );
    h.close(u);

    // IPv6 concrete bind forces v6only=1 on success; failed bind preserves
    // prior v6only and leaves it settable; pending bind rejects changes.
    let mut h = setup(
        NetworkPolicy::new()
            .allow_udp_inbound("::1".parse().unwrap(), 5354)
            .unwrap(),
    );
    let fd = h.udp6();
    let one = h.scratch(&0i32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                fd as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                one,
                4,
                0
            ]
        ),
        0
    );
    let raw = sockaddr_v6(
        {
            let mut ip = [0u8; 16];
            ip[15] = 1;
            ip
        },
        5354,
    );
    let (_, sid, ep, addr) = h.start_bind(fd, &raw);
    assert_eq!(ep, v6_loopback(5354));
    assert_eq!(
        h.i32opt_v6only(fd),
        0,
        "failed-bind preservation starts from 0"
    );
    let val = h.scratch(&1i32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                fd as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                val,
                4,
                0
            ]
        ),
        neg(Errno::Inval)
    );
    // Fail the host bind: v6only stays 0 and becomes settable again.
    assert_eq!(
        h.finish_bind(fd, addr, 28, Err(NetError::AddrInUse)),
        neg(Errno::AddrInUse)
    );
    assert_eq!(h.i32opt_v6only(fd), 0);
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                fd as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                val,
                4,
                0
            ]
        ),
        0
    );
    assert_eq!(h.i32opt_v6only(fd), 1);
    // Succeeding concrete bind keeps v6only=1 and locks it.
    h.bind_ok(fd, &raw);
    assert_eq!(h.i32opt_v6only(fd), 1);
    let zero = h.scratch(&0i32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Setsockopt,
            [
                fd as u64,
                IPPROTO_IPV6 as u64,
                IPV6_V6ONLY as u64,
                zero,
                4,
                0
            ]
        ),
        neg(Errno::Inval)
    );
    assert!(h.k.net_sockets()[&sid].v6only);
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);
}

impl H {
    fn i32opt_v6only(&mut self, fd: i64) -> i32 {
        let len = self.scratch(&4u32.to_le_bytes());
        let out = self.scratch(&[0u8; 4]);
        assert_eq!(
            self.sys(
                Sysno::Getsockopt,
                [
                    fd as u64,
                    IPPROTO_IPV6 as u64,
                    IPV6_V6ONLY as u64,
                    out,
                    len,
                    0
                ]
            ),
            0
        );
        i32::from_le_bytes(self.mem.read(out, 4).unwrap().try_into().unwrap())
    }
}

#[test]
fn udp_bound_learned_peers_are_bounded_and_connected_peer_filtered() {
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), 40001)
        .unwrap();
    let mut h = setup(policy);
    let fd = h.udp();
    h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 5353));
    let sid = *h.k.net_sockets().keys().next().unwrap();
    for port in 40000..(40000 + NET_UDP_MAX_LEARNED_PEERS as u16 + 1) {
        h.deliver(sid, v4(1, port), b"d");
        let (r, _, _) = h.recv_from(fd, 4, 0, false);
        assert_eq!(r, 1);
    }
    let socket = &h.k.net_sockets()[&sid];
    assert_eq!(socket.learned_peers.len(), NET_UDP_MAX_LEARNED_PEERS);
    assert!(!socket.learned_peers.contains(&v4(1, 40000)));
    assert!(socket.learned_peers.contains(&v4(1, 40064)));
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 40064))),
        1
    );
    let (rid, _, dest, _) = h.send_req();
    assert_eq!(dest, v4(1, 40064));
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: rid,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();

    // Connected peer filtering: non-peer datagram is dropped and not learned;
    // peer datagram is queued; send/sendto behavior; disconnect keeps local.
    let peer = v4(1, 40001);
    assert_eq!(h.connect_raw(fd, &sockaddr_v4([127, 0, 0, 1], 40001)), 0);
    // Connect clears stale learned reply peers; connected replies follow
    // outbound policy/peer rules rather than pre-connect learned sources.
    assert!(h.k.net_sockets()[&sid].learned_peers.is_empty());
    assert_eq!(
        h.send_to(fd, b"old", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        neg(Errno::Acces)
    );
    let local_before = h.getname(fd, false).unwrap().0;
    let peer_name = h.getname(fd, true).unwrap().0;
    assert_eq!(peer_name, sockaddr_v4([127, 0, 0, 1], 40001));
    assert_eq!(
        h.bind_sys(fd, &sockaddr_v4([127, 0, 0, 1], 5353)),
        neg(Errno::Inval)
    );
    h.deliver(sid, v4(1, 41002), b"drop");
    let (r, _, _) = h.recv_from(fd, 8, MSG_DONTWAIT, false);
    assert_eq!(r, neg(Errno::Again));
    assert!(
        !h.k.net_sockets()[&sid]
            .learned_peers
            .contains(&v4(1, 41002))
    );
    h.deliver(sid, peer, b"peer");
    assert_eq!(h.revents(fd, POLL_MASK), POLLIN | POLLOUT);
    let (r, data, src) = h.recv_from(fd, 8, 0, true);
    assert_eq!(r, 4);
    assert_eq!(data, b"peer");
    assert_eq!(u16::from_be_bytes([src[2], src[3]]), 40001);
    assert_eq!(h.send_to(fd, b"a", None), 1);
    let (rid, _, dest, _) = h.send_req();
    assert_eq!(dest, peer);
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: rid,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    // Explicit sendto override to an unlearned, outbound-denied peer is EACCES.
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 41002))),
        neg(Errno::Acces)
    );
    // AF_UNSPEC disconnect keeps the bound local endpoint and port.
    assert_eq!(
        h.connect_raw(fd, &{
            let mut raw = vec![0u8; 16];
            raw[0..2].copy_from_slice(&(AF_UNSPEC as u16).to_le_bytes());
            raw
        }),
        0
    );
    assert_eq!(h.getname(fd, false).unwrap().0, local_before);
    assert_eq!(h.getname(fd, true), Err(neg(Errno::NotConn)));
    // After disconnect, arbitrary sources are accepted again and learned.
    h.deliver(sid, v4(1, 41002), b"again");
    assert_eq!(h.recv_from(fd, 8, 0, false).0, 5);
    assert_eq!(
        h.send_to(fd, b"r", Some(&sockaddr_v4([127, 0, 0, 1], 41002))),
        1
    );
    let (rid, _, dest, _) = h.send_req();
    assert_eq!(dest, v4(1, 41002));
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: rid,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn udp_bound_recv_copy_rules_timeout_poll_shutdown_and_close() {
    let mut h = setup(policy_udp_in(5353));
    let fd = h.udp();
    h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 5353));
    let sid = *h.k.net_sockets().keys().next().unwrap();
    assert_eq!(h.revents(fd, POLL_MASK), POLLOUT);
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, BUF, 8, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::Again)
    );
    // Non-NULL src addr with NULL lenptr is EFAULT and consumes the datagram.
    h.deliver(sid, v4(1, 40001), b"payload");
    let src = h.scratch(&[0u8; 16]);
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, BUF, 16, 0, src, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, BUF, 8, u64::from(MSG_DONTWAIT), 0, 0]
        ),
        neg(Errno::Again)
    );
    // NULL src addr ignores a bad non-NULL lenptr, and small cap writes only
    // the prefix while reporting the full 16-byte length.
    h.deliver(sid, v4(1, 40001), b"abc");
    let bad_len = 0x1111_1111u64;
    assert_eq!(
        h.sys(Sysno::Recvfrom, [fd as u64, BUF, 8, 0, 0, bad_len]),
        3
    );
    h.deliver(sid, v4(1, 40001), b"a3payload");
    let databuf = h.scratch(&[0xaa; 32]);
    let addrbuf = h.scratch(&[0xaa; 32]);
    let caplen = h.scratch(&7u32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Recvfrom,
            [fd as u64, databuf, 16, 0, addrbuf, caplen]
        ),
        9
    );
    assert_eq!(&h.mem.read(databuf, 9).unwrap(), b"a3payload");
    assert_eq!(
        u32::from_le_bytes(h.mem.read(caplen, 4).unwrap().try_into().unwrap()),
        16
    );
    let prefix = h.mem.read(addrbuf, 7).unwrap();
    assert_eq!(&prefix[0..2], &(AF_INET as u16).to_le_bytes());
    assert_eq!(&prefix[4..7], &[127, 0, 0]);
    assert_eq!(&h.mem.read(addrbuf + 7, 25).unwrap(), &[0xaa; 25]);
    // Zero-length datagram succeeds with 0 bytes and source.
    h.deliver(sid, v4(1, 40001), b"");
    let (r, data, addr) = h.recv_from(fd, 16, 0, true);
    assert_eq!(r, 0);
    assert!(data.is_empty());
    assert_eq!(&addr[4..8], &[127, 0, 0, 1]);
    // Failed shutdown is side-effect-free and leaves poll unchanged.
    for how in [SHUT_RD, SHUT_WR, SHUT_RDWR] {
        assert_eq!(
            h.sys(Sysno::Shutdown, [fd as u64, u64::from(how), 0, 0, 0, 0]),
            neg(Errno::NotConn)
        );
        assert_eq!(h.revents(fd, POLL_MASK), POLLOUT);
    }
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);
    assert!(h.k.net_sockets().is_empty());
    assert!(h.pending().iter().all(|r| matches!(
        r,
        NetworkRequest::UdpClose { .. } | NetworkRequest::Close { .. }
    )));
}

#[test]
fn udp_bind_rejects_pending_open_error_and_allows_after_consume() {
    let pipe_policy = NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap();
    let mut h = setup(pipe_policy);
    let fd = h.udp();
    let outbound = sockaddr_v4([127, 0, 0, 1], 8080);
    assert_eq!(h.send_to(fd, b"x", Some(&outbound)), 1);
    let open_id = h
        .pending()
        .into_iter()
        .find_map(|request| match request {
            NetworkRequest::UdpOpen { request_id, .. } => Some(request_id),
            _ => None,
        })
        .expect("UdpOpen request");
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Err(NetError::NoBuffer),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert!(h.k.validate_network_state().is_ok());
    let bind_raw = sockaddr_v4([127, 0, 0, 1], 5353);
    assert_eq!(h.bind_sys(fd, &bind_raw), neg(Errno::Inval));
    assert!(
        h.pending()
            .iter()
            .all(|request| !matches!(request, NetworkRequest::UdpBind { .. }))
    );
    assert!(h.k.validate_network_state().is_ok());

    // SO_ERROR consumes the one-shot open error, after which bind succeeds.
    let value = h.scratch(&[0u8; 4]);
    let len = h.scratch(&4u32.to_le_bytes());
    assert_eq!(
        h.sys(
            Sysno::Getsockopt,
            [fd as u64, SOL_SOCKET as u64, SO_ERROR as u64, value, len, 0]
        ),
        0
    );
    assert_eq!(
        i32::from_le_bytes(h.mem.read(value, 4).unwrap().try_into().unwrap()),
        -(Errno::NoBufs.return_value() as i32)
    );
    h.bind_ok(fd, &bind_raw);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
}

#[test]
fn udp_bind_error_is_consumed_when_non_bind_operation_opens_socket() {
    let policy = NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap();
    let mut h = setup(policy);
    let fd = h.udp();
    let bind_raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let (_, _, _, _addr) = h.start_bind(fd, &bind_raw);
    let (bind_id, _, _) = h.bind_req();
    assert!(
        h.complete(NetworkCompletion::UdpBind {
            request_id: bind_id,
            result: Err(NetError::AddrInUse),
        })
        .unwrap()
    );
    h.k.poll_wakeups();

    // A non-bind operation advances the socket instead of retrying bind. The
    // stale bind error must not poison the UdpOpen request/state validation or
    // resurface on a later bind after connect.
    assert_eq!(h.connect_raw(fd, &sockaddr_v4([127, 0, 0, 1], 8080)), 0);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let open_id = h
        .pending()
        .into_iter()
        .find_map(|request| match request {
            NetworkRequest::UdpOpen { request_id, .. } => Some(request_id),
            _ => None,
        })
        .expect("UdpOpen request");
    assert!(
        h.complete(NetworkCompletion::UdpOpen {
            request_id: open_id,
            result: Ok(v4_bytes([0, 0, 0, 0], 40000)),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let addr2 = h.scratch(&bind_raw);
    let (out, r) = h.bind_call(fd, addr2, bind_raw.len() as u64);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::Inval));
    h.close(fd);
}

#[test]
fn udp_bind_pending_rejects_second_bind_without_duplicate_request() {
    let mut h = setup(policy_udp_in(5353));
    let fd = h.udp();
    let raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let (_, sid, endpoint, addr) = h.start_bind(fd, &raw);
    let (out, r) = h.bind_call(fd, addr, raw.len() as u64);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::Inval));
    assert_eq!(
        h.pending()
            .iter()
            .filter(|request| matches!(request, NetworkRequest::UdpBind { .. }))
            .count(),
        1
    );
    // Complete the original wait; the pending bind remains valid and bound.
    let (bind_id, _, _) = h.bind_req();
    assert!(
        h.complete(NetworkCompletion::UdpBind {
            request_id: bind_id,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert!(h.k.net_sockets()[&sid].bind_request.is_none());
    assert!(h.k.net_sockets()[&sid].inbound_bound);
    assert_eq!(h.k.net_sockets()[&sid].local, Some(endpoint));
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
}

#[test]
fn udp_bound_learned_peer_eviction_preserves_pending_send_destination() {
    let mut h = setup(policy_udp_in(5353));
    let fd = h.udp();
    let (sid, _) = h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 5353));
    for port in 40000..(40000 + NET_UDP_MAX_LEARNED_PEERS as u16) {
        h.deliver(sid, v4(1, port), b"d");
        assert_eq!(h.recv_from(fd, 4, 0, false).0, 1);
    }
    assert_eq!(
        h.k.net_sockets()[&sid].learned_peers.len(),
        NET_UDP_MAX_LEARNED_PEERS
    );
    let first = sockaddr_v4([127, 0, 0, 1], 40000);
    let second = sockaddr_v4([127, 0, 0, 1], 40001);
    assert_eq!(h.send_to(fd, b"r", Some(&first)), 1);
    assert_eq!(h.send_to(fd, b"q", Some(&second)), 1);
    let (_, _, dest, _) = h.send_req();
    assert_eq!(dest, v4(1, 40000));

    // Overflow evicts the oldest non-referenced peer (40002) rather than the
    // destinations of the queued/in-flight replies.
    h.deliver(sid, v4(1, 40100), b"new");
    let socket = &h.k.net_sockets()[&sid];
    assert_eq!(socket.learned_peers.len(), NET_UDP_MAX_LEARNED_PEERS);
    assert!(socket.learned_peers.contains(&v4(1, 40000)));
    assert!(socket.learned_peers.contains(&v4(1, 40001)));
    assert!(socket.learned_peers.contains(&v4(1, 40100)));
    assert!(!socket.learned_peers.contains(&v4(1, 40002)));
    assert_eq!(h.k.validate_network_state(), Ok(()));

    let (send_id, _, _, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: send_id,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let (_, _, next_dest, _) = h.send_req();
    assert_eq!(next_dest, v4(1, 40001));
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (next_id, _, _, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: next_id,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 40002))),
        neg(Errno::Acces)
    );
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
}

#[test]
fn udp_bound_connect_retains_only_queued_learned_destinations_until_send_completion() {
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), 40001)
        .unwrap();
    let mut h = setup(policy);
    let fd = h.udp();
    let (sid, _) = h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 5353));
    let q = v4(1, 40000);
    let stale = v4(1, 40002);
    h.deliver(sid, q, b"q");
    assert_eq!(h.recv_from(fd, 4, 0, false).0, 1);
    h.deliver(sid, stale, b"r");
    assert_eq!(h.recv_from(fd, 4, 0, false).0, 1);
    assert_eq!(
        h.send_to(fd, b"r", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        1
    );
    assert_eq!(
        h.send_to(fd, b"q", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        1
    );
    let (_, _, first_dest, _) = h.send_req();
    assert_eq!(first_dest, q);

    assert_eq!(h.connect_raw(fd, &sockaddr_v4([127, 0, 0, 1], 40001)), 0);
    let socket = &h.k.net_sockets()[&sid];
    assert!(socket.learned_peers.contains(&q));
    assert!(!socket.learned_peers.contains(&stale));
    assert_eq!(h.k.validate_network_state(), Ok(()));
    // Connected explicit sendto cannot use retained learned-only destinations.
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        neg(Errno::Acces)
    );

    let (first_id, _, _, _) = h.send_req();
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: first_id,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert!(h.k.net_sockets()[&sid].learned_peers.contains(&q));
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (second_id, _, second_dest, _) = h.send_req();
    assert_eq!(second_dest, q);
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: second_id,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert!(h.k.net_sockets()[&sid].learned_peers.is_empty());
    assert_eq!(h.k.validate_network_state(), Ok(()));
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        neg(Errno::Acces)
    );
    // Connected send to the outbound-allowed peer still works.
    assert_eq!(h.send_to(fd, b"p", None), 1);
    let (peer_send, _, dest, _) = h.send_req();
    assert_eq!(dest, v4(1, 40001));
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: peer_send,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
}

#[test]
fn udp_stale_bind_error_survives_budget_failure() {
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap();
    let mut h = setup(policy);
    let udp_fd = h.udp();
    let udp_sid = *h.k.net_sockets().keys().max().unwrap();
    let bind_raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let (_, _, _, _addr) = h.start_bind(udp_fd, &bind_raw);
    let (bind_id, _, _) = h.bind_req();
    assert!(
        h.complete(NetworkCompletion::UdpBind {
            request_id: bind_id,
            result: Err(NetError::AddrInUse),
        })
        .unwrap()
    );
    h.k.poll_wakeups();

    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    let mut hit_cap = false;
    for _ in 0..5000 {
        let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        assert!(fd >= 0);
        let r = h.connect_raw(fd, &target);
        if r == neg(Errno::NoBufs) {
            hit_cap = true;
            h.close(fd);
            break;
        }
        assert_eq!(r, neg(Errno::InProgress));
        h.close(fd);
    }
    assert!(hit_cap);
    assert_eq!(
        h.connect_raw(udp_fd, &sockaddr_v4([127, 0, 0, 1], 8080)),
        neg(Errno::NoBufs)
    );
    assert!(h.k.net_sockets()[&udp_sid].udp_bind_error.is_some());
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(udp_fd);
}

#[test]
fn udp_bound_disconnect_before_queued_send_completion_prunes_retained_peer() {
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), 40001)
        .unwrap();
    let mut h = setup(policy);
    let fd = h.udp();
    let (sid, _) = h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 5353));
    let q = v4(1, 40000);
    let legitimate = v4(1, 41002);
    h.deliver(sid, q, b"q");
    assert_eq!(h.recv_from(fd, 4, 0, false).0, 1);
    assert_eq!(
        h.send_to(fd, b"r", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        1
    );
    assert_eq!(h.connect_raw(fd, &sockaddr_v4([127, 0, 0, 1], 40001)), 0);
    let mut unspec = vec![0u8; 16];
    unspec[0..2].copy_from_slice(&(AF_UNSPEC as u16).to_le_bytes());
    assert_eq!(h.connect_raw(fd, &unspec), 0);
    // A legitimate new source learned after disconnect must survive queue
    // completion pruning, while the connect-retained old peer is dropped.
    h.deliver(sid, legitimate, b"new");
    assert_eq!(h.k.net_sockets()[&sid].learned_peers.len(), 2);
    assert_eq!(h.k.net_sockets()[&sid].queued_learned_peers.len(), 1);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (send_id, _, dest, _) = h.send_req();
    assert_eq!(dest, q);
    assert!(
        h.complete(NetworkCompletion::UdpSend {
            request_id: send_id,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let socket = &h.k.net_sockets()[&sid];
    assert!(!socket.learned_peers.contains(&q));
    assert!(socket.learned_peers.contains(&legitimate));
    assert!(socket.queued_learned_peers.is_empty());
    assert_eq!(h.k.validate_network_state(), Ok(()));
    assert_eq!(
        h.send_to(fd, b"x", Some(&sockaddr_v4([127, 0, 0, 1], 40000))),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.send_to(fd, b"r", Some(&sockaddr_v4([127, 0, 0, 1], 41002))),
        1
    );
    assert_eq!(h.k.validate_network_state(), Ok(()));
    h.close(fd);
}

#[test]
fn udp_connect_purges_queued_datagrams_from_other_sources() {
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), 5353)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), 9090)
        .unwrap();
    let mut h = setup(policy);
    let fd = h.udp();
    let raw = sockaddr_v4([127, 0, 0, 1], 5353);
    let (sid, _) = h.bind_ok(fd, &raw);
    let source_a = v4(2, 40001);
    h.deliver(sid, source_a, b"old");
    // The datagram is queued because the guest has not called recv yet.
    let b_raw = sockaddr_v4([127, 0, 0, 1], 9090);
    assert_eq!(h.connect_raw(fd, &b_raw), 0);
    assert_eq!(h.k.validate_network_state(), Ok(()));
    let (r, data, _) = h.recv_from(fd, 16, MSG_DONTWAIT, true);
    assert_eq!(r, neg(Errno::Again));
    assert!(data.is_empty());
}
