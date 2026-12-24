use dinoe_abi::PAGE_SIZE;
use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::O_NONBLOCK;
use dinoe_abi::socket::*;
use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_kernel::process::BlockReason;
use dinoe_kernel::vfs::MemFs;
use dinoe_kernel::{
    AcceptedConnection, Kernel, Limits, NetError, NetIp, NetState, NetworkCompletion,
    NetworkEndpoint, NetworkPolicy, NetworkRequest, SyscallOutcome,
};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const LENPTR: u64 = DATA + 0x6000;
const HEAP: u64 = 0x4_0000;
const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLL_MASK: i16 = POLLIN | POLLOUT | POLLERR | POLLHUP;

fn neg(e: Errno) -> i64 {
    e.return_value()
}

fn v4(ip: [u8; 4], port: u16) -> NetworkEndpoint {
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

fn policy(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap()
}

fn policy_v6(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_tcp_inbound("::1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("::1".parse().unwrap(), port)
        .unwrap()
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
    let mut k = Kernel::new(MemFs::with_default_devices(), Vec::new(), HEAP, limits, 7);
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

    fn tcp(&mut self) -> i64 {
        self.socket(AF_INET, SOCK_STREAM, 0)
    }

    fn tcp6(&mut self) -> i64 {
        self.socket(AF_INET6, SOCK_STREAM, 0)
    }

    fn close(&mut self, fd: i64) {
        assert_eq!(self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }

    fn call_raw_addr(&mut self, nr: Sysno, fd: i64, raw: &[u8], len: u64) -> (SyscallOutcome, i64) {
        let addr = self.scratch(raw);
        let out = self.call(nr, [fd as u64, addr, len, 0, 0, 0]);
        (out, self.cpu.reg(0) as i64)
    }

    fn bind(&mut self, fd: i64, raw: &[u8], len: u64) -> SyscallOutcome {
        let (out, _) = self.call_raw_addr(Sysno::Bind, fd, raw, len);
        out
    }

    fn bind_sys(&mut self, fd: i64, raw: &[u8], len: u64) -> i64 {
        assert_eq!(self.bind(fd, raw, len), SyscallOutcome::Completed);
        self.cpu.reg(0) as i64
    }

    fn bind_ok(&mut self, fd: i64, raw: &[u8]) {
        assert_eq!(self.bind_sys(fd, raw, raw.len() as u64), 0);
    }

    fn listen_call(&mut self, fd: i64, backlog: i64) -> (SyscallOutcome, i64) {
        let out = self.call(Sysno::Listen, [fd as u64, backlog as u64, 0, 0, 0, 0]);
        (out, self.cpu.reg(0) as i64)
    }

    fn accept_call(
        &mut self,
        fd: i64,
        with_flags: bool,
        flags: u32,
        addr: u64,
        lenptr: u64,
    ) -> (SyscallOutcome, i64) {
        let nr = if with_flags {
            Sysno::Accept4
        } else {
            Sysno::Accept
        };
        let out = self.call(nr, [fd as u64, addr, lenptr, u64::from(flags), 0, 0]);
        (out, self.cpu.reg(0) as i64)
    }

    fn accept_sys(&mut self, fd: i64, flags: u32) -> i64 {
        let (out, r) = self.accept_call(fd, true, flags, 0, 0);
        assert_eq!(out, SyscallOutcome::Completed);
        r
    }

    fn pending(&self) -> Vec<NetworkRequest> {
        self.k.pending_network_requests()
    }

    fn complete(&mut self, completion: NetworkCompletion) -> Result<bool, String> {
        self.k.complete_network_request(completion)
    }

    fn tcp_listen_req(&self) -> Option<(u64, u64, NetworkEndpoint, u16, bool, bool, bool)> {
        self.pending()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::TcpListen {
                    request_id,
                    socket_id,
                    endpoint,
                    backlog,
                    nodelay,
                    keepalive,
                    reuseaddr,
                } => Some((
                    request_id, socket_id, endpoint, backlog, nodelay, keepalive, reuseaddr,
                )),
                _ => None,
            })
    }

    fn tcp_accept_req(&self) -> Option<(u64, u64, u64)> {
        self.pending()
            .into_iter()
            .find_map(|request| match request {
                NetworkRequest::TcpAccept {
                    request_id,
                    socket_id,
                    accepted_socket_id,
                } => Some((request_id, socket_id, accepted_socket_id)),
                _ => None,
            })
    }

    fn start_listen(&mut self, fd: i64, backlog: u64) -> (u64, u64, NetworkEndpoint, u16) {
        let (out, _) = self.listen_call(fd, backlog as i64);
        assert_eq!(out, SyscallOutcome::Blocked, "listen must block on host");
        let req = self.tcp_listen_req().expect("TcpListen request");
        (req.0, req.1, req.2, req.3)
    }

    fn queued_accept_req(&mut self) -> (u64, u64, u64) {
        let (request_id, socket_id, child_id) = self.tcp_accept_req().expect("TcpAccept request");
        let listener = self.k.net_sockets()[&socket_id].clone();
        let local = listener.local.expect("listener local");
        let peer = match local.ip {
            NetIp::V4(_) => v4([127, 0, 0, 1], 40001),
            NetIp::V6(_) => v6_loopback(40002),
        };
        assert!(
            self.complete(NetworkCompletion::TcpAccept {
                request_id,
                result: Ok(AcceptedConnection { local, peer }),
            })
            .unwrap()
        );
        (request_id, socket_id, child_id)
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

    fn i32opt(&mut self, fd: i64, level: u32, opt: u32) -> i32 {
        let (raw, len) = self.getsockopt(fd, level, opt, 4).unwrap();
        assert_eq!(len, 4);
        i32::from_le_bytes(raw.try_into().unwrap())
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
}

#[test]
fn bind_parser_policy_conflicts_and_v6_normalization() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8080)
            .unwrap()
            .allow_tcp_inbound("::1".parse().unwrap(), 8443)
            .unwrap()
            .allow_tcp_inbound("192.0.2.1".parse().unwrap(), 9090)
            .unwrap(),
    );
    let fd = h.tcp();
    let good = sockaddr_v4([127, 0, 0, 1], 8080);
    assert_eq!(h.bind_sys(fd, &[], 0), neg(Errno::Inval), "null len 0");
    for len in [2u64, 16] {
        assert_eq!(
            h.sys(Sysno::Bind, [fd as u64, 0, len, 0, 0, 0]),
            neg(Errno::Fault),
            "null ptr len {len}"
        );
    }
    assert_eq!(h.bind_sys(fd, &good, 0), neg(Errno::Inval));
    assert_eq!(h.bind_sys(fd, &good, 1), neg(Errno::Inval));
    assert_eq!(h.bind_sys(fd, &good, 15), neg(Errno::Inval));
    assert_eq!(h.bind_sys(fd, &good, 129), neg(Errno::Inval));
    assert_eq!(h.bind_sys(fd, &good, 0xffff_ffff), neg(Errno::Inval));
    // Valid 16..=128 is accepted (extra bytes ignored after full copy).
    let mut padded = good.clone();
    padded.extend_from_slice(&[0u8; 16]);
    assert_eq!(h.bind_sys(fd, &padded, padded.len() as u64), 0);
    assert_eq!(h.bind_sys(fd, &good, 16), neg(Errno::Inval));
    // Second live listener on the same endpoint conflicts regardless of reuse.
    let fd2 = h.tcp();
    assert_eq!(
        h.setsockopt(fd2, SOL_SOCKET, SO_REUSEADDR, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(h.bind_sys(fd2, &good, 16), neg(Errno::AddrInUse));
    h.close(fd);
    assert!(
        h.pending().is_empty(),
        "kernel bind reservation needs no host request"
    );
    assert_eq!(h.bind_sys(fd2, &good, 16), 0);
    h.close(fd2);

    // Family/length matrix on fresh sockets.
    let f = h.tcp();
    // IPv4 sockets check sockaddr_in length before family (Linux probe).
    assert_eq!(
        h.bind_sys(f, &sockaddr_v6([0; 16], 8443), 15),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.bind_sys(f, &sockaddr_v6([0; 16], 8443), 2),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.bind_sys(f, &sockaddr_v6([0; 16], 8443), 28),
        neg(Errno::AddrFamilySupport)
    );
    assert_eq!(
        h.bind_sys(f, &sockaddr_v6([0; 16], 8443), 16),
        neg(Errno::AddrFamilySupport)
    );
    let fam0 = {
        let mut raw = vec![0u8; 16];
        raw[0..2].copy_from_slice(&(AF_UNSPEC as u16).to_le_bytes());
        raw
    };
    assert_eq!(h.bind_sys(f, &fam0, 16), neg(Errno::AddrFamilySupport));
    // Wildcard, port 0, mapped and unlisted endpoints are policy-denied.
    assert_eq!(
        h.bind_sys(f, &sockaddr_v4([0, 0, 0, 0], 8080), 16),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.bind_sys(f, &sockaddr_v4([127, 0, 0, 1], 0), 16),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.bind_sys(f, &sockaddr_v4([127, 0, 0, 1], 8081), 16),
        neg(Errno::Acces)
    );
    h.close(f);

    let f6 = h.tcp6();
    assert_eq!(
        h.setsockopt(f6, IPPROTO_IPV6, IPV6_V6ONLY, &0i32.to_le_bytes()),
        0
    );
    assert_eq!(h.i32opt(f6, IPPROTO_IPV6, IPV6_V6ONLY), 0);
    let loop6 = sockaddr_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 8443);
    assert_eq!(h.bind_sys(f6, &loop6, 16), neg(Errno::Inval));
    assert_eq!(
        h.bind_sys(f6, &sockaddr_v4([127, 0, 0, 1], 8443), 24),
        neg(Errno::AddrFamilySupport)
    );
    assert_eq!(h.bind_sys(f6, &loop6, 24), 0);
    assert_eq!(h.i32opt(f6, IPPROTO_IPV6, IPV6_V6ONLY), 1);
    assert_eq!(
        h.setsockopt(f6, IPPROTO_IPV6, IPV6_V6ONLY, &0i32.to_le_bytes()),
        neg(Errno::Inval)
    );
    let mapped = {
        let mut ip = [0u8; 16];
        ip[10] = 0xff;
        ip[11] = 0xff;
        ip[12..16].copy_from_slice(&[127, 0, 0, 1]);
        sockaddr_v6(ip, 8443)
    };
    let fm = h.tcp6();
    assert_eq!(h.bind_sys(fm, &mapped, 28), neg(Errno::Acces));
    assert_eq!(
        h.bind_sys(fm, &sockaddr_v6([0; 16], 8443), 28),
        neg(Errno::Acces)
    );
    h.close(fm);
    h.close(f6);

    // Full declared-length copy faults at a page boundary.
    let near = DATA + 64 * PAGE_SIZE as u64 - 28;
    let loop6_raw = loop6.clone();
    h.mem.write(near, &loop6_raw).unwrap();
    let fp = h.tcp6();
    assert_eq!(h.sys(Sysno::Bind, [fp as u64, near, 28, 0, 0, 0]), 0);
    h.close(fp);
    let fp = h.tcp6();
    assert_eq!(
        h.sys(Sysno::Bind, [fp as u64, near, 29, 0, 0, 0]),
        neg(Errno::Fault)
    );
    h.close(fp);

    // Nonlocal allowed endpoint binds locally then host listen fails asynchronously.
    let fnl = h.tcp();
    let nonlocal = sockaddr_v4([192, 0, 2, 1], 9090);
    h.bind_ok(fnl, &nonlocal);
    let (rid, sid, endpoint, backlog) = h.start_listen(fnl, 7);
    assert!(h.k.net_sockets().contains_key(&sid));
    assert_eq!(endpoint, v4([192, 0, 2, 1], 9090));
    assert_eq!(backlog, 7);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Err(NetError::AddrNotAvail),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let (out, r) = h.listen_call(fnl, 7);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::AddrNotAvail));
    assert_eq!(h.k.net_sockets()[&sid].state, NetState::Bound);
    assert!(h.k.validate_network_state().is_ok());
    h.close(fnl);
}

#[test]
fn listen_blocking_backlog_clamp_repeat_and_errors() {
    let mut h = setup(policy(8080));
    let unbound = h.tcp();
    assert_eq!(h.listen_call(unbound, 1).1, neg(Errno::Inval));
    h.close(unbound);
    let dgram = h.socket(AF_INET, SOCK_DGRAM, 0);
    assert_eq!(h.listen_call(dgram, 1).1, neg(Errno::NotSup));
    h.close(dgram);

    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_ACCEPTCONN), 0);
    assert_eq!(
        h.setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(
        h.setsockopt(srv, IPPROTO_TCP, TCP_NODELAY, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(
        h.setsockopt(srv, SOL_SOCKET, SO_KEEPALIVE, &1i32.to_le_bytes()),
        0
    );
    let timeout = {
        let mut tv = [0u8; 16];
        tv[8..16].copy_from_slice(&250_000i64.to_le_bytes());
        tv
    };
    assert_eq!(h.setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &timeout), 0);

    // Negative backlog clamps high (unsigned), request has captured options.
    let (rid, sid, endpoint, _backlog) = h.start_listen(srv, u64::MAX);
    let req = h.tcp_listen_req().unwrap();
    assert_eq!(req.0, rid);
    assert_eq!(req.1, sid);
    assert_eq!(req.2, endpoint);
    assert_eq!(req.3, 127);
    assert!(req.4);
    assert!(req.5);
    assert!(req.6);
    assert_eq!(
        h.k.net_sockets()[&sid].state,
        NetState::ListenPending { request_id: rid }
    );
    assert_eq!(h.k.net_sockets()[&sid].listen_backlog, 127);
    assert!(h.k.validate_network_state().is_ok());
    // Repeated listen while pending waits the same request without a duplicate.
    let before = h.pending().len();
    let (out, _) = h.listen_call(srv, 3);
    assert_eq!(out, SyscallOutcome::Blocked);
    assert_eq!(h.pending().len(), before);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 3).1, 0);
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_ACCEPTCONN), 1);
    assert_eq!(h.revents(srv, POLL_MASK), 0);
    assert_eq!(h.revents(srv, POLLIN), 0);
    assert_eq!(h.revents(srv, POLLOUT), 0);
    let accept_req = h.tcp_accept_req().expect("standing accept after listen");
    assert_eq!(accept_req.1, sid);
    assert_eq!(
        h.k.net_sockets()[&sid].pending_accept.unwrap().request_id,
        accept_req.0
    );
    // Repeated listen updates kernel backlog only.
    let pending_before = h.pending().len();
    assert_eq!(h.listen_call(srv, 0).1, 0);
    assert_eq!(h.listen_call(srv, 1000).1, 0);
    assert_eq!(h.k.net_sockets()[&sid].listen_backlog, 127);
    assert_eq!(h.pending().len(), pending_before);
    assert_eq!(h.k.net_sockets()[&sid].accept_queue.len(), 0);
    assert!(h.k.validate_network_state().is_ok());
    // Listener operations/options.
    assert_eq!(
        h.setsockopt(srv, IPPROTO_IPV6, IPV6_V6ONLY, &1i32.to_le_bytes()),
        neg(Errno::NoProtoOpt)
    );
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_TYPE), 1);
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_PROTOCOL), 6);
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_DOMAIN), AF_INET as i32);
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_ERROR), 0);
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_SNDBUF), 65536);
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_RCVBUF), 65536);
    // Listener connect -> EISCONN, shutdown/listener op checks.
    let addr = h.scratch(&sockaddr_v4([127, 0, 0, 1], 8080));
    assert_eq!(
        h.sys(Sysno::Connect, [srv as u64, addr, 16, 0, 0, 0]),
        neg(Errno::IsConn)
    );
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [srv as u64, addr, 1, MSG_NOSIGNAL as u64, 0, 0]
        ),
        neg(Errno::Pipe)
    );
    assert_eq!(
        h.sys(Sysno::Recvfrom, [srv as u64, addr, 4, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    assert_eq!(
        h.sys(Sysno::Shutdown, [srv as u64, SHUT_RD as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.sys(Sysno::Shutdown, [srv as u64, SHUT_WR as u64, 0, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    assert_eq!(
        h.sys(Sysno::Shutdown, [srv as u64, SHUT_RDWR as u64, 0, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    assert_eq!(
        h.sys(Sysno::Getpeername, [srv as u64, addr, LENPTR, 0, 0, 0]),
        neg(Errno::NotConn)
    );
    h.close(srv);
    // Closing a listening socket cancels pending Accept and queues Close(listener)+Close(child).
    let close_reqs: Vec<_> = h
        .pending()
        .into_iter()
        .filter_map(|r| match r {
            NetworkRequest::Close {
                request_id,
                socket_id,
            } => Some((request_id, socket_id)),
            _ => None,
        })
        .collect();
    assert_eq!(close_reqs.len(), 2);
    assert_eq!(close_reqs[0].1, sid);
    assert_eq!(close_reqs[1].1, accept_req.2);
    assert!(close_reqs[0].0 < close_reqs[1].0);
    assert!(!h.k.net_sockets().contains_key(&sid));
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn listen_failure_is_consumed_once_then_retryable() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8081)
            .unwrap(),
    );
    let fd = h.tcp();
    h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 8081));
    let (rid, sid, _, _) = h.start_listen(fd, 2);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Err(NetError::AddrInUse),
        })
        .unwrap()
    );
    assert_eq!(
        h.k.net_sockets()[&sid].state,
        NetState::ListenFailed {
            error: NetError::AddrInUse
        }
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(fd, 2).1, neg(Errno::AddrInUse));
    assert_eq!(h.k.net_sockets()[&sid].state, NetState::Bound);
    assert_eq!(h.revents(fd, POLL_MASK), POLLOUT | POLLHUP);
    let (rid2, _, _, _) = h.start_listen(fd, 2);
    assert_ne!(rid, rid2);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid2,
            result: Ok(()),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(fd, 2).1, 0);
    h.close(fd);
}

#[test]
fn accept_queue_flags_options_poll_and_fault_semantics() {
    let mut h = setup(policy(8080));
    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    assert_eq!(
        h.setsockopt(srv, SOL_SOCKET, SO_KEEPALIVE, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(
        h.setsockopt(srv, IPPROTO_TCP, TCP_NODELAY, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(
        h.setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &1i32.to_le_bytes()),
        0
    );
    assert_eq!(h.listen_call(srv, 0).0, SyscallOutcome::Blocked);
    let rid = h.tcp_listen_req().unwrap().0;
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 0).1, 0);
    assert_eq!(h.revents(srv, POLL_MASK), 0);
    // Backlog 0 => capacity 1: after one completion no next TcpAccept is armed.
    let (req_id, listener_id, child_id) = h.queued_accept_req();
    assert_eq!(listener_id, 1);
    let listener = h.k.net_sockets()[&listener_id].clone();
    assert_eq!(listener.accept_queue.len(), 1);
    assert_eq!(listener.pending_accept, None);
    assert!(h.tcp_accept_req().is_none());
    assert_eq!(
        h.k.net_sockets()[&child_id].state,
        NetState::AcceptedPending
    );
    assert_eq!(h.k.net_sockets()[&child_id].refs, 1);
    assert!(h.k.net_sockets()[&child_id].keepalive);
    assert!(h.k.net_sockets()[&child_id].nodelay);
    assert!(h.k.net_sockets()[&child_id].reuseaddr);
    assert!(h.k.validate_network_state().is_ok());
    assert_eq!(h.revents(srv, POLLIN), POLLIN);
    assert_eq!(h.revents(srv, POLLOUT), 0);
    assert_eq!(h.revents(srv, POLL_MASK), POLLIN);
    // Invalid accept4 flags are rejected without consuming the queued child.
    assert_eq!(h.accept_sys(srv, 0x10), neg(Errno::Inval));
    assert_eq!(h.k.net_sockets()[&listener_id].accept_queue.len(), 1);
    // Bad addr pointer + valid length consumes/drops the child (Linux behavior).
    let lenptr = h.scratch(&16u32.to_le_bytes());
    let (out, r) = h.accept_call(srv, true, 0, 1, lenptr);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::Fault));
    assert!(h.k.net_sockets()[&listener_id].accept_queue.is_empty());
    assert!(!h.k.net_sockets().contains_key(&child_id));
    assert_eq!(h.revents(srv, POLLIN), 0);
    // Child drop queued a Close(child) and a fresh TcpAccept is armed.
    assert!(h.pending().iter().any(|r| matches!(
        r,
        NetworkRequest::Close { socket_id, .. } if *socket_id == child_id
    )));
    let _ = req_id;
    assert!(h.tcp_accept_req().is_some());
    // Queue another child and accept with accept4 NB|CLOEXEC and cap-7 addr output.
    let (_, _, child2) = h.queued_accept_req();
    let outbuf = DATA + 0x9000;
    h.mem.write(outbuf, &[0xAAu8; 64]).unwrap();
    let len = h.scratch(&128u32.to_le_bytes());
    let (out, fd) = h.accept_call(srv, true, SOCK_NONBLOCK | SOCK_CLOEXEC, outbuf, len);
    assert_eq!(out, SyscallOutcome::Completed);
    assert!(fd >= 0, "accept fd {fd}");
    let socket = h.k.net_sockets()[&child2].clone();
    assert_eq!(socket.state, NetState::Connected);
    assert!(socket.nonblock);
    assert_eq!(h.mem.read(len, 4).unwrap(), 16u32.to_le_bytes());
    let raw = h.mem.read(outbuf, 16).unwrap();
    assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), AF_INET as u16);
    assert_eq!(u16::from_be_bytes([raw[2], raw[3]]), 40001);
    assert_eq!(&raw[4..8], &[127, 0, 0, 1]);
    assert_eq!(
        h.sys(Sysno::Fcntl, [fd as u64, 1, 0, 0, 0, 0]),
        1,
        "accept4 CLOEXEC sets FD_CLOEXEC"
    );
    // accept armed next request after queue freed.
    assert!(h.tcp_accept_req().is_some());
    // Output NULL addr ignores a bad lenptr.
    let (_, _, child3) = h.queued_accept_req();
    let (out, fd3) = h.accept_call(srv, false, 0, 0, 1);
    assert_eq!(out, SyscallOutcome::Completed);
    assert!(fd3 >= 0, "null addr accept fd {fd3}");
    // Nonblocking accept on empty listener returns EAGAIN; restore blocking.
    let fl = h.sys(Sysno::Fcntl, [srv as u64, 3, 0, 0, 0, 0]);
    assert!(fl >= 0);
    assert_eq!(
        h.sys(
            Sysno::Fcntl,
            [srv as u64, 4, (fl | O_NONBLOCK as i64) as u64, 0, 0, 0]
        ),
        0
    );
    assert_eq!(h.accept_sys(srv, 0), neg(Errno::Again));
    assert_eq!(h.sys(Sysno::Fcntl, [srv as u64, 4, fl as u64, 0, 0, 0]), 0);
    // Caps/truncation: accept without flags yields blocking child.
    let (_, _, child4) = h.queued_accept_req();
    let cap7 = h.scratch(&7u32.to_le_bytes());
    let out7 = DATA + 0x9100;
    h.mem.write(out7, &[0xAAu8; 64]).unwrap();
    let (out, fd4) = h.accept_call(srv, true, 0, out7, cap7);
    assert_eq!(out, SyscallOutcome::Completed);
    assert!(fd4 >= 0);
    assert_eq!(h.mem.read(cap7, 4).unwrap(), 16u32.to_le_bytes());
    assert_eq!(
        &h.mem.read(out7, 7).unwrap()[0..2],
        &(AF_INET as u16).to_le_bytes()
    );
    assert_eq!(&h.mem.read(out7, 16).unwrap()[7..16], &[0xAAu8; 9]);
    assert!(!h.k.net_sockets()[&child4].nonblock);
    assert_eq!(h.k.net_sockets()[&child3].state, NetState::Connected);
    assert_eq!(h.k.net_sockets()[&child2].state, NetState::Connected);
    // Accept timeout is a deterministic virtual deadline EAGAIN.
    h.close(srv);
    let srv3 = h.tcp();
    h.bind_ok(srv3, &sockaddr_v4([127, 0, 0, 1], 8080));
    let tv = {
        let mut tv = [0u8; 16];
        tv[8..16].copy_from_slice(&1_000i64.to_le_bytes());
        tv
    };
    assert_eq!(h.setsockopt(srv3, SOL_SOCKET, SO_RCVTIMEO, &tv), 0);
    assert_eq!(h.listen_call(srv3, 4).0, SyscallOutcome::Blocked);
    let rid3 = h.tcp_listen_req().unwrap().0;
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid3,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv3, 4).1, 0);
    // Drain/ignore standing accept? Blocking accept waits with timeout.
    let (out, _) = h.accept_call(srv3, false, 0, 0, 0);
    assert_eq!(out, SyscallOutcome::Blocked);
    let reason = h.k.thread(1).unwrap().blocked.clone().unwrap();
    assert!(matches!(
        reason,
        BlockReason::NetAccept { sock, deadline: Some(_) }
            if h.k.net_sockets()[&sock].state == NetState::Listening
    ));
    assert!(h.k.next_wake_deadline_ns().is_some());
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    let (out, r) = h.accept_call(srv3, false, 0, 0, 0);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::Again));
    h.close(srv3);
}

#[test]
fn accept_completion_validation_cleanup_and_fork_shared_queue() {
    let mut h = setup(policy(8080));
    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    let (rid, sid, _, _) = h.start_listen(srv, 4);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 4).1, 0);
    // Malformed accept completion (wrong local) is rejected without consuming pending.
    let (areq, listener_id, _child_id) = h.tcp_accept_req().unwrap();
    let wrong_local = v4([127, 0, 0, 1], 9999);
    assert!(
        h.complete(NetworkCompletion::TcpAccept {
            request_id: areq,
            result: Ok(AcceptedConnection {
                local: wrong_local,
                peer: v4([127, 0, 0, 1], 40001),
            }),
        })
        .is_err()
    );
    assert_eq!(
        h.k.net_sockets()[&listener_id]
            .pending_accept
            .unwrap()
            .request_id,
        areq
    );
    assert!(h.k.validate_network_state().is_ok());
    // Queue two children.
    let (_, _, child_a) = h.queued_accept_req();
    let (_, _, child_b) = h.queued_accept_req();
    assert_eq!(h.k.net_sockets()[&sid].accept_queue.len(), 2);
    // Accept first child; it becomes an active Connected stream that survives listener close.
    let fd_a = h.accept_sys(srv, 0);
    assert!(fd_a >= 0);
    assert_eq!(h.k.net_sockets()[&child_a].state, NetState::Connected);
    // Listener close with queued child_b plus pending accept cancellation cleanup.
    let pending_child = h.tcp_accept_req().unwrap().2;
    h.close(srv);
    let closes: Vec<(u64, u64)> = h
        .pending()
        .into_iter()
        .filter_map(|r| match r {
            NetworkRequest::Close {
                request_id,
                socket_id,
            } => Some((request_id, socket_id)),
            _ => None,
        })
        .collect();
    assert!(closes.iter().any(|(_, id)| *id == sid));
    assert!(closes.iter().any(|(_, id)| *id == pending_child));
    assert!(closes.iter().any(|(_, id)| *id == child_b));
    assert!(!closes.iter().any(|(_, id)| *id == child_a));
    assert!(!h.k.net_sockets().contains_key(&sid));
    assert!(!h.k.net_sockets().contains_key(&child_b));
    assert!(h.k.net_sockets().contains_key(&child_a));
    assert_eq!(h.k.net_sockets()[&child_a].state, NetState::Connected);
    // Close active child emits its own Close.
    h.close(fd_a);
    assert!(!h.k.net_sockets().contains_key(&child_a));
    assert!(h.pending().iter().any(|r| matches!(
        r,
        NetworkRequest::Close { socket_id, .. } if *socket_id == child_a
    )));
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn accept_errors_poll_and_so_error_rearm_and_ipv6_names() {
    let mut h = setup(policy_v6(8443));
    let srv = h.tcp6();
    let loop6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    h.bind_ok(srv, &sockaddr_v6(loop6, 8443));
    assert_eq!(h.i32opt(srv, IPPROTO_IPV6, IPV6_V6ONLY), 1);
    let (rid, sid, _, _) = h.start_listen(srv, 4);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 4).1, 0);
    // AcceptError -> listener_error, poll ERR, accept consumes and re-arms Accept.
    let (areq, _, _) = h.tcp_accept_req().unwrap();
    assert!(
        h.complete(NetworkCompletion::TcpAccept {
            request_id: areq,
            result: Err(NetError::Aborted),
        })
        .unwrap()
    );
    assert_eq!(
        h.k.net_sockets()[&sid].listener_error,
        Some(NetError::Aborted)
    );
    assert!(h.k.net_sockets()[&sid].pending_accept.is_none());
    assert_eq!(h.revents(srv, POLL_MASK), POLLERR);
    assert_eq!(h.accept_sys(srv, 0), neg(Errno::ConnAborted));
    assert!(h.k.net_sockets()[&sid].listener_error.is_none());
    assert!(h.tcp_accept_req().is_some());
    assert!(h.k.validate_network_state().is_ok());
    // SO_ERROR also consumes and re-arms.
    let (areq2, _, _) = h.tcp_accept_req().unwrap();
    assert!(
        h.complete(NetworkCompletion::TcpAccept {
            request_id: areq2,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    assert_eq!(h.i32opt(srv, SOL_SOCKET, SO_ERROR), Errno::ConnReset as i32);
    assert!(h.tcp_accept_req().is_some());
    // IPv6 accepted names and options.
    let (_, _, child) = h.queued_accept_req();
    let lenptr = h.scratch(&28u32.to_le_bytes());
    let buf = DATA + 0x9200;
    h.mem.write(buf, &[0u8; 64]).unwrap();
    let (out, fd) = h.accept_call(srv, true, SOCK_NONBLOCK, buf, lenptr);
    assert_eq!(out, SyscallOutcome::Completed);
    assert!(fd >= 0);
    assert_eq!(h.mem.read(lenptr, 4).unwrap(), 28u32.to_le_bytes());
    let raw = h.mem.read(buf, 28).unwrap();
    assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), AF_INET6 as u16);
    assert_eq!(u16::from_be_bytes([raw[2], raw[3]]), 40002);
    assert_eq!(&raw[8..24], &loop6);
    assert!(h.k.net_sockets()[&child].v6only);
    assert_eq!(h.k.net_sockets()[&child].state, NetState::Connected);
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);
    h.close(srv);
}

#[test]
fn socket_slot_reservation_and_udp_server_ops_stay_unsupported() {
    let mut h = setup_with_limits(
        policy(8080),
        Limits {
            max_sockets: 3,
            ..Limits::default()
        },
    );
    let srv = h.tcp(); // 1
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    let (rid, _, _, _) = h.start_listen(srv, 1);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 1).1, 0);
    // listener + reserved pending accept child = 2 slots, so one extra socket fits.
    let extra = h.tcp();
    assert!(extra >= 0);
    let count = |h: &H| {
        h.k.net_sockets().len()
            + h.k
                .net_sockets()
                .values()
                .filter(|s| s.pending_accept.is_some())
                .count()
    };
    assert_eq!(count(&h), 3);
    assert_eq!(h.tcp(), neg(Errno::NFile));
    // Completing accept inserts the child using the reserved slot.
    h.queued_accept_req();
    assert_eq!(count(&h), 3);
    assert!(
        h.tcp_accept_req().is_none(),
        "no slot for another accept while full"
    );
    h.close(extra);
    assert!(
        h.tcp_accept_req().is_some(),
        "closing a socket re-arms accept"
    );
    assert!(h.k.validate_network_state().is_ok());
    h.close(srv);

    let udp = h.socket(AF_INET, SOCK_DGRAM, 0);
    if udp >= 0 {
        let raw = sockaddr_v4([127, 0, 0, 1], 8080);
        let (out, r) = h.call_raw_addr(Sysno::Bind, udp, &raw, 16);
        assert_eq!(out, SyscallOutcome::Completed);
        // The TCP-only inbound rule does not authorize a UDP bind.
        assert_eq!(r, neg(Errno::Acces));
        assert_eq!(h.listen_call(udp, 1).1, neg(Errno::NotSup));
        assert_eq!(h.accept_sys(udp, 0), neg(Errno::NotSup));
        h.close(udp);
    }
}

#[test]
fn accept_blocking_wake_data_path_accept_error_and_dup_listener() {
    let mut h = setup(policy(8080));
    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    // Bound but not listening behaves like fresh (POLLOUT|POLLHUP).
    assert_eq!(h.revents(srv, POLL_MASK), POLLOUT | POLLHUP);
    let (rid, _, _, _) = h.start_listen(srv, 4);
    // ListenPending reports the same unconnected-like mask until host confirms.
    assert_eq!(h.revents(srv, POLL_MASK), POLLOUT | POLLHUP);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 4).1, 0);
    // Blocking accept waits on NetAccept and wakes on TcpAccept completion.
    let (out, _) = h.accept_call(srv, false, 0, 0, 0);
    assert_eq!(out, SyscallOutcome::Blocked);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::NetAccept { .. })
    ));
    let (areq, listener_id, child_id) = h.tcp_accept_req().unwrap();
    let listener = h.k.net_sockets()[&listener_id].clone();
    let local = listener.local.unwrap();
    let peer = v4([127, 0, 0, 1], 40010);
    assert!(
        h.complete(NetworkCompletion::TcpAccept {
            request_id: areq,
            result: Ok(AcceptedConnection { local, peer }),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let lenptr = h.scratch(&16u32.to_le_bytes());
    let outbuf = DATA + 0x9300;
    let (out, fd) = h.accept_call(srv, false, 0, outbuf, lenptr);
    assert_eq!(out, SyscallOutcome::Completed);
    assert!(fd >= 0);
    let out_raw = h.mem.read(outbuf, 8).unwrap();
    assert_eq!(u16::from_be_bytes([out_raw[2], out_raw[3]]), 40010);
    assert_eq!(
        u32::from_le_bytes(h.mem.read(lenptr, 4).unwrap().try_into().unwrap()),
        16
    );
    assert_eq!(h.k.net_sockets()[&child_id].state, NetState::Connected);
    // Accepted child reuses the Connected stream data plane.
    let payload = h.scratch(b"hi");
    assert_eq!(
        h.sys(
            Sysno::Sendto,
            [fd as u64, payload, 2, MSG_NOSIGNAL as u64, 0, 0]
        ),
        2
    );
    let send_req = h
        .pending()
        .into_iter()
        .find_map(|r| match r {
            NetworkRequest::Send {
                request_id,
                socket_id,
                data,
            } => Some((request_id, socket_id, data)),
            _ => None,
        })
        .expect("accepted child Send request");
    assert_eq!(send_req.1, child_id);
    assert_eq!(send_req.2, b"hi");
    assert!(
        h.complete(NetworkCompletion::Send {
            request_id: send_req.0,
            result: Ok(2),
        })
        .unwrap()
    );
    let recvbuf = DATA + 0x9400;
    let out = h.call(Sysno::Recvfrom, [fd as u64, recvbuf, 4, 0, 0, 0]);
    assert_eq!(out, SyscallOutcome::Blocked);
    let recv_req = h
        .pending()
        .into_iter()
        .find_map(|r| match r {
            NetworkRequest::Recv {
                request_id,
                socket_id,
                max_len,
            } => Some((request_id, socket_id, max_len)),
            _ => None,
        })
        .expect("accepted child Recv request");
    assert_eq!(recv_req.1, child_id);
    assert!(
        h.complete(NetworkCompletion::Recv {
            request_id: recv_req.0,
            result: Ok(Some(b"xy".to_vec())),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let out = h.call(Sysno::Recvfrom, [fd as u64, recvbuf, 4, 0, 0, 0]);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(h.cpu.reg(0) as i64, 2);
    assert_eq!(h.mem.read(recvbuf, 2).unwrap(), b"xy");
    h.close(fd);
    // Blocking accept wakes on AcceptError and re-arms after consuming it.
    let (out, _) = h.accept_call(srv, false, 0, 0, 0);
    assert_eq!(out, SyscallOutcome::Blocked);
    let (areq2, _, _) = h.tcp_accept_req().unwrap();
    assert!(
        h.complete(NetworkCompletion::TcpAccept {
            request_id: areq2,
            result: Err(NetError::Reset),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let (out, r) = h.accept_call(srv, false, 0, 0, 0);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::ConnReset));
    assert!(h.tcp_accept_req().is_some());
    // dup listener shares the same queue/socket id.
    let dup = h.sys(Sysno::Dup, [srv as u64, 0, 0, 0, 0, 0]);
    assert!(dup >= 0);
    h.queued_accept_req();
    h.close(srv);
    let fd_dup = h.accept_sys(dup, 0);
    assert!(fd_dup >= 0);
    h.close(fd_dup);
    h.close(dup);
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn accept_emfile_leaves_child_queued_and_pending_child_cleanup() {
    let mut h = setup(policy(8080));
    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    let (rid, _, _, _) = h.start_listen(srv, 4);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 4).1, 0);
    let (_, listener_id, child_id) = h.queued_accept_req();
    let mut fds = Vec::new();
    loop {
        let fd = h.sys(Sysno::Dup, [0, 0, 0, 0, 0, 0]);
        if fd < 0 {
            assert_eq!(fd, neg(Errno::MFile));
            break;
        }
        fds.push(fd);
    }
    // Accept fails EMFILE and leaves the queued child untouched.
    assert_eq!(h.accept_sys(srv, 0), neg(Errno::MFile));
    assert_eq!(h.k.net_sockets()[&listener_id].accept_queue.len(), 1);
    // Free one descriptor; the same queued child is accepted.
    let freed = fds.pop().unwrap();
    h.close(freed);
    let fd = h.accept_sys(srv, 0);
    assert!(fd >= 0);
    assert_eq!(h.k.net_sockets()[&child_id].state, NetState::Connected);
    for extra in fds {
        h.close(extra);
    }
    h.close(fd);
    h.close(srv);
}

#[test]
fn listen_failure_consumed_by_so_error_and_listener_close_cleanup() {
    let mut h = setup(
        NetworkPolicy::new()
            .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8081)
            .unwrap(),
    );
    let fd = h.tcp();
    h.bind_ok(fd, &sockaddr_v4([127, 0, 0, 1], 8081));
    let (rid, sid, _, _) = h.start_listen(fd, 2);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Err(NetError::AddrInUse),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    // SO_ERROR consumes ListenFailed to Bound and returns Errno.
    assert_eq!(h.i32opt(fd, SOL_SOCKET, SO_ERROR), Errno::AddrInUse as i32);
    assert_eq!(h.k.net_sockets()[&sid].state, NetState::Bound);
    // Retry listen succeeds after host completion.
    let (rid2, _, _, _) = h.start_listen(fd, 2);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid2,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(fd, 2).1, 0);
    // Closing listener cancels its pending TcpAccept and close targets are valid.
    let pending_child = h.tcp_accept_req().unwrap().2;
    h.close(fd);
    assert!(h.pending().iter().any(|r| matches!(
        r,
        NetworkRequest::Close { socket_id, .. } if *socket_id == pending_child
    )));
    assert!(h.k.validate_network_state().is_ok());
}

fn sockaddr_un_abstract(name: &[u8]) -> Vec<u8> {
    let mut out = (AF_UNIX as u16).to_le_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(name);
    out
}

#[test]
fn shared_socket_limit_covers_af_unix_connect_with_pending_accept() {
    let mut h = setup_with_limits(
        policy(8080),
        Limits {
            max_sockets: 5,
            ..Limits::default()
        },
    );
    let srv_unix = h.socket(AF_UNIX, SOCK_STREAM, 0);
    let cli_unix = h.socket(AF_UNIX, SOCK_STREAM, 0);
    assert!(srv_unix >= 0 && cli_unix >= 0);
    let un_addr = sockaddr_un_abstract(b"m3h2c-socket-cap");
    let bind_ptr = h.scratch(&un_addr);
    assert_eq!(
        h.sys(
            Sysno::Bind,
            [srv_unix as u64, bind_ptr, un_addr.len() as u64, 0, 0, 0]
        ),
        0
    );
    assert_eq!(h.sys(Sysno::Listen, [srv_unix as u64, 1, 0, 0, 0, 0]), 0);
    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    let (rid, _sid, _, _) = h.start_listen(srv, 4);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 4).1, 0);
    // Listener + reserved pending accept child + 2 AF_UNIX sockets = 4 slots.
    assert!(h.tcp_accept_req().is_some());
    let extra = h.tcp();
    assert!(extra >= 0);
    assert_eq!(h.k.sockets().len(), 2);
    assert!(h.k.validate_network_state().is_ok());
    // Total count is now maxed: AF_UNIX connect must not create a child.
    let connect_ptr = h.scratch(&un_addr);
    let out = h.call(
        Sysno::Connect,
        [cli_unix as u64, connect_ptr, un_addr.len() as u64, 0, 0, 0],
    );
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(h.cpu.reg(0) as i64, neg(Errno::NFile));
    assert_eq!(h.k.sockets().len(), 2, "AF_UNIX connect created no child");
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn pending_accept_reservations_prevent_request_cap_overcommit() {
    use dinoe_kernel::net::NET_MAX_PENDING_REQUESTS;

    let policy = NetworkPolicy::new()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8080)
        .unwrap()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8081)
        .unwrap()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), 8082)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap();
    let mut h = setup(policy);
    let mut listeners = Vec::new();
    for port in [8080u16, 8081] {
        let srv = h.tcp();
        h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], port));
        let (rid, _, _, _) = h.start_listen(srv, 4);
        assert!(
            h.complete(NetworkCompletion::TcpListen {
                request_id: rid,
                result: Ok(())
            })
            .unwrap()
        );
        h.k.poll_wakeups();
        assert_eq!(h.listen_call(srv, 4).1, 0);
        listeners.push(srv);
    }
    let accepts: Vec<(u64, u64, u64)> = h
        .pending()
        .into_iter()
        .filter_map(|request| match request {
            NetworkRequest::TcpAccept {
                request_id,
                socket_id,
                accepted_socket_id,
            } => Some((request_id, socket_id, accepted_socket_id)),
            _ => None,
        })
        .collect();
    assert_eq!(accepts.len(), 2);
    assert!(h.k.validate_network_state().is_ok());

    // Fill the request budget with pending Close tombstones while two
    // standing accepts hold reservations for their pre-allocated children.
    let target = sockaddr_v4([127, 0, 0, 1], 8080);
    let mut tombstones = 0usize;
    let mut hit_cap = false;
    for _ in 0..5000 {
        let fd = h.socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        assert!(fd >= 0);
        let (out, r) = h.call_raw_addr(Sysno::Connect, fd, &target, 16);
        assert_eq!(out, SyscallOutcome::Completed);
        if r == neg(Errno::NoBufs) {
            hit_cap = true;
            h.close(fd);
            break;
        }
        assert_eq!(r, neg(Errno::InProgress));
        h.close(fd);
        tombstones += 1;
        if tombstones.is_multiple_of(128) {
            assert!(h.k.pending_network_requests().len() <= NET_MAX_PENDING_REQUESTS);
        }
    }
    assert!(hit_cap, "connect loop must hit the reserved request cap");
    assert!(tombstones > 4000, "expected reserved close tombstones");
    let pending = h.k.pending_network_requests();
    assert!(pending.len() <= NET_MAX_PENDING_REQUESTS);
    assert!(h.k.validate_network_state().is_ok());

    // A new host attachment (listen) must also be gated at the cap.
    let third = h.tcp();
    h.bind_ok(third, &sockaddr_v4([127, 0, 0, 1], 8082));
    let (out, r) = h.listen_call(third, 1);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::NoBufs));
    h.close(third);

    // Completing both accepts must keep validation and request counts valid.
    for (index, (rid, sid, _child_id)) in accepts.into_iter().enumerate() {
        let local = h.k.net_sockets()[&sid].local.expect("listener local");
        let peer = match local.ip {
            NetIp::V6(_) => v6_loopback(40010 + index as u16),
            NetIp::V4(_) => v4([127, 0, 0, 1], 40010 + index as u16),
        };
        assert!(
            h.complete(NetworkCompletion::TcpAccept {
                request_id: rid,
                result: Ok(AcceptedConnection { local, peer }),
            })
            .unwrap()
        );
        assert!(h.k.validate_network_state().is_ok());
        assert!(h.k.pending_network_requests().len() <= NET_MAX_PENDING_REQUESTS);
    }
    // Guest-accept both queued children.
    for srv in &listeners {
        assert!(h.accept_sys(*srv, SOCK_NONBLOCK) >= 0);
    }
    let mut child_ids: Vec<u64> =
        h.k.net_sockets()
            .iter()
            .filter_map(|(&id, socket)| matches!(socket.state, NetState::Connected).then_some(id))
            .collect();
    child_ids.sort_unstable();
    assert_eq!(child_ids.len(), 2);
    // One child gets the remaining slack now; completing one Close tombstone
    // frees capacity so the other child also arms its standing Recv.
    let close_id = h
        .pending()
        .into_iter()
        .find_map(|request| match request {
            NetworkRequest::Close { request_id, .. } => Some(request_id),
            _ => None,
        })
        .expect("close tombstone");
    assert!(
        h.complete(NetworkCompletion::Close {
            request_id: close_id
        })
        .unwrap()
    );
    let armed: Vec<u64> = h
        .pending()
        .into_iter()
        .filter_map(|request| match request {
            NetworkRequest::Recv { socket_id, .. } => Some(socket_id),
            _ => None,
        })
        .collect();
    for child in child_ids {
        assert!(
            armed.contains(&child),
            "missing standing Recv for child {child}"
        );
    }
    assert!(h.k.pending_network_requests().len() <= NET_MAX_PENDING_REQUESTS);
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn closing_af_unix_socket_and_backlog_growth_rearm_standing_accept() {
    // Closing an AF_UNIX socket frees a slot for a previously skipped accept.
    let mut h = setup_with_limits(
        policy(8080),
        Limits {
            max_sockets: 3,
            ..Limits::default()
        },
    );
    let u1 = h.socket(AF_UNIX, SOCK_STREAM, 0);
    let u2 = h.socket(AF_UNIX, SOCK_STREAM, 0);
    assert!(u1 >= 0 && u2 >= 0);
    let srv = h.tcp();
    assert!(srv >= 0);
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    let (rid, listener_id, _, _) = h.start_listen(srv, 1);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 1).1, 0);
    assert!(
        h.tcp_accept_req().is_none(),
        "slot cap skips standing accept"
    );
    assert!(h.k.validate_network_state().is_ok());
    h.close(u1);
    let (areq, sid, child_id) = h
        .tcp_accept_req()
        .expect("closing AF_UNIX socket re-arms standing accept");
    assert_eq!(sid, listener_id);
    let local = h.k.net_sockets()[&sid].local.expect("listener local");
    assert!(
        h.complete(NetworkCompletion::TcpAccept {
            request_id: areq,
            result: Ok(AcceptedConnection {
                local,
                peer: v4([127, 0, 0, 1], 40001),
            }),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    let (out, fd) = h.accept_call(srv, false, 0, 0, 0);
    assert_eq!(out, SyscallOutcome::Completed);
    assert!(fd >= 0);
    assert_eq!(h.k.net_sockets()[&child_id].state, NetState::Connected);
    assert!(h.k.validate_network_state().is_ok());
    h.close(fd);
    h.close(srv);
    h.close(u2);

    // Repeated listen that raises capacity re-arms a full-queue listener.
    let mut h = setup(policy(8080));
    let srv = h.tcp();
    h.bind_ok(srv, &sockaddr_v4([127, 0, 0, 1], 8080));
    let (rid, _, _, _) = h.start_listen(srv, 0);
    assert!(
        h.complete(NetworkCompletion::TcpListen {
            request_id: rid,
            result: Ok(())
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(h.listen_call(srv, 0).1, 0);
    h.queued_accept_req();
    h.k.poll_wakeups();
    assert!(
        h.tcp_accept_req().is_none(),
        "full queue must not arm accept"
    );
    let (out, r) = h.listen_call(srv, 10);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, 0);
    let (_, sid, _) = h
        .tcp_accept_req()
        .expect("backlog growth re-arms standing accept");
    assert_eq!(h.k.net_sockets()[&sid].listen_backlog, 10);
    assert!(h.k.validate_network_state().is_ok());
}

#[test]
fn ipv6_v6only_rejected_after_connect_attempts() {
    let mut h = setup(policy_v6(8443));
    let mut loop6 = [0u8; 16];
    loop6[15] = 1;
    let target = sockaddr_v6(loop6, 8443);

    // Connecting: rejected immediately after the connect request is issued.
    let connecting = h.socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert!(connecting >= 0);
    assert_eq!(
        h.setsockopt(connecting, IPPROTO_IPV6, IPV6_V6ONLY, &0i32.to_le_bytes()),
        0
    );
    let (out, r) = h.call_raw_addr(Sysno::Connect, connecting, &target, 28);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::InProgress));
    assert_eq!(
        h.setsockopt(connecting, IPPROTO_IPV6, IPV6_V6ONLY, &1i32.to_le_bytes()),
        neg(Errno::Inval)
    );
    assert_eq!(h.i32opt(connecting, IPPROTO_IPV6, IPV6_V6ONLY), 0);
    h.close(connecting);

    // Connected: rejected and value unchanged.
    let connected = h.socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    let (out, r) = h.call_raw_addr(Sysno::Connect, connected, &target, 28);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::InProgress));
    let connect_req = h
        .pending()
        .into_iter()
        .find_map(|request| match request {
            NetworkRequest::Connect { request_id, .. } => Some(request_id),
            _ => None,
        })
        .expect("connect request");
    assert!(
        h.complete(NetworkCompletion::Connect {
            request_id: connect_req,
            result: Ok(v6_loopback(40010)),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(
        h.setsockopt(connected, IPPROTO_IPV6, IPV6_V6ONLY, &1i32.to_le_bytes()),
        neg(Errno::Inval)
    );
    assert_eq!(h.i32opt(connected, IPPROTO_IPV6, IPV6_V6ONLY), 0);
    h.close(connected);

    // Failed connect: also rejected while the one-shot failure is pending.
    let failed = h.socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    let (out, r) = h.call_raw_addr(Sysno::Connect, failed, &target, 28);
    assert_eq!(out, SyscallOutcome::Completed);
    assert_eq!(r, neg(Errno::InProgress));
    let connect_req = h
        .pending()
        .into_iter()
        .find_map(|request| match request {
            NetworkRequest::Connect { request_id, .. } => Some(request_id),
            _ => None,
        })
        .expect("connect request");
    assert!(
        h.complete(NetworkCompletion::Connect {
            request_id: connect_req,
            result: Err(NetError::Refused),
        })
        .unwrap()
    );
    h.k.poll_wakeups();
    assert_eq!(
        h.setsockopt(failed, IPPROTO_IPV6, IPV6_V6ONLY, &1i32.to_le_bytes()),
        neg(Errno::Inval)
    );
    assert_eq!(h.i32opt(failed, IPPROTO_IPV6, IPV6_V6ONLY), 0);
    h.close(failed);
    assert!(h.k.validate_network_state().is_ok());
}
