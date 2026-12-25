//! Native nonblocking host UDP transport for Dinoe's host-mediated datagram
//! sockets.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use dinoe_core::{
    NET_MAX_MESSAGE_BYTES, NetDomain, NetError, NetIp, NetworkCompletion, NetworkEndpoint,
    NetworkPolicy, NetworkProtocol, NetworkRequest, UdpDatagram,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::NetworkTransport;
use crate::tcp::{is_interrupted, is_would_block, map_io_error};

/// Host-side learned reply peer bound (at least kernel cap + queue slack).
const HOST_UDP_MAX_LEARNED_PEERS: usize = 128;

struct UdpConnection {
    socket: UdpSocket,
    domain: NetDomain,
    v6only: bool,
    inbound: bool,
    learned_peers: VecDeque<NetworkEndpoint>,
    pending_send: Option<PendingSend>,
    pending_recv: Option<PendingRecv>,
}

struct PendingSend {
    request_id: u64,
    destination: SocketAddr,
    data: Vec<u8>,
}

struct PendingRecv {
    request_id: u64,
    max_len: usize,
}

/// Policy-aware nonblocking host UDP client transport.
///
/// `UdpOpen` creates a nonblocking datagram socket bound to a wildcard
/// ephemeral port (honoring `IPV6_V6ONLY`). Sends and receives re-check the
/// shared default-deny UDP policy independently of the kernel; received
/// datagrams from non-allowed sources are dropped and the standing receive is
/// kept armed. Sockets are owned by the transport and closed on `UdpClose` or
/// drop.
pub struct UdpTransport {
    policy: NetworkPolicy,
    sockets: BTreeMap<u64, UdpConnection>,
    ready: VecDeque<NetworkCompletion>,
}

impl UdpTransport {
    /// Create a transport that independently enforces `policy` for all
    /// outbound destinations and received sources.
    #[must_use]
    pub fn new(policy: NetworkPolicy) -> Self {
        Self {
            policy,
            sockets: BTreeMap::new(),
            ready: VecDeque::new(),
        }
    }

    /// Current policy used for defense-in-depth destination/source checks.
    #[must_use]
    pub fn policy(&self) -> &NetworkPolicy {
        &self.policy
    }

    fn complete(&mut self, completion: NetworkCompletion) {
        self.ready.push_back(completion);
    }

    fn create_udp_socket(
        family: NetDomain,
        v6only: bool,
        bind_addr: SocketAddr,
    ) -> Result<UdpSocket, NetError> {
        let domain = match family {
            NetDomain::Ipv4 => Domain::IPV4,
            NetDomain::Ipv6 => Domain::IPV6,
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|err| map_io_error(&err))?;
        socket
            .set_nonblocking(true)
            .map_err(|err| map_io_error(&err))?;
        if family == NetDomain::Ipv6 {
            socket
                .set_only_v6(v6only)
                .map_err(|err| map_io_error(&err))?;
        }
        socket
            .bind(&SockAddr::from(bind_addr))
            .map_err(|err| map_io_error(&err))?;
        Ok(socket.into())
    }

    fn open_socket(&mut self, request_id: u64, socket_id: u64, family: NetDomain, v6only: bool) {
        if self.policy.validate().is_err() || (family == NetDomain::Ipv4 && v6only) {
            self.complete(NetworkCompletion::UdpOpen {
                request_id,
                result: Err(NetError::Denied),
            });
            return;
        }
        // Fail closed on duplicate live socket ids rather than replacing host
        // sockets (cross-sandbox reuse must never cross-wire descriptors).
        if self.sockets.contains_key(&socket_id) {
            self.complete(NetworkCompletion::UdpOpen {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        }
        let bind_addr = match family {
            NetDomain::Ipv4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            NetDomain::Ipv6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = match Self::create_udp_socket(family, v6only, bind_addr) {
            Ok(socket) => socket,
            Err(error) => {
                self.complete(NetworkCompletion::UdpOpen {
                    request_id,
                    result: Err(error),
                });
                return;
            }
        };
        let local = match socket.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                self.complete(NetworkCompletion::UdpOpen {
                    request_id,
                    result: Err(map_io_error(&err)),
                });
                return;
            }
        };
        let local_endpoint = NetworkEndpoint::from_ip(local.ip(), local.port()).canonical();
        let family_ok = match family {
            NetDomain::Ipv4 => matches!(local_endpoint.ip, NetIp::V4(_)),
            NetDomain::Ipv6 => matches!(local_endpoint.ip, NetIp::V6(_)),
        };
        if !family_ok || local_endpoint.validate_udp_local().is_err() {
            self.complete(NetworkCompletion::UdpOpen {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        }
        self.sockets.insert(
            socket_id,
            UdpConnection {
                socket,
                domain: family,
                v6only,
                inbound: false,
                learned_peers: VecDeque::new(),
                pending_send: None,
                pending_recv: None,
            },
        );
        self.complete(NetworkCompletion::UdpOpen {
            request_id,
            result: Ok(local_endpoint),
        });
    }

    fn bind_socket(&mut self, request_id: u64, socket_id: u64, endpoint: NetworkEndpoint) {
        let valid = endpoint.canonical() == endpoint
            && endpoint.validate_remote().is_ok()
            && self.policy.validate().is_ok()
            && self.policy.allows_udp_inbound(endpoint);
        if !valid {
            self.complete(NetworkCompletion::UdpBind {
                request_id,
                result: Err(NetError::Denied),
            });
            return;
        }
        let (family, bind_addr) = match endpoint.ip {
            NetIp::V4(octets) => (
                NetDomain::Ipv4,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), endpoint.port)),
            ),
            NetIp::V6(octets) => (
                NetDomain::Ipv6,
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    endpoint.port,
                    0,
                    0,
                )),
            ),
        };
        // Explicit inbound binds force single-stack IPv6 and never enable
        // SO_REUSEADDR (UDP reuse would permit live port sharing).
        let v6only = family == NetDomain::Ipv6;
        if self.sockets.contains_key(&socket_id) {
            self.complete(NetworkCompletion::UdpBind {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        }
        let socket = match Self::create_udp_socket(family, v6only, bind_addr) {
            Ok(socket) => socket,
            Err(error) => {
                self.complete(NetworkCompletion::UdpBind {
                    request_id,
                    result: Err(error),
                });
                return;
            }
        };
        let local = match socket.local_addr() {
            Ok(addr) => NetworkEndpoint::from_ip(addr.ip(), addr.port()).canonical(),
            Err(err) => {
                self.complete(NetworkCompletion::UdpBind {
                    request_id,
                    result: Err(map_io_error(&err)),
                });
                return;
            }
        };
        if local != endpoint {
            self.complete(NetworkCompletion::UdpBind {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        }
        self.sockets.insert(
            socket_id,
            UdpConnection {
                socket,
                domain: family,
                v6only,
                inbound: true,
                learned_peers: VecDeque::new(),
                pending_send: None,
                pending_recv: None,
            },
        );
        self.complete(NetworkCompletion::UdpBind {
            request_id,
            result: Ok(()),
        });
    }

    fn submit_send(
        &mut self,
        request_id: u64,
        socket_id: u64,
        endpoint: NetworkEndpoint,
        data: Vec<u8>,
    ) {
        let endpoint = endpoint.canonical();
        // Defense in depth: never trust a request merely because the kernel
        // emitted it. Re-check literal endpoint, policy and payload bounds.
        if endpoint.validate_remote().is_err() || self.policy.validate().is_err() {
            self.complete(NetworkCompletion::UdpSend {
                request_id,
                result: Err(NetError::Denied),
            });
            return;
        }
        if data.len() > endpoint.max_datagram_payload() {
            self.complete(NetworkCompletion::UdpSend {
                request_id,
                result: Err(NetError::MessageTooLarge),
            });
            return;
        }
        let Some(conn) = self.sockets.get(&socket_id) else {
            self.complete(NetworkCompletion::UdpSend {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        };
        let destination_allowed = self.policy.allows(endpoint, NetworkProtocol::Udp)
            || (conn.inbound && conn.learned_peers.contains(&endpoint));
        if !destination_allowed {
            self.complete(NetworkCompletion::UdpSend {
                request_id,
                result: Err(NetError::Denied),
            });
            return;
        }
        if conn.pending_send.is_some() {
            self.complete(NetworkCompletion::UdpSend {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        }
        let destination = match destination_for(conn, endpoint) {
            Ok(destination) => destination,
            Err(error) => {
                self.complete(NetworkCompletion::UdpSend {
                    request_id,
                    result: Err(error),
                });
                return;
            }
        };
        let completion = self.sockets.get_mut(&socket_id).and_then(|conn| {
            attempt_send(
                conn,
                PendingSend {
                    request_id,
                    destination,
                    data,
                },
            )
        });
        if let Some(completion) = completion {
            self.complete(completion);
        }
    }

    fn submit_recv(&mut self, request_id: u64, socket_id: u64, max_len: u32) {
        let max_len = max_len as usize;
        if max_len == 0 || max_len > NET_MAX_MESSAGE_BYTES {
            self.complete(NetworkCompletion::UdpRecv {
                request_id,
                result: Err(NetError::Other),
            });
            return;
        }
        let policy = &self.policy;
        let completion = match self.sockets.get_mut(&socket_id) {
            Some(conn) if conn.pending_recv.is_none() => attempt_recv(
                conn,
                policy,
                PendingRecv {
                    request_id,
                    max_len,
                },
            ),
            _ => Some(NetworkCompletion::UdpRecv {
                request_id,
                result: Err(NetError::Other),
            }),
        };
        if let Some(completion) = completion {
            self.complete(completion);
        }
    }

    fn progress_send(&mut self, socket_id: u64) {
        let completion = if let Some(conn) = self.sockets.get_mut(&socket_id) {
            conn.pending_send
                .take()
                .and_then(|pending| attempt_send(conn, pending))
        } else {
            None
        };
        if let Some(completion) = completion {
            self.complete(completion);
        }
    }

    fn progress_recv(&mut self, socket_id: u64) {
        let policy = &self.policy;
        let completion = if let Some(conn) = self.sockets.get_mut(&socket_id) {
            conn.pending_recv
                .take()
                .and_then(|pending| attempt_recv(conn, policy, pending))
        } else {
            None
        };
        if let Some(completion) = completion {
            self.complete(completion);
        }
    }

    fn progress(&mut self) {
        let keys: Vec<u64> = self.sockets.keys().copied().collect();
        for socket_id in keys {
            self.progress_send(socket_id);
            self.progress_recv(socket_id);
        }
    }

    pub(crate) fn has_pending_work(&self) -> bool {
        self.sockets
            .values()
            .any(|conn| conn.pending_send.is_some() || conn.pending_recv.is_some())
    }

    fn take_ready(&mut self) -> Vec<NetworkCompletion> {
        self.ready.drain(..).collect()
    }
}

fn destination_for(
    conn: &UdpConnection,
    endpoint: NetworkEndpoint,
) -> Result<SocketAddr, NetError> {
    match (conn.domain, endpoint.ip) {
        (NetDomain::Ipv4, NetIp::V4(octets)) => Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(octets),
            endpoint.port,
        ))),
        (NetDomain::Ipv4, NetIp::V6(_)) => Err(NetError::Unreachable),
        (NetDomain::Ipv6, NetIp::V6(octets)) => Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(octets),
            endpoint.port,
            0,
            0,
        ))),
        (NetDomain::Ipv6, NetIp::V4(octets)) => {
            if conn.v6only {
                return Err(NetError::Unreachable);
            }
            let mapped = Ipv4Addr::from(octets).to_ipv6_mapped();
            Ok(SocketAddr::V6(SocketAddrV6::new(
                mapped,
                endpoint.port,
                0,
                0,
            )))
        }
    }
}

fn source_family_ok(conn: &UdpConnection, source: NetworkEndpoint) -> bool {
    match conn.domain {
        NetDomain::Ipv4 => matches!(source.ip, NetIp::V4(_)),
        NetDomain::Ipv6 => !conn.v6only || matches!(source.ip, NetIp::V6(_)),
    }
}

fn attempt_send(conn: &mut UdpConnection, pending: PendingSend) -> Option<NetworkCompletion> {
    loop {
        match conn.socket.send_to(&pending.data, pending.destination) {
            Ok(n) if n == pending.data.len() => {
                return Some(NetworkCompletion::UdpSend {
                    request_id: pending.request_id,
                    result: Ok(()),
                });
            }
            Ok(_) => {
                return Some(NetworkCompletion::UdpSend {
                    request_id: pending.request_id,
                    result: Err(NetError::Other),
                });
            }
            Err(err) if is_interrupted(&err) => continue,
            Err(err) if is_would_block(&err) => {
                conn.pending_send = Some(pending);
                return None;
            }
            Err(err) => {
                return Some(NetworkCompletion::UdpSend {
                    request_id: pending.request_id,
                    result: Err(map_io_error(&err)),
                });
            }
        }
    }
}

fn attempt_recv(
    conn: &mut UdpConnection,
    policy: &NetworkPolicy,
    pending: PendingRecv,
) -> Option<NetworkCompletion> {
    // Bound filtered-datagram draining per progress call so a flood of
    // disallowed sources cannot spin forever inside one poll slice.
    const MAX_FILTERED_PER_CALL: usize = 32;
    let mut filtered = 0usize;
    loop {
        let mut buf = vec![0u8; pending.max_len];
        match conn.socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let source = NetworkEndpoint::from_ip(from.ip(), from.port()).canonical();
                let allowed = source_family_ok(conn, source)
                    && source.validate_remote().is_ok()
                    && policy.validate().is_ok()
                    && (conn.inbound || policy.allows(source, NetworkProtocol::Udp));
                if !allowed {
                    filtered += 1;
                    if filtered >= MAX_FILTERED_PER_CALL {
                        conn.pending_recv = Some(pending);
                        return None;
                    }
                    continue;
                }
                if conn.inbound && !conn.learned_peers.contains(&source) {
                    if conn.learned_peers.len() >= HOST_UDP_MAX_LEARNED_PEERS {
                        conn.learned_peers.pop_front();
                    }
                    conn.learned_peers.push_back(source);
                }
                buf.truncate(n);
                return Some(NetworkCompletion::UdpRecv {
                    request_id: pending.request_id,
                    result: Ok(UdpDatagram { source, data: buf }),
                });
            }
            Err(err) if is_interrupted(&err) => continue,
            Err(err) if is_would_block(&err) => {
                conn.pending_recv = Some(pending);
                return None;
            }
            Err(err) => {
                return Some(NetworkCompletion::UdpRecv {
                    request_id: pending.request_id,
                    result: Err(map_io_error(&err)),
                });
            }
        }
    }
}

impl NetworkTransport for UdpTransport {
    fn submit(&mut self, request: NetworkRequest) {
        match request {
            NetworkRequest::UdpOpen {
                request_id,
                socket_id,
                family,
                v6only,
            } => self.open_socket(request_id, socket_id, family, v6only),
            NetworkRequest::UdpSend {
                request_id,
                socket_id,
                endpoint,
                data,
            } => self.submit_send(request_id, socket_id, endpoint, data),
            NetworkRequest::UdpRecv {
                request_id,
                socket_id,
                max_len,
            } => self.submit_recv(request_id, socket_id, max_len),
            NetworkRequest::UdpClose {
                request_id,
                socket_id,
            } => {
                self.sockets.remove(&socket_id);
                self.complete(NetworkCompletion::Close { request_id });
            }
            NetworkRequest::UdpBind {
                request_id,
                socket_id,
                endpoint,
            } => self.bind_socket(request_id, socket_id, endpoint),
            // Wrong-protocol requests fail closed.
            NetworkRequest::Connect { request_id, .. } => {
                self.complete(NetworkCompletion::Connect {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::Send { request_id, .. } => {
                self.complete(NetworkCompletion::Send {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::Recv { request_id, .. } => {
                self.complete(NetworkCompletion::Recv {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::ShutdownWrite { request_id, .. } => {
                self.complete(NetworkCompletion::ShutdownWrite {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::Close {
                request_id,
                socket_id,
            } => {
                // Wrong-protocol Close still releases any host UDP state for
                // this id so later binds/reuse cannot observe a live socket.
                self.sockets.remove(&socket_id);
                self.complete(NetworkCompletion::Close { request_id });
            }
            NetworkRequest::TcpListen { request_id, .. } => {
                self.complete(NetworkCompletion::TcpListen {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::TcpAccept { request_id, .. } => {
                self.complete(NetworkCompletion::TcpAccept {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
        }
    }

    fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion> {
        self.progress();
        let ready = self.take_ready();
        if !ready.is_empty() {
            return ready;
        }
        if timeout.is_zero() || !self.has_pending_work() {
            return Vec::new();
        }
        let start = Instant::now();
        loop {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                break;
            }
            let remaining = timeout.saturating_sub(elapsed);
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
            self.progress();
            let ready = self.take_ready();
            if !ready.is_empty() {
                return ready;
            }
            if !self.has_pending_work() {
                break;
            }
        }
        self.take_ready()
    }
}
