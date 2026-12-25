//! Native nonblocking TCP transport for Dinoe's host-mediated network sockets.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use dinoe_core::{
    AcceptedConnection, NET_LISTEN_MAX_BACKLOG, NET_MAX_MESSAGE_BYTES, NetError, NetIp,
    NetworkCompletion, NetworkEndpoint, NetworkPolicy, NetworkProtocol, NetworkRequest,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::NetworkTransport;

struct Connection {
    stream: TcpStream,
    state: ConnectionState,
    pending_send: Option<PendingSend>,
    pending_recv: Option<PendingRecv>,
}

enum ConnectionState {
    Connecting { request_id: u64, deadline: Instant },
    Connected,
}

struct PendingSend {
    request_id: u64,
    data: Vec<u8>,
}

struct PendingRecv {
    request_id: u64,
    max_len: usize,
}

#[derive(Clone, Copy)]
struct PendingAccept {
    request_id: u64,
    accepted_socket_id: u64,
}

struct Listener {
    socket: Socket,
    endpoint: NetworkEndpoint,
    nodelay: bool,
    keepalive: bool,
    pending_accept: Option<PendingAccept>,
}

/// Policy-aware nonblocking host TCP client and listener transport.
///
/// Uses `socket2` to create nonblocking IPv4/IPv6 TCP sockets, initiates
/// client connects and exact-endpoint listeners in `submit`, accepts incoming
/// connections into the shared connection map, and polls readiness on a 1 ms
/// slice in `poll` (bounded by the configured connect timeout). All OS
/// resources are owned by the transport and released on close or drop.
pub struct TcpTransport {
    policy: NetworkPolicy,
    connect_timeout: Duration,
    connections: BTreeMap<u64, Connection>,
    listeners: BTreeMap<u64, Listener>,
    ready: VecDeque<NetworkCompletion>,
}

impl TcpTransport {
    /// Create a transport that enforces `policy` (independently of the kernel
    /// policy) and bounds each connect attempt by `connect_timeout`.
    #[must_use]
    pub fn new(policy: NetworkPolicy, connect_timeout: Duration) -> Self {
        Self {
            policy,
            connect_timeout,
            connections: BTreeMap::new(),
            listeners: BTreeMap::new(),
            ready: VecDeque::new(),
        }
    }

    /// Current policy used for defense-in-depth destination checks.
    #[must_use]
    pub fn policy(&self) -> &NetworkPolicy {
        &self.policy
    }

    fn complete(&mut self, completion: NetworkCompletion) {
        self.ready.push_back(completion);
    }

    fn connect_failed(&mut self, request_id: u64, error: NetError) {
        self.complete(NetworkCompletion::Connect {
            request_id,
            result: Err(error),
        });
    }

    fn listen_failed(&mut self, request_id: u64, error: NetError) {
        self.complete(NetworkCompletion::TcpListen {
            request_id,
            result: Err(error),
        });
    }

    fn accept_failed(&mut self, request_id: u64, error: NetError) {
        self.complete(NetworkCompletion::TcpAccept {
            request_id,
            result: Err(error),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn start_listen(
        &mut self,
        request_id: u64,
        socket_id: u64,
        endpoint: NetworkEndpoint,
        backlog: u16,
        nodelay: bool,
        keepalive: bool,
        reuseaddr: bool,
    ) {
        if backlog > NET_LISTEN_MAX_BACKLOG
            || endpoint.canonical() != endpoint
            || endpoint.validate_remote().is_err()
            || self.policy.validate().is_err()
            || !self.policy.allows_tcp_inbound(endpoint)
        {
            self.listen_failed(request_id, NetError::Denied);
            return;
        }
        if self.socket_id_in_use(socket_id) {
            self.listen_failed(request_id, NetError::Other);
            return;
        }
        let domain = match endpoint.ip {
            NetIp::V4(_) => Domain::IPV4,
            NetIp::V6(_) => Domain::IPV6,
        };
        let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
            Ok(socket) => socket,
            Err(err) => {
                self.listen_failed(request_id, map_io_error(&err));
                return;
            }
        };
        if let Err(err) = socket.set_nonblocking(true) {
            self.listen_failed(request_id, map_io_error(&err));
            return;
        }
        if domain == Domain::IPV6 {
            if let Err(err) = socket.set_only_v6(true) {
                self.listen_failed(request_id, map_io_error(&err));
                return;
            }
        }
        if reuseaddr {
            if let Err(err) = socket.set_reuse_address(true) {
                self.listen_failed(request_id, map_io_error(&err));
                return;
            }
        }
        let addr = SocketAddr::new(endpoint.ip.to_ip(), endpoint.port);
        if let Err(err) = socket.bind(&SockAddr::from(addr)) {
            self.listen_failed(request_id, map_io_error(&err));
            return;
        }
        if let Err(err) = socket.listen(i32::from(backlog)) {
            self.listen_failed(request_id, map_io_error(&err));
            return;
        }
        let local = socket
            .local_addr()
            .ok()
            .and_then(|addr| addr.as_socket())
            .map(|addr| NetworkEndpoint::from_ip(addr.ip(), addr.port()).canonical());
        if local != Some(endpoint) {
            self.listen_failed(request_id, NetError::Other);
            return;
        }
        self.listeners.insert(
            socket_id,
            Listener {
                socket,
                endpoint,
                nodelay,
                keepalive,
                pending_accept: None,
            },
        );
        self.complete(NetworkCompletion::TcpListen {
            request_id,
            result: Ok(()),
        });
    }

    fn start_accept(&mut self, request_id: u64, listener_id: u64, accepted_socket_id: u64) {
        if accepted_socket_id == 0 || accepted_socket_id == listener_id {
            self.accept_failed(request_id, NetError::Other);
            return;
        }
        if self.socket_id_in_use(accepted_socket_id) {
            self.accept_failed(request_id, NetError::Other);
            return;
        }
        let Some(listener) = self.listeners.get_mut(&listener_id) else {
            self.accept_failed(request_id, NetError::Other);
            return;
        };
        if listener.pending_accept.is_some() {
            self.accept_failed(request_id, NetError::Other);
            return;
        }
        listener.pending_accept = Some(PendingAccept {
            request_id,
            accepted_socket_id,
        });
        self.try_accept(listener_id);
    }

    fn try_accept(&mut self, listener_id: u64) {
        let Some((pending, accept_result, nodelay, keepalive, endpoint)) =
            self.listeners.get(&listener_id).map(|listener| {
                (
                    listener.pending_accept,
                    listener.socket.accept(),
                    listener.nodelay,
                    listener.keepalive,
                    listener.endpoint,
                )
            })
        else {
            return;
        };
        let Some(pending) = pending else {
            return;
        };
        match accept_result {
            Ok((accepted_socket, peer_addr)) => {
                let prepared = (|| -> Result<(AcceptedConnection, TcpStream), NetError> {
                    let peer_socket = peer_addr.as_socket().ok_or(NetError::Other)?;
                    let local_socket = accepted_socket
                        .local_addr()
                        .map_err(|err| map_io_error(&err))?
                        .as_socket()
                        .ok_or(NetError::Other)?;
                    let local = NetworkEndpoint::from_ip(local_socket.ip(), local_socket.port())
                        .canonical();
                    let peer =
                        NetworkEndpoint::from_ip(peer_socket.ip(), peer_socket.port()).canonical();
                    let same_family = matches!(
                        (endpoint.ip, peer.ip),
                        (NetIp::V4(_), NetIp::V4(_)) | (NetIp::V6(_), NetIp::V6(_))
                    );
                    if local != endpoint
                        || !same_family
                        || peer.validate_remote().is_err()
                        || endpoint.validate_remote().is_err()
                    {
                        return Err(NetError::Other);
                    }
                    accepted_socket
                        .set_nonblocking(true)
                        .map_err(|err| map_io_error(&err))?;
                    accepted_socket
                        .set_tcp_nodelay(nodelay)
                        .map_err(|err| map_io_error(&err))?;
                    accepted_socket
                        .set_keepalive(keepalive)
                        .map_err(|err| map_io_error(&err))?;
                    let stream: TcpStream = accepted_socket.into();
                    Ok((AcceptedConnection { local, peer }, stream))
                })();
                if let Some(listener) = self.listeners.get_mut(&listener_id) {
                    listener.pending_accept = None;
                }
                match prepared {
                    Ok((accepted, stream)) => {
                        if self.connections.contains_key(&pending.accepted_socket_id)
                            || self.listeners.contains_key(&pending.accepted_socket_id)
                        {
                            drop(stream);
                            self.accept_failed(pending.request_id, NetError::Other);
                        } else {
                            self.connections.insert(
                                pending.accepted_socket_id,
                                Connection {
                                    stream,
                                    state: ConnectionState::Connected,
                                    pending_send: None,
                                    pending_recv: None,
                                },
                            );
                            self.complete(NetworkCompletion::TcpAccept {
                                request_id: pending.request_id,
                                result: Ok(accepted),
                            });
                        }
                    }
                    Err(error) => {
                        self.accept_failed(pending.request_id, error);
                    }
                }
            }
            Err(err) if is_would_block(&err) => {}
            Err(err) => {
                if let Some(listener) = self.listeners.get_mut(&listener_id) {
                    listener.pending_accept = None;
                }
                self.accept_failed(pending.request_id, map_io_error(&err));
            }
        }
    }

    fn progress_accepts(&mut self) {
        let listener_ids: Vec<u64> = self.listeners.keys().copied().collect();
        for listener_id in listener_ids {
            self.try_accept(listener_id);
        }
    }

    fn start_connect(
        &mut self,
        request_id: u64,
        socket_id: u64,
        endpoint: NetworkEndpoint,
        nodelay: bool,
    ) {
        let endpoint = endpoint.canonical();
        // Defense in depth: never trust a request or policy merely because
        // it came from the engine; fail closed on invalid endpoints/policy.
        if endpoint.validate_remote().is_err()
            || self.policy.validate().is_err()
            || !self.policy.allows(endpoint, NetworkProtocol::Tcp)
        {
            self.connect_failed(request_id, NetError::Denied);
            return;
        }
        let Some(connect_deadline) = Instant::now().checked_add(self.connect_timeout) else {
            self.connect_failed(request_id, NetError::TimedOut);
            return;
        };
        // Fail closed on duplicate live socket ids instead of replacing host
        // state: sharing one transport across sandboxes must never cross-wire
        // or destroy another sandbox's socket.
        if self.socket_id_in_use(socket_id) {
            self.connect_failed(request_id, NetError::Other);
            return;
        }
        let domain = match endpoint.ip {
            NetIp::V4(_) => Domain::IPV4,
            NetIp::V6(_) => Domain::IPV6,
        };
        let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
            Ok(socket) => socket,
            Err(err) => {
                self.connect_failed(request_id, map_io_error(&err));
                return;
            }
        };
        if let Err(err) = socket.set_nonblocking(true) {
            self.connect_failed(request_id, map_io_error(&err));
            return;
        }
        if let Err(err) = socket.set_tcp_nodelay(nodelay) {
            self.connect_failed(request_id, map_io_error(&err));
            return;
        }
        let addr = SocketAddr::new(endpoint.ip.to_ip(), endpoint.port);
        let sock_addr = SockAddr::from(addr);
        match socket.connect(&sock_addr) {
            Ok(()) => {
                let stream: TcpStream = socket.into();
                match self.finish_connected(request_id, socket_id, stream) {
                    Ok(()) => {}
                    Err(error) => self.connect_failed(request_id, error),
                }
            }
            Err(err) if is_in_progress(&err) => {
                let stream: TcpStream = socket.into();
                let deadline = connect_deadline;
                self.connections.insert(
                    socket_id,
                    Connection {
                        stream,
                        state: ConnectionState::Connecting {
                            request_id,
                            deadline,
                        },
                        pending_send: None,
                        pending_recv: None,
                    },
                );
            }
            Err(err) => self.connect_failed(request_id, map_io_error(&err)),
        }
    }

    fn finish_connected(
        &mut self,
        request_id: u64,
        socket_id: u64,
        stream: TcpStream,
    ) -> Result<(), NetError> {
        let local = stream.local_addr().map_err(|err| map_io_error(&err))?;
        let local_endpoint = NetworkEndpoint::from_ip(local.ip(), local.port());
        if local_endpoint.validate_local().is_err() {
            return Err(NetError::Other);
        }
        self.connections.insert(
            socket_id,
            Connection {
                stream,
                state: ConnectionState::Connected,
                pending_send: None,
                pending_recv: None,
            },
        );
        self.complete(NetworkCompletion::Connect {
            request_id,
            result: Ok(local_endpoint),
        });
        Ok(())
    }

    fn maybe_connected(&mut self, socket_id: u64) {
        let mut completed = None;
        let mut remove = false;
        if let Some(conn) = self.connections.get_mut(&socket_id) {
            if let ConnectionState::Connecting {
                request_id,
                deadline,
            } = conn.state
            {
                match conn.stream.peer_addr() {
                    Ok(_) => match conn.stream.local_addr() {
                        Ok(addr) => {
                            let local = NetworkEndpoint::from_ip(addr.ip(), addr.port());
                            if local.validate_local().is_err() {
                                completed = Some(NetworkCompletion::Connect {
                                    request_id,
                                    result: Err(NetError::Other),
                                });
                                remove = true;
                            } else {
                                conn.state = ConnectionState::Connected;
                                completed = Some(NetworkCompletion::Connect {
                                    request_id,
                                    result: Ok(local),
                                });
                            }
                        }
                        Err(err) => {
                            completed = Some(NetworkCompletion::Connect {
                                request_id,
                                result: Err(map_io_error(&err)),
                            });
                            remove = true;
                        }
                    },
                    Err(_) => match conn.stream.take_error() {
                        Ok(Some(err)) => {
                            completed = Some(NetworkCompletion::Connect {
                                request_id,
                                result: Err(map_io_error(&err)),
                            });
                            remove = true;
                        }
                        Ok(None) => {
                            if Instant::now() >= deadline {
                                completed = Some(NetworkCompletion::Connect {
                                    request_id,
                                    result: Err(NetError::TimedOut),
                                });
                                remove = true;
                            }
                        }
                        Err(err) => {
                            completed = Some(NetworkCompletion::Connect {
                                request_id,
                                result: Err(map_io_error(&err)),
                            });
                            remove = true;
                        }
                    },
                }
            }
        }
        if let Some(completion) = completed {
            self.complete(completion);
        }
        if remove {
            self.connections.remove(&socket_id);
        }
    }

    fn progress_send(&mut self, socket_id: u64) {
        let mut outcome = None;
        if let Some(conn) = self.connections.get_mut(&socket_id) {
            if matches!(conn.state, ConnectionState::Connected) {
                if let Some(pending) = conn.pending_send.take() {
                    match write_some(&conn.stream, &pending.data) {
                        Ok(0) => {
                            outcome = Some(NetworkCompletion::Send {
                                request_id: pending.request_id,
                                result: Err(NetError::Other),
                            });
                        }
                        Ok(n) => {
                            outcome = Some(NetworkCompletion::Send {
                                request_id: pending.request_id,
                                result: Ok(n as u32),
                            });
                        }
                        Err(err) if is_would_block(&err) => {
                            conn.pending_send = Some(pending);
                        }
                        Err(err) => {
                            outcome = Some(NetworkCompletion::Send {
                                request_id: pending.request_id,
                                result: Err(map_io_error(&err)),
                            });
                        }
                    }
                }
            }
        }
        if let Some(completion) = outcome {
            self.complete(completion);
        }
    }

    fn progress_recv(&mut self, socket_id: u64) {
        let mut outcome = None;
        if let Some(conn) = self.connections.get_mut(&socket_id) {
            if matches!(conn.state, ConnectionState::Connected) {
                if let Some(pending) = conn.pending_recv.take() {
                    let mut buf = vec![0u8; pending.max_len];
                    match read_some(&conn.stream, &mut buf) {
                        Ok(0) => {
                            outcome = Some(NetworkCompletion::Recv {
                                request_id: pending.request_id,
                                result: Ok(None),
                            });
                        }
                        Ok(n) => {
                            buf.truncate(n);
                            outcome = Some(NetworkCompletion::Recv {
                                request_id: pending.request_id,
                                result: Ok(Some(buf)),
                            });
                        }
                        Err(err) if is_would_block(&err) => {
                            conn.pending_recv = Some(pending);
                        }
                        Err(err) => {
                            outcome = Some(NetworkCompletion::Recv {
                                request_id: pending.request_id,
                                result: Err(map_io_error(&err)),
                            });
                        }
                    }
                }
            }
        }
        if let Some(completion) = outcome {
            self.complete(completion);
        }
    }

    fn progress(&mut self) {
        self.progress_accepts();
        let keys: Vec<u64> = self.connections.keys().copied().collect();
        for socket_id in keys {
            match self.connections.get(&socket_id).map(|c| &c.state) {
                Some(ConnectionState::Connecting { .. }) => self.maybe_connected(socket_id),
                Some(ConnectionState::Connected) => {
                    self.progress_send(socket_id);
                    self.progress_recv(socket_id);
                }
                None => {}
            }
        }
    }

    pub(crate) fn has_pending_work(&self) -> bool {
        self.listeners
            .values()
            .any(|listener| listener.pending_accept.is_some())
            || self.connections.values().any(|conn| {
                matches!(conn.state, ConnectionState::Connecting { .. })
                    || conn.pending_send.is_some()
                    || conn.pending_recv.is_some()
            })
    }

    fn take_ready(&mut self) -> Vec<NetworkCompletion> {
        self.ready.drain(..).collect()
    }

    fn socket_id_in_use(&self, socket_id: u64) -> bool {
        self.connections.contains_key(&socket_id)
            || self.listeners.contains_key(&socket_id)
            || self.listeners.values().any(|listener| {
                listener
                    .pending_accept
                    .is_some_and(|pending| pending.accepted_socket_id == socket_id)
            })
    }

    fn close_socket_state(&mut self, socket_id: u64) {
        if let Some(listener) = self.listeners.remove(&socket_id) {
            if let Some(pending) = listener.pending_accept {
                self.connections.remove(&pending.accepted_socket_id);
            }
        } else {
            self.connections.remove(&socket_id);
            for listener in self.listeners.values_mut() {
                if listener
                    .pending_accept
                    .is_some_and(|pending| pending.accepted_socket_id == socket_id)
                {
                    listener.pending_accept = None;
                }
            }
        }
    }
}

impl NetworkTransport for TcpTransport {
    fn submit(&mut self, request: NetworkRequest) {
        match request {
            NetworkRequest::Connect {
                request_id,
                socket_id,
                endpoint,
                nodelay,
                keepalive: _,
            } => {
                self.start_connect(request_id, socket_id, endpoint, nodelay);
            }
            NetworkRequest::Send {
                request_id,
                socket_id,
                data,
            } => {
                if data.is_empty() || data.len() > NET_MAX_MESSAGE_BYTES {
                    self.complete(NetworkCompletion::Send {
                        request_id,
                        result: Err(NetError::Other),
                    });
                    return;
                }
                let mut outcome = None;
                let mut pending = None;
                if let Some(conn) = self.connections.get_mut(&socket_id) {
                    if matches!(conn.state, ConnectionState::Connected)
                        && conn.pending_send.is_none()
                    {
                        match write_some(&conn.stream, &data) {
                            Ok(0) => {
                                outcome = Some(NetworkCompletion::Send {
                                    request_id,
                                    result: Err(NetError::Other),
                                });
                            }
                            Ok(n) => {
                                outcome = Some(NetworkCompletion::Send {
                                    request_id,
                                    result: Ok(n as u32),
                                });
                            }
                            Err(err) if is_would_block(&err) => {
                                pending = Some(PendingSend { request_id, data });
                            }
                            Err(err) => {
                                outcome = Some(NetworkCompletion::Send {
                                    request_id,
                                    result: Err(map_io_error(&err)),
                                });
                            }
                        }
                    } else {
                        outcome = Some(NetworkCompletion::Send {
                            request_id,
                            result: Err(NetError::Other),
                        });
                    }
                } else {
                    outcome = Some(NetworkCompletion::Send {
                        request_id,
                        result: Err(NetError::Other),
                    });
                }
                if let Some(pending) = pending {
                    if let Some(conn) = self.connections.get_mut(&socket_id) {
                        conn.pending_send = Some(pending);
                    }
                }
                if let Some(completion) = outcome {
                    self.complete(completion);
                }
            }
            NetworkRequest::Recv {
                request_id,
                socket_id,
                max_len,
            } => {
                let max_len = max_len as usize;
                if max_len == 0 || max_len > NET_MAX_MESSAGE_BYTES {
                    self.complete(NetworkCompletion::Recv {
                        request_id,
                        result: Err(NetError::Other),
                    });
                    return;
                }
                let mut outcome = None;
                let mut pending = None;
                if let Some(conn) = self.connections.get_mut(&socket_id) {
                    if matches!(conn.state, ConnectionState::Connected)
                        && conn.pending_recv.is_none()
                    {
                        let mut buf = vec![0u8; max_len];
                        match read_some(&conn.stream, &mut buf) {
                            Ok(0) => {
                                outcome = Some(NetworkCompletion::Recv {
                                    request_id,
                                    result: Ok(None),
                                });
                            }
                            Ok(n) => {
                                buf.truncate(n);
                                outcome = Some(NetworkCompletion::Recv {
                                    request_id,
                                    result: Ok(Some(buf)),
                                });
                            }
                            Err(err) if is_would_block(&err) => {
                                pending = Some(PendingRecv {
                                    request_id,
                                    max_len,
                                });
                            }
                            Err(err) => {
                                outcome = Some(NetworkCompletion::Recv {
                                    request_id,
                                    result: Err(map_io_error(&err)),
                                });
                            }
                        }
                    } else {
                        outcome = Some(NetworkCompletion::Recv {
                            request_id,
                            result: Err(NetError::Other),
                        });
                    }
                } else {
                    outcome = Some(NetworkCompletion::Recv {
                        request_id,
                        result: Err(NetError::Other),
                    });
                }
                if let Some(pending) = pending {
                    if let Some(conn) = self.connections.get_mut(&socket_id) {
                        conn.pending_recv = Some(pending);
                    }
                }
                if let Some(completion) = outcome {
                    self.complete(completion);
                }
            }
            NetworkRequest::ShutdownWrite {
                request_id,
                socket_id,
            } => {
                let result = if let Some(conn) = self.connections.get(&socket_id) {
                    if matches!(conn.state, ConnectionState::Connected) {
                        conn.stream
                            .shutdown(Shutdown::Write)
                            .map_err(|err| map_io_error(&err))
                    } else {
                        Err(NetError::Other)
                    }
                } else {
                    Err(NetError::Other)
                };
                self.complete(NetworkCompletion::ShutdownWrite { request_id, result });
            }
            NetworkRequest::Close {
                request_id,
                socket_id,
            } => {
                self.close_socket_state(socket_id);
                self.complete(NetworkCompletion::Close { request_id });
            }
            NetworkRequest::TcpListen {
                request_id,
                socket_id,
                endpoint,
                backlog,
                nodelay,
                keepalive,
                reuseaddr,
            } => {
                self.start_listen(
                    request_id, socket_id, endpoint, backlog, nodelay, keepalive, reuseaddr,
                );
            }
            NetworkRequest::TcpAccept {
                request_id,
                socket_id,
                accepted_socket_id,
            } => {
                self.start_accept(request_id, socket_id, accepted_socket_id);
            }
            NetworkRequest::UdpOpen { request_id, .. } => {
                self.complete(NetworkCompletion::UdpOpen {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::UdpSend { request_id, .. } => {
                self.complete(NetworkCompletion::UdpSend {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::UdpRecv { request_id, .. } => {
                self.complete(NetworkCompletion::UdpRecv {
                    request_id,
                    result: Err(NetError::Other),
                });
            }
            NetworkRequest::UdpClose {
                request_id,
                socket_id,
            } => {
                // Wrong-protocol UdpClose still releases a live TCP socket or
                // listener so it cannot pin ports/resources after ack.
                self.close_socket_state(socket_id);
                self.complete(NetworkCompletion::Close { request_id });
            }
            NetworkRequest::UdpBind { request_id, .. } => {
                self.complete(NetworkCompletion::UdpBind {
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

pub(crate) fn is_would_block(err: &io::Error) -> bool {
    err.kind() == ErrorKind::WouldBlock
        || err
            .raw_os_error()
            .is_some_and(|code| code == libc::EAGAIN || code == libc::EWOULDBLOCK)
}

fn is_in_progress(err: &io::Error) -> bool {
    is_would_block(err) || err.raw_os_error() == Some(libc::EINPROGRESS)
}

pub(crate) fn is_interrupted(err: &io::Error) -> bool {
    err.kind() == ErrorKind::Interrupted || err.raw_os_error() == Some(libc::EINTR)
}

fn write_some(stream: &TcpStream, data: &[u8]) -> io::Result<usize> {
    let mut stream = stream;
    loop {
        match stream.write(data) {
            Err(err) if is_interrupted(&err) => continue,
            other => return other,
        }
    }
}

fn read_some(stream: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    let mut stream = stream;
    loop {
        match stream.read(buf) {
            Err(err) if is_interrupted(&err) => continue,
            other => return other,
        }
    }
}

pub(crate) fn map_io_error(err: &io::Error) -> NetError {
    if let Some(code) = err.raw_os_error() {
        if code == libc::ECONNREFUSED {
            return NetError::Refused;
        }
        if code == libc::ETIMEDOUT {
            return NetError::TimedOut;
        }
        if code == libc::ENETUNREACH || code == libc::ENETDOWN {
            return NetError::Unreachable;
        }
        if code == libc::EHOSTUNREACH || code == libc::EHOSTDOWN {
            return NetError::HostUnreachable;
        }
        if code == libc::ECONNRESET {
            return NetError::Reset;
        }
        if code == libc::ECONNABORTED {
            return NetError::Aborted;
        }
        if code == libc::EADDRNOTAVAIL {
            return NetError::AddrNotAvail;
        }
        if code == libc::EADDRINUSE {
            return NetError::AddrInUse;
        }
        if code == libc::ENOBUFS || code == libc::ENOMEM {
            return NetError::NoBuffer;
        }
        if code == libc::EMSGSIZE {
            return NetError::MessageTooLarge;
        }
        if code == libc::EACCES || code == libc::EPERM {
            return NetError::Denied;
        }
        if code == libc::EPIPE || code == libc::ENOTCONN {
            return NetError::BrokenPipe;
        }
    }
    match err.kind() {
        ErrorKind::ConnectionRefused => NetError::Refused,
        ErrorKind::TimedOut => NetError::TimedOut,
        ErrorKind::ConnectionReset => NetError::Reset,
        ErrorKind::ConnectionAborted => NetError::Aborted,
        ErrorKind::AddrNotAvailable => NetError::AddrNotAvail,
        ErrorKind::PermissionDenied => NetError::Denied,
        ErrorKind::BrokenPipe | ErrorKind::NotConnected => NetError::BrokenPipe,
        _ => NetError::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_mapping_includes_broken_pipe_and_not_connected() {
        assert_eq!(
            map_io_error(&io::Error::from_raw_os_error(libc::EPIPE)),
            NetError::BrokenPipe
        );
        assert_eq!(
            map_io_error(&io::Error::from_raw_os_error(libc::ENOTCONN)),
            NetError::BrokenPipe
        );
        assert_eq!(
            map_io_error(&io::Error::from_raw_os_error(libc::ECONNRESET)),
            NetError::Reset
        );
        assert_eq!(
            map_io_error(&io::Error::from_raw_os_error(libc::EMSGSIZE)),
            NetError::MessageTooLarge
        );
        assert_eq!(
            map_io_error(&io::Error::from_raw_os_error(libc::EADDRINUSE)),
            NetError::AddrInUse
        );
    }
}
