//! Deterministic TCP listener/server state machine and host-mediated accept
//! queue support on top of the shared `NetSocket` table.

use std::collections::BTreeSet;

use dinoe_abi::errno::Errno;
use dinoe_abi::socket::{AF_INET, AF_INET6, SOCK_CLOEXEC, SOCK_NONBLOCK};
use dinoe_mem::GuestMemory;

use crate::net::{
    NET_LISTEN_MAX_BACKLOG, NetDomain, NetIp, NetSocket, NetSocketKind, NetState,
    NetworkCompletion, NetworkEndpoint, NetworkPolicy, NetworkRequest, PendingAccept,
};
use crate::process::BlockReason;
use crate::sys_poll::{POLLERR, POLLHUP, POLLIN, POLLOUT};
use crate::{FdEntry, Kernel, SyscallReply};

pub(crate) fn native_concrete_endpoint(domain: NetDomain, endpoint: NetworkEndpoint) -> bool {
    match (domain, endpoint.ip) {
        (NetDomain::Ipv4, NetIp::V4(_)) => true,
        (NetDomain::Ipv6, NetIp::V6(_)) => endpoint.ip.ipv4_mapped().is_none(),
        _ => false,
    }
}

pub(crate) fn parse_bind_sockaddr(
    mem: &GuestMemory,
    addr: u64,
    addrlen: u64,
    domain: NetDomain,
) -> Result<NetworkEndpoint, Errno> {
    let len_raw = addrlen as u32 as i32;
    if len_raw < 0 || len_raw as usize > 128 {
        return Err(Errno::Inval);
    }
    let len = len_raw as usize;
    if len == 0 {
        return Err(Errno::Inval);
    }
    if addr == 0 {
        return Err(Errno::Fault);
    }
    // Linux copies all declared sockaddr bytes into kernel storage before
    // protocol-family length checks.
    let raw = mem.read(addr, len).map_err(|_| Errno::Fault)?;
    if len < 2 {
        return Err(Errno::Inval);
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    match domain {
        NetDomain::Ipv4 => {
            // Linux checks sockaddr_in length before family on IPv4 sockets.
            if len < 16 {
                return Err(Errno::Inval);
            }
            if family != AF_INET as u16 {
                return Err(Errno::AddrFamilySupport);
            }
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let ip = NetIp::V4([raw[4], raw[5], raw[6], raw[7]]);
            Ok(NetworkEndpoint::new(ip, port))
        }
        NetDomain::Ipv6 => {
            if len < 24 {
                return Err(Errno::Inval);
            }
            if family != AF_INET6 as u16 {
                return Err(Errno::AddrFamilySupport);
            }
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[8..24]);
            Ok(NetworkEndpoint::new(NetIp::V6(octets), port))
        }
    }
}

fn endpoint_fits_listener(
    domain: NetDomain,
    endpoint: NetworkEndpoint,
    policy: &NetworkPolicy,
) -> bool {
    native_concrete_endpoint(domain, endpoint)
        && endpoint.canonical() == endpoint
        && endpoint.validate_remote().is_ok()
        && policy.allows_tcp_inbound(endpoint)
}

impl Kernel {
    pub(crate) fn net_sys_bind(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?;
        if socket.kind == NetSocketKind::Datagram {
            return self.net_udp_bind(id, args, mem);
        }
        if !matches!(socket.state, NetState::Unconnected)
            || socket.local.is_some()
            || socket.peer.is_some()
            || socket.host_attached
        {
            return Err(Errno::Inval);
        }
        let domain = socket.domain;
        let endpoint = parse_bind_sockaddr(mem, args[1], args[2], domain)?;
        if !endpoint_fits_listener(domain, endpoint, &self.network_policy) {
            return Err(Errno::Acces);
        }
        let conflict = self.net_sockets.iter().any(|(&other_id, other)| {
            other_id != id
                && other.kind == NetSocketKind::Stream
                && matches!(
                    other.state,
                    NetState::Bound
                        | NetState::ListenPending { .. }
                        | NetState::ListenFailed { .. }
                        | NetState::Listening
                )
                && other.local == Some(endpoint)
        });
        if conflict {
            return Err(Errno::AddrInUse);
        }
        let socket = self.net_sockets.get_mut(&id).ok_or(Errno::BadF)?;
        socket.local = Some(endpoint);
        socket.state = NetState::Bound;
        if domain == NetDomain::Ipv6 {
            socket.v6only = true;
        }
        socket.listen_backlog = 0;
        socket.accept_queue.clear();
        socket.pending_accept = None;
        socket.listener_error = None;
        socket.host_attached = false;
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn net_sys_listen(
        &mut self,
        id: u64,
        args: [u64; 6],
    ) -> Result<SyscallReply, Errno> {
        let backlog = (args[1] as u32).min(u32::from(NET_LISTEN_MAX_BACKLOG)) as u16;
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        if socket.kind == NetSocketKind::Datagram {
            return Err(Errno::NotSup);
        }
        match socket.state {
            NetState::Listening => {
                if let Some(socket) = self.net_sockets.get_mut(&id) {
                    socket.listen_backlog = backlog;
                }
                // Raising the backlog may allow an accept armed by an earlier
                // skip at the queue capacity or socket-slot cap.
                self.net_maybe_enqueue_accept(id);
                Ok(SyscallReply::Value(0))
            }
            NetState::ListenFailed { error } => {
                if let Some(socket) = self.net_sockets.get_mut(&id) {
                    socket.state = NetState::Bound;
                    socket.listen_backlog = 0;
                }
                Err(error.errno())
            }
            NetState::ListenPending { .. } => {
                self.set_blocked_reason(BlockReason::NetListen { sock: id });
                Ok(SyscallReply::Blocked)
            }
            NetState::Bound => {
                if !self.net_can_attach_host_socket() {
                    return Err(Errno::NoBufs);
                }
                let endpoint = socket.local.ok_or(Errno::Inval)?;
                let request_id = self.alloc_net_request_id();
                self.net_requests.insert(
                    request_id,
                    NetworkRequest::TcpListen {
                        request_id,
                        socket_id: id,
                        endpoint,
                        backlog,
                        nodelay: socket.nodelay,
                        keepalive: socket.keepalive,
                        reuseaddr: socket.reuseaddr,
                    },
                );
                if let Some(socket) = self.net_sockets.get_mut(&id) {
                    socket.state = NetState::ListenPending { request_id };
                    socket.listen_backlog = backlog;
                    socket.host_attached = true;
                }
                self.set_blocked_reason(BlockReason::NetListen { sock: id });
                Ok(SyscallReply::Blocked)
            }
            _ => Err(Errno::Inval),
        }
    }

    pub(crate) fn net_maybe_enqueue_accept(&mut self, id: u64) {
        let Some(socket) = self.net_sockets.get(&id) else {
            return;
        };
        if socket.kind != NetSocketKind::Stream
            || !matches!(socket.state, NetState::Listening)
            || socket.pending_accept.is_some()
            || socket.listener_error.is_some()
        {
            return;
        }
        let capacity = usize::from(socket.listen_backlog) + 1;
        if socket.accept_queue.len() >= capacity {
            return;
        }
        if self.total_net_socket_count() >= self.limits.max_sockets {
            return;
        }
        if !self.net_can_attach_host_socket() {
            return;
        }
        let request_id = self.alloc_net_request_id();
        let child_socket_id = self.alloc_net_socket_id();
        self.net_requests.insert(
            request_id,
            NetworkRequest::TcpAccept {
                request_id,
                socket_id: id,
                accepted_socket_id: child_socket_id,
            },
        );
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.pending_accept = Some(PendingAccept {
                request_id,
                child_socket_id,
            });
        }
    }

    pub(crate) fn net_sys_accept(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
        with_flags: bool,
    ) -> Result<SyscallReply, Errno> {
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let flags = if with_flags { args[3] as u32 } else { 0 };
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        if socket.kind == NetSocketKind::Datagram {
            return Err(Errno::NotSup);
        }
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        match socket.state {
            NetState::ListenPending { .. } => {
                if socket.nonblock || timed_out {
                    return Err(Errno::Again);
                }
                let deadline = self.net_deadline(socket.recv_timeout_ns);
                self.set_blocked_reason(BlockReason::NetAccept { sock: id, deadline });
                Ok(SyscallReply::Blocked)
            }
            NetState::ListenFailed { error } => {
                if let Some(socket) = self.net_sockets.get_mut(&id) {
                    socket.state = NetState::Bound;
                }
                Err(error.errno())
            }
            NetState::Listening => {
                if let Some(error) = self
                    .net_sockets
                    .get_mut(&id)
                    .and_then(|socket| socket.listener_error.take())
                {
                    self.net_enqueue_due_requests();
                    return Err(error.errno());
                }
                // Re-arm a standing accept skipped earlier at the socket-slot
                // cap before deciding nonblocking EAGAIN or blocking.
                self.net_maybe_enqueue_accept(id);
                if socket.accept_queue.is_empty() {
                    if socket.nonblock || timed_out {
                        return Err(Errno::Again);
                    }
                    let deadline = self.net_deadline(socket.recv_timeout_ns);
                    self.set_blocked_reason(BlockReason::NetAccept { sock: id, deadline });
                    return Ok(SyscallReply::Blocked);
                }
                let newfd = self.alloc_fd_from(0)?;
                let child_id = self
                    .net_sockets
                    .get_mut(&id)
                    .and_then(|socket| socket.accept_queue.pop_front())
                    .ok_or(Errno::Inval)?;
                let Some(child) = self.net_sockets.get(&child_id).cloned() else {
                    return Err(Errno::BadF);
                };
                let peer = child.peer.ok_or(Errno::Inval)?;
                let domain = socket.domain;
                if args[1] != 0 {
                    if let Err(err) =
                        Self::write_net_sockaddr_user(mem, args[1], args[2], domain, peer)
                    {
                        // Linux accepts the child, then drops/closes it when the
                        // address copy to user memory faults.
                        self.release_net_socket_ref(child_id);
                        return Err(err);
                    }
                }
                let Some(child_socket) = self.net_sockets.get_mut(&child_id) else {
                    return Err(Errno::BadF);
                };
                child_socket.state = NetState::Connected;
                child_socket.nonblock = flags & SOCK_NONBLOCK != 0;
                let process = self.active_process_mut();
                process
                    .fds
                    .insert(newfd, FdEntry::NetSocket { id: child_id });
                if flags & SOCK_CLOEXEC != 0 {
                    process.cloexec.insert(newfd);
                }
                self.net_enqueue_due_requests();
                Ok(SyscallReply::Value(u64::from(newfd)))
            }
            _ => Err(Errno::Inval),
        }
    }

    pub(crate) fn net_listen_wake_ready(&self, sock: u64) -> bool {
        self.net_sockets
            .get(&sock)
            .is_none_or(|socket| !matches!(socket.state, NetState::ListenPending { .. }))
    }

    pub(crate) fn net_accept_wake_ready(&self, sock: u64) -> bool {
        match self.net_sockets.get(&sock) {
            None => true,
            Some(socket) => match socket.state {
                NetState::ListenPending { .. } => false,
                NetState::Listening => {
                    !socket.accept_queue.is_empty() || socket.listener_error.is_some()
                }
                _ => true,
            },
        }
    }

    pub(crate) fn net_listener_poll_revents(&self, socket: &NetSocket, events: i16) -> i16 {
        let want_in = events & POLLIN != 0;
        let want_out = events & POLLOUT != 0;
        let mut out = 0i16;
        match socket.state {
            NetState::Bound | NetState::ListenPending { .. } => {
                if want_out {
                    out |= POLLOUT;
                }
                out |= POLLHUP;
            }
            NetState::Listening => {
                if socket.listener_error.is_some() {
                    out |= POLLERR;
                } else if want_in && !socket.accept_queue.is_empty() {
                    out |= POLLIN;
                }
            }
            NetState::ListenFailed { .. } => {
                out |= POLLERR;
            }
            NetState::AcceptedPending => {}
            _ => {}
        }
        out
    }

    pub(crate) fn net_server_complete_request(
        &mut self,
        request_id: u64,
        request: &NetworkRequest,
        completion: NetworkCompletion,
    ) -> Result<bool, String> {
        match (request, completion) {
            (
                NetworkRequest::TcpListen {
                    socket_id,
                    endpoint,
                    backlog,
                    ..
                },
                NetworkCompletion::TcpListen {
                    request_id: rid,
                    result,
                },
            ) => {
                if rid != request_id {
                    return Err(format!(
                        "tcp listen completion id {rid} does not match request {request_id}"
                    ));
                }
                let valid = self.net_sockets.get(socket_id).is_some_and(|socket| {
                    socket.kind == NetSocketKind::Stream
                        && matches!(socket.state, NetState::ListenPending { request_id: pending } if pending == request_id)
                        && socket.local == Some(*endpoint)
                        && socket.listen_backlog == *backlog
                        && socket.host_attached
                });
                if !valid {
                    return Err(format!(
                        "tcp listen completion for request {request_id} lacks matching socket state"
                    ));
                }
                self.net_requests.remove(&request_id);
                if let Some(socket) = self.net_sockets.get_mut(socket_id) {
                    match result {
                        Ok(()) => {
                            socket.state = NetState::Listening;
                            socket.listener_error = None;
                            socket.accept_queue.clear();
                            socket.pending_accept = None;
                            socket.host_attached = true;
                        }
                        Err(error) => {
                            socket.state = NetState::ListenFailed { error };
                            socket.listen_backlog = 0;
                            socket.host_attached = false;
                        }
                    }
                }
                self.net_enqueue_due_requests();
                Ok(true)
            }
            (
                NetworkRequest::TcpAccept {
                    socket_id,
                    accepted_socket_id,
                    ..
                },
                NetworkCompletion::TcpAccept {
                    request_id: rid,
                    result,
                },
            ) => {
                if rid != request_id {
                    return Err(format!(
                        "tcp accept completion id {rid} does not match request {request_id}"
                    ));
                }
                let Some(listener) = self.net_sockets.get(socket_id) else {
                    return Err(format!(
                        "tcp accept completion for request {request_id} lacks listener socket {socket_id}"
                    ));
                };
                if listener.kind != NetSocketKind::Stream
                    || !matches!(listener.state, NetState::Listening)
                    || listener.pending_accept
                        != Some(PendingAccept {
                            request_id,
                            child_socket_id: *accepted_socket_id,
                        })
                    || self.net_sockets.contains_key(accepted_socket_id)
                    || *accepted_socket_id == 0
                    || accepted_socket_id == socket_id
                {
                    return Err(format!(
                        "tcp accept completion for request {request_id} lacks matching listener state"
                    ));
                }
                let listener_local = listener.local.ok_or_else(|| {
                    format!("tcp accept listener {socket_id} lacks local endpoint")
                })?;
                if let Ok(accepted) = &result {
                    if accepted.local != listener_local
                        || accepted.local.canonical() != accepted.local
                        || accepted.local.validate_remote().is_err()
                        || accepted.peer.canonical() != accepted.peer
                        || accepted.peer.validate_remote().is_err()
                        || !native_concrete_endpoint(listener.domain, accepted.peer)
                        || !native_concrete_endpoint(listener.domain, accepted.local)
                    {
                        return Err(format!(
                            "tcp accept completion for request {request_id} has invalid endpoints"
                        ));
                    }
                }
                self.net_requests.remove(&request_id);
                if let Some(listener) = self.net_sockets.get_mut(socket_id) {
                    listener.pending_accept = None;
                }
                match result {
                    Ok(accepted) => {
                        let listener = self
                            .net_sockets
                            .get(socket_id)
                            .cloned()
                            .ok_or_else(|| format!("missing listener socket {socket_id}"))?;
                        let mut child =
                            NetSocket::new(listener.domain, NetSocketKind::Stream, false);
                        child.refs = 1;
                        child.state = NetState::AcceptedPending;
                        child.local = Some(accepted.local);
                        child.peer = Some(accepted.peer);
                        child.host_attached = true;
                        child.v6only = listener.v6only;
                        child.nodelay = listener.nodelay;
                        child.keepalive = listener.keepalive;
                        child.reuseaddr = listener.reuseaddr;
                        child.recv_timeout_ns = listener.recv_timeout_ns;
                        child.send_timeout_ns = listener.send_timeout_ns;
                        self.net_sockets.insert(*accepted_socket_id, child);
                        if let Some(listener) = self.net_sockets.get_mut(socket_id) {
                            listener.accept_queue.push_back(*accepted_socket_id);
                        }
                    }
                    Err(error) => {
                        if let Some(listener) = self.net_sockets.get_mut(socket_id) {
                            listener.listener_error = Some(error);
                        }
                    }
                }
                self.net_enqueue_due_requests();
                Ok(true)
            }
            (NetworkRequest::TcpListen { .. }, _) => Err(format!(
                "completion does not match pending tcp listen request {request_id}"
            )),
            (NetworkRequest::TcpAccept { .. }, _) => Err(format!(
                "completion does not match pending tcp accept request {request_id}"
            )),
            _ => Err(format!(
                "request {request_id} is not a TCP listener request"
            )),
        }
    }

    pub(crate) fn net_server_validate_socket(
        &self,
        id: u64,
        socket: &NetSocket,
        expected_refs: u32,
        is_queued_child: bool,
    ) -> Result<(), String> {
        let listener_inert = socket.listen_backlog == 0
            && socket.accept_queue.is_empty()
            && socket.pending_accept.is_none()
            && socket.listener_error.is_none();
        let no_io_state = socket.send_buf.is_empty()
            && socket.recv_buf.is_empty()
            && socket.send_request.is_none()
            && socket.recv_request.is_none()
            && socket.shutdown_request.is_none()
            && socket.open_request.is_none()
            && socket.bind_request.is_none()
            && !socket.inbound_bound
            && socket.learned_peers.is_empty()
            && socket.udp_bind_error.is_none()
            && socket.udp_send_queue.is_empty()
            && socket.udp_recv_queue.is_empty()
            && socket.udp_error.is_none()
            && !socket.read_shutdown
            && !socket.write_shutdown
            && !socket.write_shutdown_sent
            && !socket.peer_closed
            && socket.reset.is_none()
            && socket.write_error.is_none()
            && !socket.hup;
        match &socket.state {
            NetState::Datagram => Err(format!("stream network socket {id} has Datagram state")),
            NetState::Unconnected => {
                if socket.local.is_some()
                    || socket.peer.is_some()
                    || socket.host_attached
                    || !no_io_state
                    || !listener_inert
                {
                    return Err(format!(
                        "unconnected network socket {id} has retained state"
                    ));
                }
                Ok(())
            }
            NetState::Connecting { .. } | NetState::Connected | NetState::Failed { .. } => {
                if !listener_inert {
                    return Err(format!(
                        "network socket {id} has listener fields outside listener state"
                    ));
                }
                if is_queued_child {
                    return Err(format!(
                        "network socket {id} is queued but not AcceptedPending"
                    ));
                }
                Ok(())
            }
            NetState::Bound => {
                if socket.host_attached
                    || socket.peer.is_some()
                    || socket.local.is_none()
                    || !no_io_state
                    || socket.listen_backlog != 0
                    || !socket.accept_queue.is_empty()
                    || socket.pending_accept.is_some()
                    || socket.listener_error.is_some()
                {
                    return Err(format!(
                        "bound listener socket {id} has invalid state/host attachment"
                    ));
                }
                let local = socket
                    .local
                    .ok_or_else(|| format!("bound socket {id} lacks local"))?;
                if !endpoint_fits_listener(socket.domain, local, &self.network_policy)
                    || (socket.domain == NetDomain::Ipv6 && !socket.v6only)
                {
                    return Err(format!(
                        "bound listener socket {id} has invalid local endpoint/options"
                    ));
                }
                Ok(())
            }
            NetState::ListenPending { request_id } => {
                if !socket.host_attached
                    || socket.peer.is_some()
                    || socket.local.is_none()
                    || !no_io_state
                    || socket.listen_backlog > NET_LISTEN_MAX_BACKLOG
                    || !socket.accept_queue.is_empty()
                    || socket.pending_accept.is_some()
                    || socket.listener_error.is_some()
                {
                    return Err(format!(
                        "listen-pending socket {id} has invalid state/host attachment"
                    ));
                }
                let local = socket
                    .local
                    .ok_or_else(|| format!("listener {id} lacks local"))?;
                if !endpoint_fits_listener(socket.domain, local, &self.network_policy)
                    || (socket.domain == NetDomain::Ipv6 && !socket.v6only)
                {
                    return Err(format!(
                        "listen-pending socket {id} has invalid local endpoint/options"
                    ));
                }
                let valid = self.net_requests.get(request_id).is_some_and(|request| {
                    matches!(
                        request,
                        NetworkRequest::TcpListen {
                            request_id: rid,
                            socket_id,
                            endpoint,
                            backlog,
                            ..
                        } if *rid == *request_id
                            && *socket_id == id
                            && *endpoint == local
                            && *backlog == socket.listen_backlog
                    )
                });
                if !valid {
                    return Err(format!(
                        "listen-pending socket {id} lacks matching tcp listen request"
                    ));
                }
                Ok(())
            }
            NetState::Listening => {
                if !socket.host_attached
                    || socket.peer.is_some()
                    || socket.local.is_none()
                    || !no_io_state
                    || socket.listen_backlog > NET_LISTEN_MAX_BACKLOG
                    || socket.accept_queue.len() > usize::from(NET_LISTEN_MAX_BACKLOG) + 1
                {
                    return Err(format!(
                        "listening socket {id} has invalid state/queue/options"
                    ));
                }
                let local = socket
                    .local
                    .ok_or_else(|| format!("listener {id} lacks local"))?;
                if !endpoint_fits_listener(socket.domain, local, &self.network_policy)
                    || (socket.domain == NetDomain::Ipv6 && !socket.v6only)
                {
                    return Err(format!(
                        "listening socket {id} has invalid local endpoint/options"
                    ));
                }
                let mut seen = BTreeSet::new();
                for &child_id in &socket.accept_queue {
                    if !seen.insert(child_id) || child_id == id {
                        return Err(format!(
                            "listening socket {id} accept queue has duplicate/invalid child {child_id}"
                        ));
                    }
                    let Some(child) = self.net_sockets.get(&child_id) else {
                        return Err(format!(
                            "listening socket {id} accept queue references missing child {child_id}"
                        ));
                    };
                    if child.kind != NetSocketKind::Stream
                        || !matches!(child.state, NetState::AcceptedPending)
                        || child.local != Some(local)
                        || child.domain != socket.domain
                        || !child.host_attached
                    {
                        return Err(format!(
                            "listening socket {id} queued child {child_id} is invalid"
                        ));
                    }
                }
                if let Some(pending) = socket.pending_accept {
                    if socket.listener_error.is_some()
                        || pending.child_socket_id == 0
                        || pending.child_socket_id == id
                        || self.net_sockets.contains_key(&pending.child_socket_id)
                        || seen.contains(&pending.child_socket_id)
                        || socket.accept_queue.len() > usize::from(NET_LISTEN_MAX_BACKLOG)
                    {
                        return Err(format!(
                            "listening socket {id} has invalid pending accept child"
                        ));
                    }
                    let valid = self
                        .net_requests
                        .get(&pending.request_id)
                        .is_some_and(|request| {
                            matches!(
                                request,
                                NetworkRequest::TcpAccept {
                                    request_id,
                                    socket_id,
                                    accepted_socket_id,
                                } if *request_id == pending.request_id
                                    && *socket_id == id
                                    && *accepted_socket_id == pending.child_socket_id
                            )
                        });
                    if !valid {
                        return Err(format!(
                            "listening socket {id} has pending accept without matching request"
                        ));
                    }
                }
                Ok(())
            }
            NetState::ListenFailed { .. } => {
                if socket.host_attached
                    || socket.peer.is_some()
                    || socket.local.is_none()
                    || !no_io_state
                    || socket.listen_backlog != 0
                    || !socket.accept_queue.is_empty()
                    || socket.pending_accept.is_some()
                    || socket.listener_error.is_some()
                {
                    return Err(format!(
                        "listen-failed socket {id} has invalid state/host attachment"
                    ));
                }
                let local = socket
                    .local
                    .ok_or_else(|| format!("listener {id} lacks local"))?;
                if !endpoint_fits_listener(socket.domain, local, &self.network_policy)
                    || (socket.domain == NetDomain::Ipv6 && !socket.v6only)
                {
                    return Err(format!(
                        "listen-failed socket {id} has invalid local endpoint/options"
                    ));
                }
                Ok(())
            }
            NetState::AcceptedPending => {
                if !is_queued_child
                    || !socket.host_attached
                    || socket.refs != 1
                    || expected_refs != 1
                    || socket.local.is_none()
                    || socket.peer.is_none()
                    || !listener_inert
                    || !no_io_state
                    || (socket.domain == NetDomain::Ipv6 && !socket.v6only)
                {
                    return Err(format!(
                        "accepted-pending child socket {id} has invalid state/refs"
                    ));
                }
                let local = socket
                    .local
                    .ok_or_else(|| format!("child {id} lacks local"))?;
                let peer = socket
                    .peer
                    .ok_or_else(|| format!("child {id} lacks peer"))?;
                if !endpoint_fits_listener(socket.domain, local, &self.network_policy)
                    || !native_concrete_endpoint(socket.domain, peer)
                    || peer.canonical() != peer
                    || peer.validate_remote().is_err()
                {
                    return Err(format!(
                        "accepted-pending child socket {id} has invalid endpoints"
                    ));
                }
                Ok(())
            }
        }
    }

    pub(crate) fn net_server_validate_request(
        &self,
        request_id: u64,
        request: &NetworkRequest,
    ) -> Result<(), String> {
        match request {
            NetworkRequest::TcpListen {
                socket_id,
                endpoint,
                backlog,
                ..
            } => {
                if *backlog > NET_LISTEN_MAX_BACKLOG
                    || endpoint.canonical() != *endpoint
                    || endpoint.validate_remote().is_err()
                {
                    return Err(format!(
                        "tcp listen request {request_id} has invalid endpoint/backlog"
                    ));
                }
                let Some(socket) = self.net_sockets.get(socket_id) else {
                    return Err(format!(
                        "tcp listen request {request_id} lacks matching socket"
                    ));
                };
                if socket.kind != NetSocketKind::Stream
                    || !matches!(socket.state, NetState::ListenPending { request_id: rid } if rid == request_id)
                    || !socket.host_attached
                    || socket.local != Some(*endpoint)
                    || socket.listen_backlog != *backlog
                    || !endpoint_fits_listener(socket.domain, *endpoint, &self.network_policy)
                {
                    return Err(format!(
                        "tcp listen request {request_id} lacks matching socket state"
                    ));
                }
            }
            NetworkRequest::TcpAccept {
                socket_id,
                accepted_socket_id,
                ..
            } => {
                if *accepted_socket_id == 0
                    || accepted_socket_id == socket_id
                    || self.net_sockets.contains_key(accepted_socket_id)
                {
                    return Err(format!(
                        "tcp accept request {request_id} has invalid accepted socket id"
                    ));
                }
                let Some(listener) = self.net_sockets.get(socket_id) else {
                    return Err(format!(
                        "tcp accept request {request_id} lacks matching listener"
                    ));
                };
                if listener.kind != NetSocketKind::Stream
                    || !matches!(listener.state, NetState::Listening)
                    || listener.pending_accept
                        != Some(PendingAccept {
                            request_id,
                            child_socket_id: *accepted_socket_id,
                        })
                    || listener.listener_error.is_some()
                {
                    return Err(format!(
                        "tcp accept request {request_id} lacks matching listener state"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "request {request_id} is not a TCP listener request"
                ));
            }
        }
        Ok(())
    }
}
