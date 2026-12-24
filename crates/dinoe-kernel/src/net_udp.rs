//! Bounded deterministic host-mediated UDP datagram socket logic.

use dinoe_abi::errno::Errno;
use dinoe_abi::socket::{
    AF_INET, AF_INET6, AF_UNSPEC, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP, IPV6_V6ONLY,
    MSG_DONTWAIT, MSG_ERRQUEUE, MSG_NOSIGNAL, MSG_OOB, MSG_PEEK, MSG_TRUNC, SHUT_RD, SHUT_RDWR,
    SHUT_WR, SO_ACCEPTCONN, SO_BROADCAST, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_PROTOCOL,
    SO_RCVBUF, SO_RCVTIMEO, SO_REUSEADDR, SO_SNDBUF, SO_SNDTIMEO, SO_TYPE, SOL_SOCKET,
};

use crate::net::{
    NET_MAX_MESSAGE_BYTES, NET_STREAM_BUFFER_BYTES, NET_UDP_MAX_PAYLOAD_V6, NET_UDP_QUEUE_BYTES,
    NET_UDP_QUEUE_PACKETS, NetDomain, NetError, NetIp, NetSocket, NetSocketKind, NetState,
    NetworkAddressError, NetworkCompletion, NetworkEndpoint, NetworkProtocol, NetworkRequest,
    UdpOutbound, encode_timeval_ns, parse_timeval_ns, write_u32_mem,
};
use crate::process::BlockReason;
use crate::socket::read_iovec_entry;
use crate::sys::IoOutcome;
use crate::sys_poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP};
use crate::{Kernel, SyscallReply};

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpAddrOp {
    Connect,
    SendTo,
}

fn address_error_errno(error: NetworkAddressError) -> Errno {
    match error {
        NetworkAddressError::PortZero => Errno::Inval,
        NetworkAddressError::Unspecified
        | NetworkAddressError::Multicast
        | NetworkAddressError::Broadcast
        | NetworkAddressError::Ipv6LinkLocal => Errno::NetUnreach,
    }
}

fn udp_endpoint_fits_family(socket: &NetSocket, endpoint: NetworkEndpoint) -> bool {
    match socket.domain {
        NetDomain::Ipv4 => matches!(endpoint.ip, NetIp::V4(_)),
        NetDomain::Ipv6 => !socket.v6only || matches!(endpoint.ip, NetIp::V6(_)),
    }
}

impl Kernel {
    fn net_udp_socket(&self, id: u64) -> Result<NetSocket, Errno> {
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?;
        if socket.kind != NetSocketKind::Datagram {
            return Err(Errno::BadF);
        }
        Ok(socket.clone())
    }

    fn net_udp_take_error(&mut self, id: u64) -> Option<NetError> {
        let error = self
            .net_sockets
            .get_mut(&id)
            .and_then(|socket| socket.udp_error.take());
        if error.is_some() {
            // Consuming the one-shot error makes the socket eligible for host
            // progress again (standing UdpRecv and queued UdpSend work).
            self.net_enqueue_due_requests();
        }
        error
    }

    fn net_udp_ensure_open(&mut self, id: u64) -> Result<(), Errno> {
        let socket = self.net_udp_socket(id)?;
        if socket.host_attached || socket.open_request.is_some() {
            return Ok(());
        }
        if !self.net_can_attach_host_socket() {
            return Err(Errno::NoBufs);
        }
        let request_id = self.alloc_net_request_id();
        self.net_requests.insert(
            request_id,
            NetworkRequest::UdpOpen {
                request_id,
                socket_id: id,
                family: socket.domain,
                v6only: socket.v6only,
            },
        );
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.host_attached = true;
            socket.open_request = Some(request_id);
        }
        Ok(())
    }

    pub(crate) fn net_udp_maybe_enqueue_recv(&mut self, id: u64) {
        let Some(socket) = self.net_sockets.get(&id) else {
            return;
        };
        if socket.kind != NetSocketKind::Datagram
            || !matches!(socket.state, NetState::Datagram)
            || !socket.host_attached
            || socket.open_request.is_some()
            || socket.recv_request.is_some()
        {
            return;
        }
        if socket.udp_recv_queue.len() >= NET_UDP_QUEUE_PACKETS {
            return;
        }
        if !socket.udp_recv_queue.is_empty()
            && socket
                .udp_recv_bytes()
                .saturating_add(NET_UDP_MAX_PAYLOAD_V6)
                > NET_UDP_QUEUE_BYTES
        {
            return;
        }
        if !self.net_can_enqueue_request() {
            return;
        }
        let request_id = self.alloc_net_request_id();
        self.net_requests.insert(
            request_id,
            NetworkRequest::UdpRecv {
                request_id,
                socket_id: id,
                max_len: NET_MAX_MESSAGE_BYTES as u32,
            },
        );
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.recv_request = Some(request_id);
        }
    }

    pub(crate) fn net_udp_maybe_enqueue_send(&mut self, id: u64) {
        let Some(socket) = self.net_sockets.get(&id) else {
            return;
        };
        if socket.kind != NetSocketKind::Datagram
            || !matches!(socket.state, NetState::Datagram)
            || !socket.host_attached
            || socket.open_request.is_some()
            || socket.send_request.is_some()
        {
            return;
        }
        let Some(front) = socket.udp_send_queue.front() else {
            return;
        };
        let endpoint = front.endpoint;
        let data = front.data.clone();
        if !self.net_can_enqueue_request() {
            return;
        }
        let request_id = self.alloc_net_request_id();
        self.net_requests.insert(
            request_id,
            NetworkRequest::UdpSend {
                request_id,
                socket_id: id,
                endpoint,
                data,
            },
        );
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.send_request = Some(request_id);
        }
    }

    fn udp_sockaddr_len(addrlen: u64) -> Result<usize, Errno> {
        // Linux syscall wrappers pass sockaddr lengths as a signed 32-bit
        // `int` and move_addr_to_kernel rejects <0 or >sockaddr_storage (128).
        let len = addrlen as u32 as i32;
        if len < 0 || len as usize > 128 {
            return Err(Errno::Inval);
        }
        Ok(len as usize)
    }

    fn parse_udp_sockaddr(
        mem: &dinoe_mem::GuestMemory,
        addr: u64,
        len: usize,
        domain: NetDomain,
        v6only: bool,
        op: UdpAddrOp,
    ) -> Result<Option<NetworkEndpoint>, Errno> {
        if len < 2 {
            return Err(Errno::Inval);
        }
        // Linux copies all declared sockaddr bytes into kernel storage before
        // protocol parsing; validate/fetch the full bounded region.
        let raw = mem.read(addr, len).map_err(|_| Errno::Fault)?;
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family == AF_UNSPEC as u16 {
            if op == UdpAddrOp::Connect {
                return Ok(None);
            }
            return Err(Errno::AddrFamilySupport);
        }
        match family {
            value if value == AF_INET as u16 => {
                if len < 16 {
                    return Err(Errno::Inval);
                }
                let port = u16::from_be_bytes([raw[2], raw[3]]);
                let ip = NetIp::V4([raw[4], raw[5], raw[6], raw[7]]);
                match domain {
                    NetDomain::Ipv4 => Ok(Some(NetworkEndpoint::new(ip, port))),
                    NetDomain::Ipv6 => {
                        if v6only {
                            return Err(match op {
                                UdpAddrOp::Connect => Errno::AddrFamilySupport,
                                UdpAddrOp::SendTo => Errno::NetUnreach,
                            });
                        }
                        Ok(Some(NetworkEndpoint::new(ip, port)))
                    }
                }
            }
            value if value == AF_INET6 as u16 => {
                if len < 24 {
                    return Err(Errno::Inval);
                }
                if domain == NetDomain::Ipv4 {
                    return Err(Errno::AddrFamilySupport);
                }
                let port = u16::from_be_bytes([raw[2], raw[3]]);
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&raw[8..24]);
                Ok(Some(NetworkEndpoint::new(NetIp::V6(octets), port)))
            }
            _ => Err(Errno::AddrFamilySupport),
        }
    }

    fn validate_udp_destination(
        &self,
        domain: NetDomain,
        v6only: bool,
        endpoint: NetworkEndpoint,
    ) -> Result<NetworkEndpoint, Errno> {
        let endpoint = endpoint.canonical();
        if domain == NetDomain::Ipv6 && v6only && matches!(endpoint.ip, NetIp::V4(_)) {
            return Err(Errno::NetUnreach);
        }
        if domain == NetDomain::Ipv4 && matches!(endpoint.ip, NetIp::V6(_)) {
            return Err(Errno::AddrFamilySupport);
        }
        endpoint.validate_remote().map_err(address_error_errno)?;
        if !self.network_policy.allows(endpoint, NetworkProtocol::Udp) {
            return Err(Errno::Acces);
        }
        Ok(endpoint)
    }

    pub(crate) fn net_udp_connect(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut dinoe_mem::GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let socket = self.net_udp_socket(id)?;
        let addr = args[1];
        let len = Self::udp_sockaddr_len(args[2])?;
        if addr == 0 {
            return Err(if len == 0 { Errno::Inval } else { Errno::Fault });
        }
        let parsed = Self::parse_udp_sockaddr(
            mem,
            addr,
            len,
            socket.domain,
            socket.v6only,
            UdpAddrOp::Connect,
        )?;
        let Some(parsed) = parsed else {
            // AF_UNSPEC disconnect: clear peer/flags but keep any host binding.
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.peer = None;
                socket.read_shutdown = false;
                socket.write_shutdown = false;
            }
            return Ok(SyscallReply::Value(0));
        };
        let endpoint = self.validate_udp_destination(socket.domain, socket.v6only, parsed)?;
        self.net_udp_ensure_open(id)?;
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.peer = Some(endpoint);
        }
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn net_udp_shutdown(&mut self, id: u64, how: u32) -> Result<SyscallReply, Errno> {
        let socket = self.net_udp_socket(id)?;
        if socket.peer.is_none() {
            return Err(Errno::NotConn);
        }
        let Some(socket) = self.net_sockets.get_mut(&id) else {
            return Err(Errno::BadF);
        };
        if how == SHUT_RD || how == SHUT_RDWR {
            socket.read_shutdown = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            socket.write_shutdown = true;
        }
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn net_udp_poll_revents(&self, socket: &NetSocket, events: i16) -> i16 {
        let want_in = events & POLLIN != 0;
        let want_out = events & POLLOUT != 0;
        let want_rdhup = events & POLLRDHUP != 0;
        let mut out = 0i16;
        if want_out {
            out |= POLLOUT;
        }
        if want_in && (!socket.udp_recv_queue.is_empty() || socket.read_shutdown) {
            out |= POLLIN;
        }
        if want_rdhup && socket.read_shutdown {
            out |= POLLRDHUP;
        }
        if socket.read_shutdown && socket.write_shutdown {
            out |= POLLHUP;
        }
        if socket.udp_error.is_some() {
            out |= POLLERR;
        }
        out
    }

    fn read_udp_bool(
        mem: &dinoe_mem::GuestMemory,
        value_ptr: u64,
        optlen: usize,
    ) -> Result<bool, Errno> {
        if optlen < 4 {
            return Err(Errno::Inval);
        }
        if value_ptr == 0 {
            return Err(Errno::Fault);
        }
        let raw = mem.read(value_ptr, 4).map_err(|_| Errno::Fault)?;
        Ok(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0)
    }

    pub(crate) fn net_udp_setsockopt(
        &mut self,
        id: u64,
        level: u32,
        option: u32,
        value_ptr: u64,
        optlen: usize,
        mem: &dinoe_mem::GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let socket = self.net_udp_socket(id)?;
        match level {
            SOL_SOCKET => match option {
                SO_REUSEADDR => {
                    let value = Self::read_udp_bool(mem, value_ptr, optlen)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        socket.reuseaddr = value;
                    }
                }
                SO_BROADCAST => {
                    let value = Self::read_udp_bool(mem, value_ptr, optlen)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        socket.broadcast = value;
                    }
                }
                SO_KEEPALIVE => {
                    let value = Self::read_udp_bool(mem, value_ptr, optlen)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        socket.keepalive = value;
                    }
                }
                SO_SNDBUF | SO_RCVBUF => {
                    if optlen < 4 {
                        return Err(Errno::Inval);
                    }
                    if value_ptr == 0 {
                        return Err(Errno::Fault);
                    }
                    let _ = mem.read(value_ptr, 4).map_err(|_| Errno::Fault)?;
                }
                SO_RCVTIMEO | SO_SNDTIMEO => {
                    if optlen < 16 {
                        return Err(Errno::Inval);
                    }
                    if value_ptr == 0 {
                        return Err(Errno::Fault);
                    }
                    let raw = mem.read(value_ptr, 16).map_err(|_| Errno::Fault)?;
                    let ns = parse_timeval_ns(&raw)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        if option == SO_RCVTIMEO {
                            socket.recv_timeout_ns = ns;
                        } else {
                            socket.send_timeout_ns = ns;
                        }
                    }
                }
                _ => return Err(Errno::NoProtoOpt),
            },
            IPPROTO_TCP | IPPROTO_UDP => return Err(Errno::NoProtoOpt),
            IPPROTO_IPV6 => {
                if socket.domain != NetDomain::Ipv6 {
                    return Err(Errno::NoProtoOpt);
                }
                match option {
                    IPV6_V6ONLY => {
                        let value = Self::read_udp_bool(mem, value_ptr, optlen)?;
                        if socket.host_attached
                            || socket.open_request.is_some()
                            || socket.local.is_some()
                            || socket.peer.is_some()
                        {
                            return Err(Errno::Inval);
                        }
                        if let Some(socket) = self.net_sockets.get_mut(&id) {
                            socket.v6only = value;
                        }
                    }
                    _ => return Err(Errno::NoProtoOpt),
                }
            }
            _ => return Err(Errno::NotSup),
        }
        Ok(SyscallReply::Value(0))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn net_udp_getsockopt(
        &mut self,
        id: u64,
        level: u32,
        option: u32,
        value_ptr: u64,
        len_ptr: u64,
        user_len: usize,
        mem: &mut dinoe_mem::GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let socket = self.net_udp_socket(id)?;
        let value: Vec<u8> = match level {
            SOL_SOCKET => match option {
                SO_TYPE => (dinoe_abi::socket::SOCK_DGRAM as i32)
                    .to_le_bytes()
                    .to_vec(),
                SO_DOMAIN => (socket.domain.code() as i32).to_le_bytes().to_vec(),
                SO_PROTOCOL => (IPPROTO_UDP as i32).to_le_bytes().to_vec(),
                SO_ACCEPTCONN => 0i32.to_le_bytes().to_vec(),
                SO_SNDBUF | SO_RCVBUF => (NET_STREAM_BUFFER_BYTES as i32).to_le_bytes().to_vec(),
                SO_REUSEADDR => i32::from(socket.reuseaddr).to_le_bytes().to_vec(),
                SO_BROADCAST => i32::from(socket.broadcast).to_le_bytes().to_vec(),
                SO_KEEPALIVE => i32::from(socket.keepalive).to_le_bytes().to_vec(),
                SO_RCVTIMEO => encode_timeval_ns(socket.recv_timeout_ns).to_vec(),
                SO_SNDTIMEO => encode_timeval_ns(socket.send_timeout_ns).to_vec(),
                SO_ERROR => {
                    let error = self.net_udp_take_error(id);
                    error
                        .map_or(0, |err| err.errno() as i32)
                        .to_le_bytes()
                        .to_vec()
                }
                _ => return Err(Errno::NoProtoOpt),
            },
            IPPROTO_TCP | IPPROTO_UDP => return Err(Errno::NoProtoOpt),
            IPPROTO_IPV6 => {
                if socket.domain != NetDomain::Ipv6 {
                    return Err(Errno::NotSup);
                }
                match option {
                    IPV6_V6ONLY => i32::from(socket.v6only).to_le_bytes().to_vec(),
                    _ => return Err(Errno::NoProtoOpt),
                }
            }
            _ => return Err(Errno::NotSup),
        };
        let take = user_len.min(value.len());
        if take > 0 {
            if value_ptr == 0 {
                return Err(Errno::Fault);
            }
            mem.write(value_ptr, &value[..take])
                .map_err(|_| Errno::Fault)?;
        }
        write_u32_mem(mem, len_ptr, take as u32)?;
        Ok(SyscallReply::Value(0))
    }

    fn net_udp_queue_has_room(socket: &NetSocket, len: usize) -> bool {
        socket.udp_send_queue.len() < NET_UDP_QUEUE_PACKETS
            && socket.udp_send_bytes().saturating_add(len) <= NET_UDP_QUEUE_BYTES
    }

    fn net_udp_enqueue_datagram(
        &mut self,
        id: u64,
        endpoint: NetworkEndpoint,
        data: Vec<u8>,
    ) -> Result<(), Errno> {
        self.net_udp_ensure_open(id)?;
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket
                .udp_send_queue
                .push_back(UdpOutbound { endpoint, data });
        }
        self.net_udp_maybe_enqueue_send(id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn net_udp_send_io(
        &mut self,
        id: u64,
        buf: u64,
        count: u64,
        flags: u32,
        dest_ptr: u64,
        dest_len: u64,
        mem: &mut dinoe_mem::GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if flags & MSG_OOB != 0 {
            return Err(Errno::NotSup);
        }
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_udp_socket(id)?;
        let nonblock = socket.nonblock || flags & MSG_DONTWAIT != 0;
        let no_signal = flags & MSG_NOSIGNAL != 0;
        if socket.write_shutdown {
            return Err(self.net_epipe(no_signal));
        }
        if let Some(error) = self.net_udp_take_error(id) {
            return Err(error.errno());
        }
        let destination = if dest_ptr == 0 {
            let peer = socket.peer.ok_or(Errno::DestAddrReq)?;
            self.validate_udp_destination(socket.domain, socket.v6only, peer)?
        } else {
            let len = Self::udp_sockaddr_len(dest_len)?;
            let parsed = Self::parse_udp_sockaddr(
                mem,
                dest_ptr,
                len,
                socket.domain,
                socket.v6only,
                UdpAddrOp::SendTo,
            )?
            .ok_or(Errno::AddrFamilySupport)?;
            self.validate_udp_destination(socket.domain, socket.v6only, parsed)?
        };
        let max_payload = destination.max_datagram_payload();
        if count > max_payload as u64 {
            return Err(Errno::MsgSize);
        }
        if timed_out {
            return Err(Errno::Again);
        }
        let want = count as usize;
        if !Self::net_udp_queue_has_room(&socket, want) {
            if nonblock {
                return Err(Errno::Again);
            }
            let deadline = self.net_deadline(socket.send_timeout_ns);
            return Ok(IoOutcome::Blocked(BlockReason::NetWrite {
                sock: id,
                needed: want,
                deadline,
            }));
        }
        let data = if want == 0 {
            Vec::new()
        } else {
            if buf == 0 {
                return Err(Errno::Fault);
            }
            mem.read(buf, want).map_err(|_| Errno::Fault)?
        };
        self.net_udp_enqueue_datagram(id, destination, data)?;
        Ok(IoOutcome::Done(want as u64))
    }

    fn read_udp_iovec_entries(
        mem: &dinoe_mem::GuestMemory,
        iov: u64,
        count: usize,
    ) -> Result<Vec<(u64, u64)>, Errno> {
        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            entries.push(read_iovec_entry(mem, iov, index)?);
        }
        Ok(entries)
    }

    pub(crate) fn net_udp_writev_io(
        &mut self,
        id: u64,
        iov: u64,
        count: usize,
        mem: &mut dinoe_mem::GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_udp_socket(id)?;
        // Linux imports/copies the iovec descriptor array before socket state
        // or destination checks, so bad iovec memory wins with EFAULT.
        let entries = Self::read_udp_iovec_entries(mem, iov, count)?;
        if socket.write_shutdown {
            return Err(self.net_epipe(false));
        }
        if let Some(error) = self.net_udp_take_error(id) {
            return Err(error.errno());
        }
        let peer = socket.peer.ok_or(Errno::DestAddrReq)?;
        let destination = self.validate_udp_destination(socket.domain, socket.v6only, peer)?;
        let max_payload = destination.max_datagram_payload();
        let mut total = 0usize;
        for &(_, len) in &entries {
            let len = usize::try_from(len).map_err(|_| Errno::MsgSize)?;
            total = total.checked_add(len).ok_or(Errno::MsgSize)?;
        }
        if total > max_payload {
            return Err(Errno::MsgSize);
        }
        if total == 0 {
            return Ok(IoOutcome::Done(0));
        }
        if timed_out {
            return Err(Errno::Again);
        }
        let want = total;
        if !Self::net_udp_queue_has_room(&socket, want) {
            if socket.nonblock {
                return Err(Errno::Again);
            }
            let deadline = self.net_deadline(socket.send_timeout_ns);
            return Ok(IoOutcome::Blocked(BlockReason::NetWrite {
                sock: id,
                needed: want,
                deadline,
            }));
        }
        let mut data = Vec::with_capacity(want);
        for &(base, len) in &entries {
            let len = usize::try_from(len).map_err(|_| Errno::Inval)?;
            if len == 0 {
                continue;
            }
            if base == 0 {
                return Err(Errno::Fault);
            }
            let chunk = mem.read(base, len).map_err(|_| Errno::Fault)?;
            data.extend_from_slice(&chunk);
        }
        if data.len() != want {
            return Err(Errno::Fault);
        }
        self.net_udp_enqueue_datagram(id, destination, data)?;
        Ok(IoOutcome::Done(total as u64))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn net_udp_recv_io(
        &mut self,
        id: u64,
        buf: u64,
        count: u64,
        flags: u32,
        src_ptr: u64,
        src_len_ptr: u64,
        mem: &mut dinoe_mem::GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if flags & MSG_ERRQUEUE != 0 {
            return Err(Errno::Again);
        }
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_udp_socket(id)?;
        let nonblock = socket.nonblock || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        if let Some(error) = self.net_udp_take_error(id) {
            return Err(error.errno());
        }
        if let Some(datagram) = socket.udp_recv_queue.front().cloned() {
            if !peek {
                if let Some(socket) = self.net_sockets.get_mut(&id) {
                    socket.udp_recv_queue.pop_front();
                }
            }
            let datalen = datagram.data.len();
            let want = usize::try_from(count).unwrap_or(usize::MAX);
            let take = want.min(datalen);
            let result = (|| -> Result<u64, Errno> {
                if take > 0 {
                    if buf == 0 {
                        return Err(Errno::Fault);
                    }
                    mem.write(buf, &datagram.data[..take])
                        .map_err(|_| Errno::Fault)?;
                }
                if src_ptr != 0 {
                    Self::write_net_sockaddr_user(
                        mem,
                        src_ptr,
                        src_len_ptr,
                        socket.domain,
                        datagram.source,
                    )?;
                }
                Ok(if flags & MSG_TRUNC != 0 {
                    datalen as u64
                } else {
                    take as u64
                })
            })();
            if !peek {
                self.net_enqueue_due_requests();
            }
            return result.map(IoOutcome::Done);
        }
        if socket.read_shutdown {
            Self::net_write_peer_name(mem, src_ptr, src_len_ptr)?;
            return Ok(IoOutcome::Done(0));
        }
        if timed_out {
            return Err(Errno::Again);
        }
        self.net_udp_maybe_enqueue_recv(id);
        if nonblock {
            return Err(Errno::Again);
        }
        let deadline = self.net_deadline(socket.recv_timeout_ns);
        Ok(IoOutcome::Blocked(BlockReason::NetRead {
            sock: id,
            needed: 1,
            deadline,
        }))
    }

    pub(crate) fn net_udp_readv_io(
        &mut self,
        id: u64,
        iov: u64,
        count: usize,
        mem: &mut dinoe_mem::GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_udp_socket(id)?;
        // Copy/validate the iovec descriptor array before consuming a queued
        // datagram or deciding readiness, matching Linux import_iovec.
        let entries = Self::read_udp_iovec_entries(mem, iov, count)?;
        if let Some(error) = self.net_udp_take_error(id) {
            return Err(error.errno());
        }
        if let Some(datagram) = socket.udp_recv_queue.front().cloned() {
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.udp_recv_queue.pop_front();
            }
            let result = (|| -> Result<u64, Errno> {
                let mut remaining = datagram.data.as_slice();
                let mut written = 0usize;
                for &(base, len) in &entries {
                    if remaining.is_empty() {
                        break;
                    }
                    let len = usize::try_from(len).map_err(|_| Errno::Inval)?;
                    if len == 0 {
                        continue;
                    }
                    let take = len.min(remaining.len());
                    if base == 0 {
                        return Err(Errno::Fault);
                    }
                    mem.write(base, &remaining[..take])
                        .map_err(|_| Errno::Fault)?;
                    remaining = &remaining[take..];
                    written += take;
                }
                Ok(written as u64)
            })();
            self.net_enqueue_due_requests();
            return result.map(IoOutcome::Done);
        }
        if socket.peer.is_some() && socket.read_shutdown {
            return Ok(IoOutcome::Done(0));
        }
        if timed_out {
            return Err(Errno::Again);
        }
        self.net_udp_maybe_enqueue_recv(id);
        if socket.nonblock {
            return Err(Errno::Again);
        }
        let deadline = self.net_deadline(socket.recv_timeout_ns);
        Ok(IoOutcome::Blocked(BlockReason::NetRead {
            sock: id,
            needed: 1,
            deadline,
        }))
    }

    pub(crate) fn net_udp_complete_request(
        &mut self,
        request_id: u64,
        request: &NetworkRequest,
        completion: NetworkCompletion,
    ) -> Result<bool, String> {
        // Validate request/completion pair before mutating.
        match (request, &completion) {
            (NetworkRequest::UdpOpen { family, .. }, NetworkCompletion::UdpOpen { result, .. }) => {
                if let Ok(local) = result {
                    if *local != local.canonical() {
                        return Err("udp open local endpoint is not canonical".to_string());
                    }
                    local
                        .validate_udp_local()
                        .map_err(|err| format!("invalid udp local endpoint: {err}"))?;
                    let family_ok = match family {
                        NetDomain::Ipv4 => matches!(local.ip, NetIp::V4(_)),
                        NetDomain::Ipv6 => matches!(local.ip, NetIp::V6(_)),
                    };
                    if !family_ok {
                        return Err("udp open local family mismatch".to_string());
                    }
                }
            }
            (NetworkRequest::UdpSend { .. }, NetworkCompletion::UdpSend { .. }) => {}
            (
                NetworkRequest::UdpRecv {
                    socket_id, max_len, ..
                },
                NetworkCompletion::UdpRecv { result, .. },
            ) => {
                if let Ok(datagram) = result {
                    if datagram.source != datagram.source.canonical() {
                        return Err("udp recv source endpoint is not canonical".to_string());
                    }
                    datagram
                        .source
                        .validate_remote()
                        .map_err(|err| format!("invalid udp source endpoint: {err}"))?;
                    let Some(socket) = self.net_sockets.get(socket_id) else {
                        return Err("udp recv request lacks matching socket".to_string());
                    };
                    if !udp_endpoint_fits_family(socket, datagram.source) {
                        return Err("udp recv source family mismatches socket".to_string());
                    }
                    if datagram.data.len() > *max_len as usize
                        || datagram.data.len() > NET_MAX_MESSAGE_BYTES
                        || datagram.data.len() > datagram.source.max_datagram_payload()
                    {
                        return Err("udp recv datagram exceeds request bound".to_string());
                    }
                }
            }
            (NetworkRequest::UdpClose { .. }, NetworkCompletion::Close { .. }) => {}
            _ => {
                return Err(format!(
                    "completion does not match pending network request {request_id}"
                ));
            }
        }
        self.net_requests.remove(&request_id);
        match (request, completion) {
            (
                NetworkRequest::UdpOpen { socket_id, .. },
                NetworkCompletion::UdpOpen { result, .. },
            ) => {
                if let Some(socket) = self.net_sockets.get_mut(socket_id)
                    && socket.open_request == Some(request_id)
                {
                    socket.open_request = None;
                    match result {
                        Ok(local) => {
                            socket.local = Some(local);
                            socket.host_attached = true;
                        }
                        Err(error) => {
                            socket.host_attached = false;
                            socket.local = None;
                            socket.udp_error = Some(error);
                            socket.udp_send_queue.clear();
                        }
                    }
                }
                self.net_enqueue_due_requests();
                Ok(true)
            }
            (
                NetworkRequest::UdpSend { socket_id, .. },
                NetworkCompletion::UdpSend { result, .. },
            ) => {
                if let Some(socket) = self.net_sockets.get_mut(socket_id)
                    && socket.send_request == Some(request_id)
                {
                    socket.send_request = None;
                    socket.udp_send_queue.pop_front();
                    if let Err(error) = result {
                        socket.udp_error = Some(error);
                    }
                }
                self.net_enqueue_due_requests();
                Ok(true)
            }
            (
                NetworkRequest::UdpRecv { socket_id, .. },
                NetworkCompletion::UdpRecv { result, .. },
            ) => {
                let mut rescan = true;
                if let Some(socket) = self.net_sockets.get_mut(socket_id)
                    && socket.recv_request == Some(request_id)
                {
                    socket.recv_request = None;
                    match result {
                        Ok(datagram) => {
                            let peer_ok = socket.peer.is_none_or(|peer| peer == datagram.source);
                            let policy_ok = self
                                .network_policy
                                .allows(datagram.source, NetworkProtocol::Udp);
                            let room = socket.udp_recv_queue.len() < NET_UDP_QUEUE_PACKETS
                                && socket.udp_recv_bytes().saturating_add(datagram.data.len())
                                    <= NET_UDP_QUEUE_BYTES;
                            if peer_ok && policy_ok && room {
                                socket.udp_recv_queue.push_back(datagram);
                            }
                        }
                        Err(error) => {
                            socket.udp_error = Some(error);
                            rescan = false;
                        }
                    }
                }
                if rescan {
                    self.net_enqueue_due_requests();
                }
                Ok(true)
            }
            (NetworkRequest::UdpClose { .. }, NetworkCompletion::Close { .. }) => {
                self.net_enqueue_due_requests();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(crate) fn net_udp_validate_socket(
        &self,
        id: u64,
        socket: &NetSocket,
        expected_refs: u32,
    ) -> Result<(), String> {
        if socket.kind != NetSocketKind::Datagram {
            return Err(format!("network socket {id} is not a datagram socket"));
        }
        if !matches!(socket.state, NetState::Datagram) {
            return Err(format!("datagram socket {id} has non-datagram state"));
        }
        if socket.refs == 0 {
            return Err(format!("network socket {id} has no live references"));
        }
        if socket.refs != expected_refs {
            return Err(format!(
                "network socket {id} reference count {} does not match descriptors/waits {expected_refs}",
                socket.refs
            ));
        }
        if !socket.send_buf.is_empty()
            || !socket.recv_buf.is_empty()
            || socket.shutdown_request.is_some()
            || socket.write_shutdown_sent
            || socket.peer_closed
            || socket.reset.is_some()
            || socket.write_error.is_some()
            || socket.hup
            || socket.nodelay
        {
            return Err(format!("datagram socket {id} has retained stream state"));
        }
        if socket.domain == NetDomain::Ipv4 && socket.v6only {
            return Err(format!("IPv4 network socket {id} has IPV6_V6ONLY set"));
        }
        if socket.open_request.is_some() && !socket.host_attached {
            return Err(format!(
                "datagram socket {id} has open request without host attachment"
            ));
        }
        if socket.host_attached {
            if socket.open_request.is_none() && socket.local.is_none() {
                return Err(format!(
                    "datagram socket {id} lacks local endpoint after open"
                ));
            }
            if socket.open_request.is_some() && socket.local.is_some() {
                return Err(format!(
                    "datagram socket {id} has local endpoint while open pending"
                ));
            }
        } else {
            if socket.local.is_some() || socket.open_request.is_some() {
                return Err(format!(
                    "unattached datagram socket {id} has retained host binding"
                ));
            }
            if !socket.udp_send_queue.is_empty()
                || !socket.udp_recv_queue.is_empty()
                || socket.send_request.is_some()
                || socket.recv_request.is_some()
            {
                return Err(format!(
                    "unattached datagram socket {id} has queued or in-flight state"
                ));
            }
        }
        if socket.open_request.is_some()
            && (socket.send_request.is_some()
                || socket.recv_request.is_some()
                || !socket.udp_recv_queue.is_empty())
        {
            return Err(format!(
                "datagram socket {id} has operation state while open pending"
            ));
        }
        if (socket.send_request.is_some() || socket.recv_request.is_some())
            && (!socket.host_attached || socket.open_request.is_some())
        {
            return Err(format!(
                "datagram socket {id} has in-flight request without completed open"
            ));
        }
        if let Some(local) = socket.local {
            if local != local.canonical() {
                return Err(format!(
                    "network socket {id} local endpoint is not canonical"
                ));
            }
            local
                .validate_udp_local()
                .map_err(|err| format!("network socket {id} local endpoint invalid: {err}"))?;
            let family_ok = match socket.domain {
                NetDomain::Ipv4 => matches!(local.ip, NetIp::V4(_)),
                NetDomain::Ipv6 => matches!(local.ip, NetIp::V6(_)),
            };
            if !family_ok {
                return Err(format!(
                    "datagram socket {id} local endpoint family mismatch"
                ));
            }
        }
        if let Some(peer) = socket.peer {
            if peer != peer.canonical() {
                return Err(format!(
                    "network socket {id} peer endpoint is not canonical"
                ));
            }
            peer.validate_remote()
                .map_err(|err| format!("network socket {id} peer endpoint invalid: {err}"))?;
            if !self.network_policy.allows(peer, NetworkProtocol::Udp) {
                return Err(format!(
                    "datagram socket {id} peer endpoint is not UDP-allowed"
                ));
            }
            if !udp_endpoint_fits_family(socket, peer) {
                return Err(format!(
                    "datagram socket {id} peer endpoint family mismatch"
                ));
            }
        }
        if (socket.read_shutdown || socket.write_shutdown) && socket.peer.is_none() {
            return Err(format!(
                "datagram socket {id} has shutdown flags without a peer"
            ));
        }
        if socket.udp_send_queue.len() > NET_UDP_QUEUE_PACKETS
            || socket.udp_send_bytes() > NET_UDP_QUEUE_BYTES
        {
            return Err(format!("datagram socket {id} send queue exceeds bounds"));
        }
        for datagram in &socket.udp_send_queue {
            if datagram.endpoint != datagram.endpoint.canonical()
                || !udp_endpoint_fits_family(socket, datagram.endpoint)
                || datagram.endpoint.validate_remote().is_err()
                || !self
                    .network_policy
                    .allows(datagram.endpoint, NetworkProtocol::Udp)
                || datagram.data.len() > datagram.endpoint.max_datagram_payload()
                || datagram.data.len() > NET_MAX_MESSAGE_BYTES
            {
                return Err(format!(
                    "datagram socket {id} has invalid queued outbound datagram"
                ));
            }
        }
        if socket.udp_recv_queue.len() > NET_UDP_QUEUE_PACKETS
            || socket.udp_recv_bytes() > NET_UDP_QUEUE_BYTES
        {
            return Err(format!("datagram socket {id} receive queue exceeds bounds"));
        }
        for datagram in &socket.udp_recv_queue {
            if datagram.source != datagram.source.canonical()
                || !udp_endpoint_fits_family(socket, datagram.source)
                || datagram.source.validate_remote().is_err()
                || !self
                    .network_policy
                    .allows(datagram.source, NetworkProtocol::Udp)
                || datagram.data.len() > datagram.source.max_datagram_payload()
                || datagram.data.len() > NET_MAX_MESSAGE_BYTES
            {
                return Err(format!(
                    "datagram socket {id} has invalid queued inbound datagram"
                ));
            }
        }
        if let Some(request_id) = socket.open_request {
            let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                matches!(
                    request,
                    NetworkRequest::UdpOpen {
                        request_id: rid,
                        socket_id,
                        family,
                        v6only,
                    } if *rid == request_id
                        && *socket_id == id
                        && *family == socket.domain
                        && *v6only == socket.v6only
                )
            });
            if !valid {
                return Err(format!(
                    "datagram socket {id} has invalid in-flight open request"
                ));
            }
        }
        if let Some(request_id) = socket.send_request {
            let front = socket.udp_send_queue.front();
            let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                matches!(
                    request,
                    NetworkRequest::UdpSend {
                        request_id: rid,
                        socket_id,
                        endpoint,
                        data,
                    } if *rid == request_id
                        && *socket_id == id
                        && front.is_some_and(|d| d.endpoint == *endpoint && d.data == *data)
                )
            });
            if !valid {
                return Err(format!(
                    "datagram socket {id} has invalid in-flight send request"
                ));
            }
        }
        if let Some(request_id) = socket.recv_request {
            let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                matches!(
                    request,
                    NetworkRequest::UdpRecv {
                        request_id: rid,
                        socket_id,
                        max_len,
                    } if *rid == request_id
                        && *socket_id == id
                        && *max_len > 0
                        && *max_len as usize <= NET_MAX_MESSAGE_BYTES
                )
            });
            if !valid {
                return Err(format!(
                    "datagram socket {id} has invalid in-flight recv request"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn net_udp_validate_request(
        &self,
        request_id: u64,
        request: &NetworkRequest,
    ) -> Result<(), String> {
        match request {
            NetworkRequest::UdpOpen {
                socket_id,
                family,
                v6only,
                ..
            } => {
                let Some(socket) = self.net_sockets.get(socket_id) else {
                    return Err(format!(
                        "UDP open request {request_id} lacks matching socket"
                    ));
                };
                if socket.kind != NetSocketKind::Datagram
                    || !socket.host_attached
                    || socket.local.is_some()
                    || socket.open_request != Some(request_id)
                    || socket.domain != *family
                    || socket.v6only != *v6only
                {
                    return Err(format!(
                        "UDP open request {request_id} lacks matching socket state"
                    ));
                }
            }
            NetworkRequest::UdpSend {
                socket_id,
                endpoint,
                data,
                ..
            } => {
                if *endpoint != endpoint.canonical()
                    || endpoint.validate_remote().is_err()
                    || !self.network_policy.allows(*endpoint, NetworkProtocol::Udp)
                {
                    return Err(format!(
                        "UDP send request {request_id} has invalid endpoint"
                    ));
                }
                let Some(socket) = self.net_sockets.get(socket_id) else {
                    return Err(format!(
                        "UDP send request {request_id} lacks matching socket"
                    ));
                };
                if socket.kind != NetSocketKind::Datagram
                    || !socket.host_attached
                    || socket.open_request.is_some()
                    || socket.local.is_none()
                    || socket.send_request != Some(request_id)
                    || !udp_endpoint_fits_family(socket, *endpoint)
                    || socket
                        .udp_send_queue
                        .front()
                        .is_none_or(|front| front.endpoint != *endpoint || front.data != *data)
                {
                    return Err(format!(
                        "UDP send request {request_id} lacks matching socket state"
                    ));
                }
                if data.len() > endpoint.max_datagram_payload() {
                    return Err(format!(
                        "UDP send request {request_id} payload exceeds limit"
                    ));
                }
            }
            NetworkRequest::UdpRecv {
                socket_id, max_len, ..
            } => {
                if *max_len == 0 || *max_len as usize > NET_MAX_MESSAGE_BYTES {
                    return Err(format!("UDP recv request {request_id} has invalid max_len"));
                }
                let Some(socket) = self.net_sockets.get(socket_id) else {
                    return Err(format!(
                        "UDP recv request {request_id} lacks matching socket"
                    ));
                };
                if socket.kind != NetSocketKind::Datagram
                    || !socket.host_attached
                    || socket.open_request.is_some()
                    || socket.local.is_none()
                    || socket.recv_request != Some(request_id)
                {
                    return Err(format!(
                        "UDP recv request {request_id} lacks matching socket state"
                    ));
                }
            }
            NetworkRequest::UdpClose { socket_id, .. } => {
                if self.net_sockets.contains_key(socket_id) {
                    return Err(format!(
                        "UDP close request {request_id} still references live socket {socket_id}"
                    ));
                }
            }
            _ => return Err(format!("request {request_id} is not a UDP request")),
        }
        Ok(())
    }
}
