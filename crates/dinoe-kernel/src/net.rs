//! Host-mediated TCP client address, policy and protocol types.
//!
//! The kernel never performs host network I/O. It validates literal endpoints
//! against an explicit default-deny [`NetworkPolicy`], maintains deterministic
//! socket state and exports [`NetworkRequest`] values for a host transport to
//! execute. Results come back as [`NetworkCompletion`] values. See
//! `docs/superpowers/specs/2026-12-23-dinoe-design.md` §21.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use dinoe_abi::errno::Errno;
use dinoe_abi::socket::{
    AF_INET, AF_INET6, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP, IPV6_V6ONLY, MSG_DONTWAIT,
    MSG_NOSIGNAL, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, SHUT_RD, SHUT_RDWR, SHUT_WR,
    SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_PROTOCOL, SO_RCVBUF, SO_RCVTIMEO,
    SO_REUSEADDR, SO_SNDBUF, SO_SNDTIMEO, SO_TYPE, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM,
    SOL_SOCKET, TCP_NODELAY,
};
use dinoe_mem::GuestMemory;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process::{BlockReason, SIGPIPE};
use crate::socket::{iovec_total, read_iovec_entry};
use crate::sys::IoOutcome;
use crate::sys_poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP};
use crate::{FdEntry, Kernel, MAX_IO_CHUNK, SyscallReply};

/// Fixed per-direction TCP kernel buffer bound (send and receive).
pub const NET_STREAM_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum number of explicit policy rules.
pub const NET_MAX_POLICY_ENTRIES: usize = 64;
/// Maximum number of pending host requests in one encoded batch.
pub const NET_MAX_PENDING_REQUESTS: usize = 4096;
/// Maximum clamped TCP listener backlog (`SO_REUSEADDR`-free deterministic cap).
pub const NET_LISTEN_MAX_BACKLOG: u16 = 127;
/// Slots reserved per live host-attached socket: standing Recv, pending
/// Send/ShutdownWrite, and the eventual Close tombstone.
const NET_HOST_SOCKET_RESERVED_REQUESTS: usize = 3;
/// Maximum single `NetworkRequest` payload (Send/Recv).
pub const NET_MAX_MESSAGE_BYTES: usize = NET_STREAM_BUFFER_BYTES;
/// Maximum UDP payload for IPv4 destinations (65535 - 20 IP - 8 UDP).
pub const NET_UDP_MAX_PAYLOAD_V4: usize = 65_507;
/// Maximum UDP payload for IPv6 destinations (65535 - 8 UDP; jumbograms absent).
pub const NET_UDP_MAX_PAYLOAD_V6: usize = 65_527;
/// Maximum queued UDP datagrams per direction and socket.
pub const NET_UDP_QUEUE_PACKETS: usize = 32;
/// Maximum cumulative UDP payload bytes queued per direction and socket.
pub const NET_UDP_QUEUE_BYTES: usize = NET_STREAM_BUFFER_BYTES;
/// Maximum distinct learned reply peers retained per inbound-bound UDP socket.
pub const NET_UDP_MAX_LEARNED_PEERS: usize = 64;
/// Size of the lowest-level read/write timeout value (`struct timeval`).
pub const NET_TIMEOUT_BYTES: usize = dinoe_abi::socket::INET_TIMEOUT_TIMEVAL_LEN;

/// Canonical literal IP address used in network state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NetIp {
    /// IPv4 address bytes in network order.
    V4([u8; 4]),
    /// IPv6 address bytes in network order.
    V6([u8; 16]),
}

impl NetIp {
    /// Convert from [`std::net::IpAddr`].
    #[must_use]
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => Self::V6(v6.octets()),
        }
    }

    /// Convert into [`std::net::IpAddr`].
    #[must_use]
    pub fn to_ip(self) -> IpAddr {
        match self {
            Self::V4(octets) => {
                IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
            }
            Self::V6(octets) => IpAddr::V6(Ipv6Addr::from(octets)),
        }
    }

    /// IPv4 octets if this is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
    #[must_use]
    pub const fn ipv4_mapped(self) -> Option<[u8; 4]> {
        let Self::V6(octets) = self else {
            return None;
        };
        let mut index = 0;
        while index < 10 {
            if octets[index] != 0 {
                return None;
            }
            index += 1;
        }
        if octets[10] != 0xff || octets[11] != 0xff {
            return None;
        }
        Some([octets[12], octets[13], octets[14], octets[15]])
    }

    /// Canonicalize IPv4-mapped IPv6 addresses to IPv4.
    #[must_use]
    pub const fn to_canonical(self) -> Self {
        match self.ipv4_mapped() {
            Some(octets) => Self::V4(octets),
            None => self,
        }
    }

    /// True for `0.0.0.0` or `::`.
    #[must_use]
    pub const fn is_unspecified(self) -> bool {
        match self {
            Self::V4(o) => o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] == 0,
            Self::V6(o) => {
                let mut index = 0;
                while index < 16 {
                    if o[index] != 0 {
                        return false;
                    }
                    index += 1;
                }
                true
            }
        }
    }

    /// True for IPv4 multicast (`224.0.0.0/4`) or IPv6 multicast (`ff00::/8`).
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        match self {
            Self::V4(o) => (o[0] & 0xf0) == 0xe0,
            Self::V6(o) => o[0] == 0xff,
        }
    }

    /// True for IPv4 limited broadcast (`255.255.255.255`).
    #[must_use]
    pub const fn is_broadcast(self) -> bool {
        match self {
            Self::V4(o) => o[0] == 255 && o[1] == 255 && o[2] == 255 && o[3] == 255,
            Self::V6(_) => false,
        }
    }

    /// True for IPv6 link-local (`fe80::/10`). IPv4 link-local addresses are
    /// left to explicit allow rules because they are routable on a LAN.
    #[must_use]
    pub const fn is_ipv6_link_local(self) -> bool {
        match self {
            Self::V4(_) => false,
            Self::V6(o) => o[0] == 0xfe && (o[1] & 0xc0) == 0x80,
        }
    }
}

/// Canonical network endpoint (literal IP plus port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    /// Literal IP address.
    pub ip: NetIp,
    /// Port in host (non-network) order.
    pub port: u16,
}

impl NetworkEndpoint {
    /// Construct an endpoint from an IP and port.
    #[must_use]
    pub const fn new(ip: NetIp, port: u16) -> Self {
        Self { ip, port }
    }

    /// Construct a canonical endpoint from [`std::net::IpAddr`].
    #[must_use]
    pub const fn from_ip(ip: IpAddr, port: u16) -> Self {
        Self {
            ip: NetIp::from_ip(ip).to_canonical(),
            port,
        }
    }

    /// Return the canonical form (IPv4-mapped IPv6 canonicalizes to IPv4).
    #[must_use]
    pub const fn canonical(self) -> Self {
        Self {
            ip: self.ip.to_canonical(),
            port: self.port,
        }
    }

    /// Convert to [`std::net::SocketAddr`] (does not canonicalize).
    #[must_use]
    pub fn to_socket_addr(self) -> SocketAddr {
        SocketAddr::new(self.ip.to_ip(), self.port)
    }

    /// Validate a destination endpoint that may be sent to a host transport.
    ///
    /// Rejects port 0, unspecified, multicast, broadcast and IPv6 link-local
    /// destinations. IPv4-mapped IPv6 input is canonicalized first.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkAddressError`] describing the rejected property.
    pub fn validate_remote(self) -> Result<(), NetworkAddressError> {
        let endpoint = self.canonical();
        if endpoint.port == 0 {
            return Err(NetworkAddressError::PortZero);
        }
        if endpoint.ip.is_unspecified() {
            return Err(NetworkAddressError::Unspecified);
        }
        if endpoint.ip.is_multicast() {
            return Err(NetworkAddressError::Multicast);
        }
        if endpoint.ip.is_broadcast() {
            return Err(NetworkAddressError::Broadcast);
        }
        if endpoint.ip.is_ipv6_link_local() {
            return Err(NetworkAddressError::Ipv6LinkLocal);
        }
        Ok(())
    }

    /// Maximum UDP datagram payload allowed for this canonical destination.
    #[must_use]
    pub const fn max_datagram_payload(self) -> usize {
        match self.canonical().ip {
            NetIp::V4(_) => NET_UDP_MAX_PAYLOAD_V4,
            NetIp::V6(_) => NET_UDP_MAX_PAYLOAD_V6,
        }
    }

    /// Validate a UDP local endpoint reported by a host transport. Wildcard
    /// unspecified addresses (`0.0.0.0`/`::`) are valid with a nonzero assigned
    /// port; multicast/broadcast/IPv6 link-local and port 0 are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkAddressError`] for invalid local UDP endpoints.
    pub fn validate_udp_local(self) -> Result<(), NetworkAddressError> {
        let endpoint = self.canonical();
        if endpoint.port == 0 {
            return Err(NetworkAddressError::PortZero);
        }
        if endpoint.ip.is_multicast() {
            return Err(NetworkAddressError::Multicast);
        }
        if endpoint.ip.is_broadcast() {
            return Err(NetworkAddressError::Broadcast);
        }
        if endpoint.ip.is_ipv6_link_local() {
            return Err(NetworkAddressError::Ipv6LinkLocal);
        }
        Ok(())
    }

    /// Validate an endpoint reported by a host transport as the connection's
    /// local address. Local addresses must be concrete unicast addresses with
    /// a nonzero port.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkAddressError`] for invalid local endpoints.
    pub fn validate_local(self) -> Result<(), NetworkAddressError> {
        let endpoint = self.canonical();
        if endpoint.port == 0 {
            return Err(NetworkAddressError::PortZero);
        }
        if endpoint.ip.is_unspecified() {
            return Err(NetworkAddressError::Unspecified);
        }
        if endpoint.ip.is_multicast() {
            return Err(NetworkAddressError::Multicast);
        }
        if endpoint.ip.is_broadcast() {
            return Err(NetworkAddressError::Broadcast);
        }
        Ok(())
    }
}

/// Reason an endpoint is not a valid unicast network destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkAddressError {
    /// Port 0 is not a valid remote destination/local port.
    PortZero,
    /// Unspecified address (`0.0.0.0`/`::`).
    Unspecified,
    /// Multicast address.
    Multicast,
    /// IPv4 limited broadcast address.
    Broadcast,
    /// IPv6 link-local address without a host-free scope model.
    Ipv6LinkLocal,
}

impl fmt::Display for NetworkAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PortZero => "port must be nonzero",
            Self::Unspecified => "unspecified destination address is not allowed",
            Self::Multicast => "multicast destination address is not allowed",
            Self::Broadcast => "broadcast destination address is not allowed",
            Self::Ipv6LinkLocal => "IPv6 link-local destination is not supported",
        })
    }
}

impl std::error::Error for NetworkAddressError {}

/// Transport protocol covered by a policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NetworkProtocol {
    /// TCP (`IPPROTO_TCP`).
    Tcp,
    /// UDP (`IPPROTO_UDP`).
    Udp,
}

/// Direction of one explicit policy permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NetworkDirection {
    /// Guest-initiated outbound destination.
    Outbound,
    /// Guest-bound concrete local listener endpoint.
    Inbound,
}

/// One explicit network permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkRule {
    /// Exact canonical literal endpoint (remote for outbound, local for inbound).
    pub endpoint: NetworkEndpoint,
    /// Transport protocol.
    pub protocol: NetworkProtocol,
    /// Rule direction (outbound destination or inbound listener).
    pub direction: NetworkDirection,
}

/// Default-deny host network policy.
///
/// Rules are exact canonical literal IP + port + TCP/UDP + direction entries; no
/// hostnames, DNS resolution, wildcards, CIDR ranges, proxies or environment
/// settings are ever consulted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    rules: std::collections::BTreeSet<NetworkRule>,
}

/// Policy construction/validation error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetworkPolicyError {
    /// The policy would exceed [`NET_MAX_POLICY_ENTRIES`].
    #[error("network policy exceeds {NET_MAX_POLICY_ENTRIES} entries")]
    TooManyEntries,
    /// The endpoint is not a valid remote unicast endpoint.
    #[error("invalid network policy endpoint: {0}")]
    InvalidEndpoint(NetworkAddressError),
}

impl NetworkPolicy {
    /// Create an empty deny-all policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one exact TCP destination rule.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkPolicyError`] when the destination is invalid or the
    /// policy would exceed [`NET_MAX_POLICY_ENTRIES`].
    pub fn allow_tcp(self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError> {
        self.allow_protocol(ip, port, NetworkProtocol::Tcp, NetworkDirection::Outbound)
    }

    /// Add one exact UDP destination rule.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkPolicyError`] when the destination is invalid or the
    /// policy would exceed [`NET_MAX_POLICY_ENTRIES`].
    pub fn allow_udp(self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError> {
        self.allow_protocol(ip, port, NetworkProtocol::Udp, NetworkDirection::Outbound)
    }

    /// Add one exact TCP inbound listener rule for a concrete local endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkPolicyError`] when the local endpoint is not a concrete
    /// canonical unicast endpoint with a nonzero port or the policy would exceed
    /// [`NET_MAX_POLICY_ENTRIES`].
    pub fn allow_tcp_inbound(self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError> {
        self.allow_protocol(ip, port, NetworkProtocol::Tcp, NetworkDirection::Inbound)
    }

    /// Add one exact UDP inbound server rule for a concrete local endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkPolicyError`] when the local endpoint is not a concrete
    /// canonical unicast endpoint with a nonzero port or the policy would exceed
    /// [`NET_MAX_POLICY_ENTRIES`].
    pub fn allow_udp_inbound(self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError> {
        self.allow_protocol(ip, port, NetworkProtocol::Udp, NetworkDirection::Inbound)
    }

    fn allow_protocol(
        mut self,
        ip: IpAddr,
        port: u16,
        protocol: NetworkProtocol,
        direction: NetworkDirection,
    ) -> Result<Self, NetworkPolicyError> {
        let endpoint = NetworkEndpoint::from_ip(ip, port);
        endpoint
            .validate_remote()
            .map_err(NetworkPolicyError::InvalidEndpoint)?;
        let rule = NetworkRule {
            endpoint,
            protocol,
            direction,
        };
        if !self.rules.contains(&rule) && self.rules.len() >= NET_MAX_POLICY_ENTRIES {
            return Err(NetworkPolicyError::TooManyEntries);
        }
        self.rules.insert(rule);
        Ok(self)
    }

    /// Return true when outbound `endpoint` (canonicalized) is explicitly
    /// allowed for `protocol`.
    #[must_use]
    pub fn allows(&self, endpoint: NetworkEndpoint, protocol: NetworkProtocol) -> bool {
        let rule = NetworkRule {
            endpoint: endpoint.canonical(),
            protocol,
            direction: NetworkDirection::Outbound,
        };
        self.rules.contains(&rule)
    }

    /// Return true when `endpoint` (canonicalized) is explicitly allowed as a
    /// concrete TCP inbound listener endpoint.
    #[must_use]
    pub fn allows_tcp_inbound(&self, endpoint: NetworkEndpoint) -> bool {
        let rule = NetworkRule {
            endpoint: endpoint.canonical(),
            protocol: NetworkProtocol::Tcp,
            direction: NetworkDirection::Inbound,
        };
        self.rules.contains(&rule)
    }

    /// Return true when `endpoint` (canonicalized) is explicitly allowed as a
    /// concrete UDP inbound server endpoint.
    #[must_use]
    pub fn allows_udp_inbound(&self, endpoint: NetworkEndpoint) -> bool {
        let rule = NetworkRule {
            endpoint: endpoint.canonical(),
            protocol: NetworkProtocol::Udp,
            direction: NetworkDirection::Inbound,
        };
        self.rules.contains(&rule)
    }

    /// Iterate rules in deterministic sorted order.
    pub fn entries(&self) -> impl Iterator<Item = &NetworkRule> {
        self.rules.iter()
    }

    /// Number of rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when the policy denies every destination.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Validate deserialized policy invariants.
    ///
    /// # Errors
    ///
    /// Returns a message when the rule bound or a rule endpoint is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > NET_MAX_POLICY_ENTRIES {
            return Err(format!(
                "network policy has {} entries, limit is {NET_MAX_POLICY_ENTRIES}",
                self.rules.len()
            ));
        }
        for rule in &self.rules {
            let canonical = rule.endpoint.canonical();
            if rule.endpoint != canonical {
                return Err("network policy rule endpoint is not canonical".to_string());
            }
            rule.endpoint
                .validate_remote()
                .map_err(|err| format!("network policy rule is invalid: {err}"))?;
        }
        Ok(())
    }
}

/// Deterministic transport error category exchanged with host transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetError {
    /// Policy denied the destination.
    Denied,
    /// Connection refused by the peer.
    Refused,
    /// Connection or operation timed out.
    TimedOut,
    /// Network unreachable.
    Unreachable,
    /// No route to host.
    HostUnreachable,
    /// Connection reset by peer.
    Reset,
    /// Connection aborted.
    Aborted,
    /// Local address not available.
    AddrNotAvail,
    /// Host buffer/resources exhausted.
    NoBuffer,
    /// Other transport failure mapped to `EIO`.
    Other,
    /// Write-side peer close/broken pipe (`EPIPE`).
    BrokenPipe,
    /// Datagram exceeds the protocol address-family maximum (`EMSGSIZE`).
    MessageTooLarge,
    /// Listener bind/listen endpoint already in use (`EADDRINUSE`).
    AddrInUse,
}

impl NetError {
    /// Stable wire/codec code (1..=13).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Denied => 1,
            Self::Refused => 2,
            Self::TimedOut => 3,
            Self::Unreachable => 4,
            Self::HostUnreachable => 5,
            Self::Reset => 6,
            Self::Aborted => 7,
            Self::AddrNotAvail => 8,
            Self::NoBuffer => 9,
            Self::Other => 10,
            Self::BrokenPipe => 11,
            Self::MessageTooLarge => 12,
            Self::AddrInUse => 13,
        }
    }

    /// Decode a stable codec code.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Denied),
            2 => Some(Self::Refused),
            3 => Some(Self::TimedOut),
            4 => Some(Self::Unreachable),
            5 => Some(Self::HostUnreachable),
            6 => Some(Self::Reset),
            7 => Some(Self::Aborted),
            8 => Some(Self::AddrNotAvail),
            9 => Some(Self::NoBuffer),
            10 => Some(Self::Other),
            11 => Some(Self::BrokenPipe),
            12 => Some(Self::MessageTooLarge),
            13 => Some(Self::AddrInUse),
            _ => None,
        }
    }

    /// Linux errno reported to the guest.
    #[must_use]
    pub const fn errno(self) -> Errno {
        match self {
            Self::Denied => Errno::Acces,
            Self::Refused => Errno::ConnRefused,
            Self::TimedOut => Errno::TimedOut,
            Self::Unreachable => Errno::NetUnreach,
            Self::HostUnreachable => Errno::HostUnreach,
            Self::Reset => Errno::ConnReset,
            Self::Aborted => Errno::ConnAborted,
            Self::AddrNotAvail => Errno::AddrNotAvail,
            Self::NoBuffer => Errno::NoBufs,
            Self::Other => Errno::Io,
            Self::BrokenPipe => Errno::Pipe,
            Self::MessageTooLarge => Errno::MsgSize,
            Self::AddrInUse => Errno::AddrInUse,
        }
    }
}

/// Deterministic host request emitted by the kernel network state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkRequest {
    /// Start a nonblocking TCP connect to a policy-approved canonical endpoint.
    Connect {
        /// Globally unique deterministic request id.
        request_id: u64,
        /// Kernel `NetSocket` id owning the connection.
        socket_id: u64,
        /// Canonical destination endpoint.
        endpoint: NetworkEndpoint,
        /// Value of `TCP_NODELAY` at connect time.
        nodelay: bool,
        /// Stored `SO_KEEPALIVE` value (transport may apply or ignore).
        keepalive: bool,
    },
    /// Write bytes to an established connection (bounded <= 64 KiB).
    Send {
        /// Request id.
        request_id: u64,
        /// Owning socket id.
        socket_id: u64,
        /// Exact bytes to write.
        data: Vec<u8>,
    },
    /// Read up to `max_len` bytes (or EOF/error) from an established connection.
    Recv {
        /// Request id.
        request_id: u64,
        /// Owning socket id.
        socket_id: u64,
        /// Maximum bytes the kernel receive buffer can accept.
        max_len: u32,
    },
    /// Flush pending sends then half-close the write direction (FIN).
    ShutdownWrite {
        /// Request id.
        request_id: u64,
        /// Owning socket id.
        socket_id: u64,
    },
    /// Close and release all host state for the socket; cancels pending ops.
    Close {
        /// Request id.
        request_id: u64,
        /// Socket id being destroyed.
        socket_id: u64,
    },
    /// Create and bind an ephemeral host UDP socket for a datagram socket.
    UdpOpen {
        /// Request id.
        request_id: u64,
        /// Owning socket id.
        socket_id: u64,
        /// Socket address family.
        family: NetDomain,
        /// `IPV6_V6ONLY` for IPv6 sockets (always false for IPv4).
        v6only: bool,
    },
    /// Send one UDP datagram (zero-length datagrams allowed).
    UdpSend {
        /// Request id.
        request_id: u64,
        /// Owning socket id.
        socket_id: u64,
        /// Canonical remote destination endpoint.
        endpoint: NetworkEndpoint,
        /// Datagram payload (0..=65527 bytes depending on family).
        data: Vec<u8>,
    },
    /// Receive one UDP datagram (zero-length datagrams allowed).
    UdpRecv {
        /// Request id.
        request_id: u64,
        /// Owning socket id.
        socket_id: u64,
        /// Maximum datagram bytes the kernel queue can accept.
        max_len: u32,
    },
    /// Close a datagram host socket.
    UdpClose {
        /// Request id.
        request_id: u64,
        /// Socket id being destroyed.
        socket_id: u64,
    },
    /// Create and bind a datagram host socket to a concrete local endpoint.
    UdpBind {
        /// Request id.
        request_id: u64,
        /// Owning kernel server socket id.
        socket_id: u64,
        /// Concrete canonical local endpoint.
        endpoint: NetworkEndpoint,
    },
    /// Create, bind and listen on a concrete TCP listener endpoint.
    TcpListen {
        /// Request id.
        request_id: u64,
        /// Owning kernel listener socket id.
        socket_id: u64,
        /// Concrete canonical local endpoint.
        endpoint: NetworkEndpoint,
        /// Clamped listen backlog (0..=127).
        backlog: u16,
        /// `TCP_NODELAY` captured for host accepted sockets.
        nodelay: bool,
        /// `SO_KEEPALIVE` captured for host accepted sockets.
        keepalive: bool,
        /// `SO_REUSEADDR` requested for host bind.
        reuseaddr: bool,
    },
    /// Accept one incoming TCP connection for a listening socket.
    TcpAccept {
        /// Request id.
        request_id: u64,
        /// Owning kernel listener socket id.
        socket_id: u64,
        /// Pre-allocated kernel socket id for the accepted child.
        accepted_socket_id: u64,
    },
}

impl NetworkRequest {
    /// Request id of any request variant.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::Connect { request_id, .. }
            | Self::Send { request_id, .. }
            | Self::Recv { request_id, .. }
            | Self::ShutdownWrite { request_id, .. }
            | Self::Close { request_id, .. }
            | Self::UdpOpen { request_id, .. }
            | Self::UdpSend { request_id, .. }
            | Self::UdpRecv { request_id, .. }
            | Self::UdpClose { request_id, .. }
            | Self::UdpBind { request_id, .. }
            | Self::TcpListen { request_id, .. }
            | Self::TcpAccept { request_id, .. } => *request_id,
        }
    }

    /// Owned socket id of any request variant.
    #[must_use]
    pub const fn socket_id(&self) -> u64 {
        match self {
            Self::Connect { socket_id, .. }
            | Self::Send { socket_id, .. }
            | Self::Recv { socket_id, .. }
            | Self::ShutdownWrite { socket_id, .. }
            | Self::Close { socket_id, .. }
            | Self::UdpOpen { socket_id, .. }
            | Self::UdpSend { socket_id, .. }
            | Self::UdpRecv { socket_id, .. }
            | Self::UdpClose { socket_id, .. }
            | Self::UdpBind { socket_id, .. }
            | Self::TcpListen { socket_id, .. }
            | Self::TcpAccept { socket_id, .. } => *socket_id,
        }
    }

    /// Stable operation code used by the binary codec.
    #[must_use]
    pub const fn op_code(&self) -> u8 {
        match self {
            Self::Connect { .. } => 1,
            Self::Send { .. } => 2,
            Self::Recv { .. } => 3,
            Self::ShutdownWrite { .. } => 4,
            Self::Close { .. } => 5,
            Self::UdpOpen { .. } => 6,
            Self::UdpSend { .. } => 7,
            Self::UdpRecv { .. } => 8,
            Self::UdpClose { .. } => 9,
            Self::TcpListen { .. } => 10,
            Self::TcpAccept { .. } => 11,
            Self::UdpBind { .. } => 12,
        }
    }
}

/// One received UDP datagram with its canonical remote source endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpDatagram {
    /// Canonical remote source endpoint.
    pub source: NetworkEndpoint,
    /// Datagram payload (may be empty).
    pub data: Vec<u8>,
}

/// Host-accepted TCP connection endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedConnection {
    /// Concrete local endpoint (must equal the listener's bound endpoint).
    pub local: NetworkEndpoint,
    /// Canonical remote peer endpoint.
    pub peer: NetworkEndpoint,
}

/// Result supplied by a host transport for one [`NetworkRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkCompletion {
    /// Connect completed with the transport's local address.
    Connect {
        /// Request id.
        request_id: u64,
        /// Local endpoint (`Ok`) or failure.
        result: Result<NetworkEndpoint, NetError>,
    },
    /// Send completed after writing `n` bytes (1..=request data length).
    Send {
        /// Request id.
        request_id: u64,
        /// Bytes written (`Ok`) or failure.
        result: Result<u32, NetError>,
    },
    /// Recv completed with data, EOF (`None`) or failure.
    Recv {
        /// Request id.
        request_id: u64,
        /// Nonempty data (`Some`), EOF (`None`) or error.
        result: Result<Option<Vec<u8>>, NetError>,
    },
    /// Write-side shutdown completed or failed.
    ShutdownWrite {
        /// Request id.
        request_id: u64,
        /// Success or failure.
        result: Result<(), NetError>,
    },
    /// Close acknowledgement.
    Close {
        /// Request id.
        request_id: u64,
    },
    /// UDP host socket open completed with the wildcard local endpoint.
    UdpOpen {
        /// Request id.
        request_id: u64,
        /// Local endpoint (`Ok`) or failure.
        result: Result<NetworkEndpoint, NetError>,
    },
    /// UDP datagram send completed or failed.
    UdpSend {
        /// Request id.
        request_id: u64,
        /// Success or failure.
        result: Result<(), NetError>,
    },
    /// UDP datagram receive completed with one datagram or failed.
    UdpRecv {
        /// Request id.
        request_id: u64,
        /// Received datagram/source (`Ok`) or failure.
        result: Result<UdpDatagram, NetError>,
    },
    /// UDP server bind create/bind completed or failed.
    UdpBind {
        /// Request id.
        request_id: u64,
        /// Success or failure.
        result: Result<(), NetError>,
    },
    /// TCP listener create/bind/listen completed or failed.
    TcpListen {
        /// Request id.
        request_id: u64,
        /// Success or failure.
        result: Result<(), NetError>,
    },
    /// TCP accept completed with accepted endpoints or failed.
    TcpAccept {
        /// Request id.
        request_id: u64,
        /// Accepted local/peer endpoints (`Ok`) or failure.
        result: Result<AcceptedConnection, NetError>,
    },
}

impl NetworkCompletion {
    /// Request id this completion resolves.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::Connect { request_id, .. }
            | Self::Send { request_id, .. }
            | Self::Recv { request_id, .. }
            | Self::ShutdownWrite { request_id, .. }
            | Self::Close { request_id }
            | Self::UdpOpen { request_id, .. }
            | Self::UdpSend { request_id, .. }
            | Self::UdpRecv { request_id, .. }
            | Self::UdpBind { request_id, .. }
            | Self::TcpListen { request_id, .. }
            | Self::TcpAccept { request_id, .. } => *request_id,
        }
    }
}

/// Address family of a network socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetDomain {
    /// `AF_INET`.
    Ipv4,
    /// `AF_INET6`.
    Ipv6,
}

impl NetDomain {
    /// Linux `AF_*` value.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Ipv4 => dinoe_abi::socket::AF_INET,
            Self::Ipv6 => dinoe_abi::socket::AF_INET6,
        }
    }

    /// Minimum input `sockaddr` length accepted by `connect`.
    #[must_use]
    pub const fn connect_min_len(self) -> usize {
        match self {
            Self::Ipv4 => dinoe_abi::socket::SOCKADDR_IN_MIN_LEN,
            Self::Ipv6 => dinoe_abi::socket::SOCKADDR_IN6_MIN_LEN,
        }
    }

    /// Encoded output `sockaddr` length.
    #[must_use]
    pub const fn sockaddr_len(self) -> usize {
        match self {
            Self::Ipv4 => dinoe_abi::socket::SOCKADDR_IN_LEN,
            Self::Ipv6 => dinoe_abi::socket::SOCKADDR_IN6_LEN,
        }
    }

    /// Family unspecified address for pre-connect/name-failure output.
    #[must_use]
    pub const fn unspecified(self) -> NetworkEndpoint {
        match self {
            Self::Ipv4 => NetworkEndpoint::new(NetIp::V4([0; 4]), 0),
            Self::Ipv6 => NetworkEndpoint::new(NetIp::V6([0; 16]), 0),
        }
    }
}

/// Socket protocol kind stored in the shared network socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetSocketKind {
    /// TCP stream client (`SOCK_STREAM`).
    Stream,
    /// UDP datagram client (`SOCK_DGRAM`).
    Datagram,
}

/// One queued outbound UDP datagram waiting for a host send request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpOutbound {
    /// Canonical remote destination endpoint.
    pub endpoint: NetworkEndpoint,
    /// Datagram payload (may be empty).
    pub data: Vec<u8>,
}

/// Deterministic network socket state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetState {
    /// Not connected and no host request active.
    Unconnected,
    /// Waiting for the host transport to complete the connect request.
    Connecting {
        /// Pending connect request id.
        request_id: u64,
    },
    /// Connection established; send/receive/shutdown state is in the socket.
    Connected,
    /// Nonblocking connect failed; error is reported once via `SO_ERROR` and
    /// cleared back to [`NetState::Unconnected`].
    Failed {
        /// Failure category.
        error: NetError,
    },
    /// Datagram socket state (UDP host lifecycle is tracked in socket fields).
    Datagram,
    /// TCP listener endpoint bound locally; no host listener yet.
    Bound,
    /// Waiting for the host transport to create/bind/listen the endpoint.
    ListenPending {
        /// Pending TcpListen request id.
        request_id: u64,
    },
    /// Host listener active; accept queue and pending accept live on the socket.
    Listening,
    /// Host listen failed; the one-shot error is returned by accept/SO_ERROR/listen.
    ListenFailed {
        /// Failure category.
        error: NetError,
    },
    /// Host-accepted child queued for guest accept; not yet exposed as an fd.
    AcceptedPending,
}

/// One pre-allocated host accept request slot on a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAccept {
    /// In-flight TcpAccept request id.
    pub request_id: u64,
    /// Child socket id reserved for this accept.
    pub child_socket_id: u64,
}

/// One kernel AF_INET/AF_INET6 network socket endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetSocket {
    /// Live references (descriptors, epoll clones, blocked waits, accept queue).
    pub refs: u32,
    /// Protocol kind (stream TCP or datagram UDP).
    pub kind: NetSocketKind,
    /// Address family.
    pub domain: NetDomain,
    /// Shared `O_NONBLOCK` file status flag.
    pub nonblock: bool,
    /// Local endpoint supplied by the host after connect completion.
    pub local: Option<NetworkEndpoint>,
    /// Remote endpoint requested by `connect`.
    pub peer: Option<NetworkEndpoint>,
    /// Connection state.
    pub state: NetState,
    /// Bytes accepted from the guest and not yet acknowledged by the host.
    pub send_buf: VecDeque<u8>,
    /// Bytes delivered by the host and not yet read by the guest.
    pub recv_buf: VecDeque<u8>,
    /// In-flight host Send request id.
    pub send_request: Option<u64>,
    /// In-flight host Recv request id.
    pub recv_request: Option<u64>,
    /// In-flight host ShutdownWrite request id.
    pub shutdown_request: Option<u64>,
    /// In-flight host UdpOpen request id.
    pub open_request: Option<u64>,
    /// In-flight host UdpBind request id for an explicit inbound bind.
    pub bind_request: Option<u64>,
    /// True once this datagram socket was explicitly bound to an inbound endpoint.
    pub inbound_bound: bool,
    /// Bounded recently received remote peers allowed as replies (FIFO-unique).
    pub learned_peers: VecDeque<NetworkEndpoint>,
    /// Subset of `learned_peers` retained only for queued/in-flight sends after
    /// `connect` narrowed authorization; pruned as those sends complete.
    pub queued_learned_peers: VecDeque<NetworkEndpoint>,
    /// One-shot host bind error awaiting the blocked bind retry.
    pub udp_bind_error: Option<NetError>,
    /// Queued outbound UDP datagrams (head may be in flight via `send_request`).
    pub udp_send_queue: VecDeque<UdpOutbound>,
    /// Queued received UDP datagrams (bounded 32 packets / 64 KiB).
    pub udp_recv_queue: VecDeque<UdpDatagram>,
    /// One-shot asynchronous UDP host error consumed by SO_ERROR or recv/send.
    pub udp_error: Option<NetError>,
    /// Clamped TCP listener backlog (0..=127).
    pub listen_backlog: u16,
    /// Bounded accepted-child queue (each child owns one queue reference).
    pub accept_queue: VecDeque<u64>,
    /// Pre-allocated/in-flight standing host Accept request.
    pub pending_accept: Option<PendingAccept>,
    /// One-shot listener accept error surfaced via poll/SO_ERROR/accept.
    pub listener_error: Option<NetError>,
    /// True from host socket open request creation until failure/close.
    pub host_attached: bool,
    /// Local read side shut down.
    pub read_shutdown: bool,
    /// Local write side shut down.
    pub write_shutdown: bool,
    /// Host acknowledged write-side shutdown (FIN sent).
    pub write_shutdown_sent: bool,
    /// Peer closed its write side (EOF received).
    pub peer_closed: bool,
    /// One-shot read-side connection error (RST/abort) for recv/read.
    pub reset: Option<NetError>,
    /// Write-side failure reported by send/shutdown completions.
    pub write_error: Option<NetError>,
    /// POLLHUP latch (RST or full close/shutdown combination).
    pub hup: bool,
    /// `TCP_NODELAY`.
    pub nodelay: bool,
    /// Stored `SO_KEEPALIVE` boolean.
    pub keepalive: bool,
    /// Stored `SO_REUSEADDR` boolean.
    pub reuseaddr: bool,
    /// Stored `SO_BROADCAST` boolean (broadcast sends remain policy-rejected).
    pub broadcast: bool,
    /// Stored `IPV6_V6ONLY` boolean (always false for AF_INET).
    pub v6only: bool,
    /// `SO_RCVTIMEO` in nanoseconds (0 = unset).
    pub recv_timeout_ns: u64,
    /// `SO_SNDTIMEO` in nanoseconds (0 = unset).
    pub send_timeout_ns: u64,
}

impl NetSocket {
    pub(crate) fn new(domain: NetDomain, kind: NetSocketKind, nonblock: bool) -> Self {
        Self {
            refs: 1,
            kind,
            domain,
            nonblock,
            local: None,
            peer: None,
            state: match kind {
                NetSocketKind::Stream => NetState::Unconnected,
                NetSocketKind::Datagram => NetState::Datagram,
            },
            send_buf: VecDeque::new(),
            recv_buf: VecDeque::new(),
            send_request: None,
            recv_request: None,
            shutdown_request: None,
            open_request: None,
            bind_request: None,
            inbound_bound: false,
            learned_peers: VecDeque::new(),
            queued_learned_peers: VecDeque::new(),
            udp_bind_error: None,
            udp_send_queue: VecDeque::new(),
            udp_recv_queue: VecDeque::new(),
            udp_error: None,
            listen_backlog: 0,
            accept_queue: VecDeque::new(),
            pending_accept: None,
            listener_error: None,
            host_attached: false,
            read_shutdown: false,
            write_shutdown: false,
            write_shutdown_sent: false,
            peer_closed: false,
            reset: None,
            write_error: None,
            hup: false,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
            broadcast: false,
            v6only: false,
            recv_timeout_ns: 0,
            send_timeout_ns: 0,
        }
    }

    fn send_free(&self) -> usize {
        NET_STREAM_BUFFER_BYTES.saturating_sub(self.send_buf.len())
    }

    fn recv_free(&self) -> usize {
        NET_STREAM_BUFFER_BYTES.saturating_sub(self.recv_buf.len())
    }

    pub(crate) fn udp_send_bytes(&self) -> usize {
        self.udp_send_queue
            .iter()
            .map(|datagram| datagram.data.len())
            .fold(0usize, usize::saturating_add)
    }

    pub(crate) fn udp_recv_bytes(&self) -> usize {
        self.udp_recv_queue
            .iter()
            .map(|datagram| datagram.data.len())
            .fold(0usize, usize::saturating_add)
    }

    fn is_snapshotable(&self) -> bool {
        let common = self.local.is_none()
            && self.peer.is_none()
            && self.send_buf.is_empty()
            && self.recv_buf.is_empty()
            && self.send_request.is_none()
            && self.recv_request.is_none()
            && self.shutdown_request.is_none()
            && self.open_request.is_none()
            && self.bind_request.is_none()
            && !self.inbound_bound
            && self.learned_peers.is_empty()
            && self.queued_learned_peers.is_empty()
            && self.udp_bind_error.is_none()
            && self.udp_send_queue.is_empty()
            && self.udp_recv_queue.is_empty()
            && self.udp_error.is_none()
            && self.listen_backlog == 0
            && self.accept_queue.is_empty()
            && self.pending_accept.is_none()
            && self.listener_error.is_none()
            && !self.host_attached
            && !self.read_shutdown
            && !self.write_shutdown
            && !self.write_shutdown_sent
            && !self.peer_closed
            && self.reset.is_none()
            && self.write_error.is_none()
            && !self.hup;
        common
            && match self.kind {
                NetSocketKind::Stream => matches!(self.state, NetState::Unconnected),
                NetSocketKind::Datagram => matches!(self.state, NetState::Datagram),
            }
    }
}

impl Kernel {
    /// Replace the sandbox's network policy (builder-time configuration).
    ///
    /// # Errors
    ///
    /// Returns a validation message for malformed/oversized policies.
    pub fn set_network_policy(&mut self, policy: NetworkPolicy) -> Result<(), String> {
        policy.validate()?;
        self.network_policy = policy;
        Ok(())
    }

    /// Current explicit default-deny network policy.
    #[must_use]
    pub fn network_policy(&self) -> &NetworkPolicy {
        &self.network_policy
    }

    /// Network socket table.
    #[must_use]
    pub fn net_sockets(&self) -> &BTreeMap<u64, NetSocket> {
        &self.net_sockets
    }

    /// Next deterministic network socket id.
    #[must_use]
    pub fn next_net_socket_id(&self) -> u64 {
        self.next_net_socket_id
    }

    /// Pending host transport requests in deterministic request-id order.
    #[must_use]
    pub fn pending_network_requests(&self) -> Vec<NetworkRequest> {
        self.net_requests.values().cloned().collect()
    }

    /// Number of pending host requests.
    #[must_use]
    pub fn pending_network_request_count(&self) -> usize {
        self.net_requests.len()
    }

    /// Current virtual monotonic clock in nanoseconds.
    #[must_use]
    pub fn virtual_clock_ns(&self) -> u64 {
        self.clock_ns
    }

    pub(crate) fn alloc_net_socket_id(&mut self) -> u64 {
        let mut id = self.next_net_socket_id.max(1);
        loop {
            self.next_net_socket_id = id.wrapping_add(1).max(1);
            let reserved_by_accept = self.net_sockets.values().any(|socket| {
                socket
                    .pending_accept
                    .is_some_and(|pending| pending.child_socket_id == id)
            });
            if !self.net_sockets.contains_key(&id) && !reserved_by_accept {
                return id;
            }
            id = self.next_net_socket_id.max(1);
            if id == 0 {
                id = 1;
            }
        }
    }

    /// Total sockets and reserved pending-accept child slots for limit checks.
    pub(crate) fn total_net_socket_count(&self) -> usize {
        self.sockets
            .len()
            .saturating_add(self.net_sockets.len())
            .saturating_add(
                self.net_sockets
                    .values()
                    .filter(|socket| socket.pending_accept.is_some())
                    .count(),
            )
    }

    pub(crate) fn alloc_net_request_id(&mut self) -> u64 {
        let mut id = self.next_net_request_id.max(1);
        loop {
            let next = id.wrapping_add(1);
            self.next_net_request_id = if next == 0 { 1 } else { next };
            if !self.net_requests.contains_key(&id) {
                return id;
            }
            id = self.next_net_request_id.max(1);
        }
    }

    /// Count live host attachments plus in-flight standing-accept children.
    /// Each pending accept pre-allocates a child that becomes host-attached on
    /// completion, so its three request slots are reserved from arming time.
    fn net_host_attached_count(&self) -> usize {
        let attached = self
            .net_sockets
            .values()
            .filter(|socket| socket.host_attached)
            .count();
        let pending_children = self
            .net_sockets
            .values()
            .filter(|socket| socket.pending_accept.is_some())
            .count();
        attached.saturating_add(pending_children)
    }

    /// Budget used by pending requests plus per-host-attached-socket close and
    /// future operation reservations. Keeps `len(net_requests) <= 4096` even
    /// when every live host attachment later closes without host progress.
    fn net_request_capacity_used(&self, extra_host_sockets: usize) -> usize {
        let hosts = self
            .net_host_attached_count()
            .saturating_add(extra_host_sockets);
        self.net_requests
            .len()
            .saturating_add(hosts.saturating_mul(NET_HOST_SOCKET_RESERVED_REQUESTS))
    }

    /// True when a new host-attached connection can be created and later
    /// closed without exceeding `NET_MAX_PENDING_REQUESTS`.
    pub(crate) fn net_can_attach_host_socket(&self) -> bool {
        self.net_request_capacity_used(1).saturating_add(1) <= NET_MAX_PENDING_REQUESTS
    }

    /// True when one more non-Close request can be queued without breaking
    /// the request budget/close reservation invariant.
    pub(crate) fn net_can_enqueue_request(&self) -> bool {
        self.net_request_capacity_used(0).saturating_add(1) <= NET_MAX_PENDING_REQUESTS
    }

    /// Re-arm standing Recv/Send requests for live sockets after capacity is
    /// freed by a completion (or when an enqueue was skipped at the cap).
    pub(crate) fn net_enqueue_due_requests(&mut self) {
        let ids: Vec<u64> = self.net_sockets.keys().copied().collect();
        for id in ids {
            let Some(kind) = self.net_sockets.get(&id).map(|socket| socket.kind) else {
                continue;
            };
            match kind {
                NetSocketKind::Stream => {
                    self.net_maybe_enqueue_accept(id);
                    self.net_maybe_enqueue_recv(id);
                    self.net_maybe_enqueue_send(id);
                }
                NetSocketKind::Datagram => {
                    self.net_udp_maybe_enqueue_recv(id);
                    self.net_udp_maybe_enqueue_send(id);
                }
            }
        }
    }

    /// Increment a network socket reference (dup/fork/epoll clone).
    pub(crate) fn clone_net_socket_ref(&mut self, id: u64) {
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.refs = socket.refs.saturating_add(1);
        }
    }

    /// Drop one network socket reference, cleaning up and enqueueing a host
    /// Close request when the last reference disappears.
    pub(crate) fn release_net_socket_ref(&mut self, id: u64) {
        self.release_net_socket_ref_inner(id, true);
    }

    fn release_net_socket_ref_inner(&mut self, id: u64, rescan: bool) {
        let Some(socket) = self.net_sockets.get_mut(&id) else {
            return;
        };
        if socket.refs == 0 {
            return;
        }
        socket.refs -= 1;
        if socket.refs > 0 {
            return;
        }
        let Some(socket) = self.net_sockets.remove(&id) else {
            return;
        };
        let pending_child = socket.pending_accept.map(|pending| pending.child_socket_id);
        let queued_children: Vec<u64> = socket.accept_queue.iter().copied().collect();
        // Cancel all pending non-close requests for this socket.
        let stale: Vec<u64> = self
            .net_requests
            .iter()
            .filter_map(|(&request_id, request)| {
                (request.socket_id() == id
                    && !matches!(
                        request,
                        NetworkRequest::Close { .. } | NetworkRequest::UdpClose { .. }
                    ))
                .then_some(request_id)
            })
            .collect();
        for request_id in stale {
            self.net_requests.remove(&request_id);
        }
        if socket.host_attached {
            let request_id = self.alloc_net_request_id();
            let request = match socket.kind {
                NetSocketKind::Stream => NetworkRequest::Close {
                    request_id,
                    socket_id: id,
                },
                NetSocketKind::Datagram => NetworkRequest::UdpClose {
                    request_id,
                    socket_id: id,
                },
            };
            self.net_requests.insert(request_id, request);
            if let Some(child_socket_id) = pending_child {
                // Preemptive cleanup for a host-accepted stream whose Accept
                // completion may still be queued in the host transport.
                let request_id = self.alloc_net_request_id();
                self.net_requests.insert(
                    request_id,
                    NetworkRequest::Close {
                        request_id,
                        socket_id: child_socket_id,
                    },
                );
            }
        }
        for child_id in queued_children {
            self.release_net_socket_ref_inner(child_id, false);
        }
        if rescan {
            self.net_enqueue_due_requests();
        }
    }

    /// Ensure one standing host Recv request is outstanding when the socket
    /// is connected, readable, not shut down, and has receive buffer space.
    pub(crate) fn net_maybe_enqueue_recv(&mut self, id: u64) {
        let max_len = {
            let Some(socket) = self.net_sockets.get(&id) else {
                return;
            };
            if !matches!(socket.state, NetState::Connected)
                || socket.read_shutdown
                || socket.peer_closed
                || socket.reset.is_some()
                || socket.recv_request.is_some()
            {
                return;
            }
            let free = socket.recv_free();
            if free == 0 {
                return;
            }
            free.min(NET_MAX_MESSAGE_BYTES)
        };
        if !self.net_can_enqueue_request() {
            return;
        }
        let request_id = self.alloc_net_request_id();
        self.net_requests.insert(
            request_id,
            NetworkRequest::Recv {
                request_id,
                socket_id: id,
                max_len: max_len as u32,
            },
        );
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.recv_request = Some(request_id);
        }
    }

    /// Ensure a Send request exists for queued bytes, or a ShutdownWrite once
    /// queued bytes have drained and the guest requested write shutdown.
    pub(crate) fn net_maybe_enqueue_send(&mut self, id: u64) {
        let action = {
            let Some(socket) = self.net_sockets.get(&id) else {
                return;
            };
            if !matches!(socket.state, NetState::Connected)
                || socket.reset.is_some()
                || socket.write_error.is_some()
                || socket.send_request.is_some()
            {
                return;
            }
            if !socket.send_buf.is_empty() {
                Some((false, socket.send_buf.iter().copied().collect::<Vec<u8>>()))
            } else if socket.write_shutdown
                && !socket.write_shutdown_sent
                && socket.shutdown_request.is_none()
            {
                Some((true, Vec::new()))
            } else {
                None
            }
        };
        let Some((shutdown, data)) = action else {
            return;
        };
        if !self.net_can_enqueue_request() {
            return;
        }
        let request_id = self.alloc_net_request_id();
        if shutdown {
            self.net_requests.insert(
                request_id,
                NetworkRequest::ShutdownWrite {
                    request_id,
                    socket_id: id,
                },
            );
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.shutdown_request = Some(request_id);
            }
        } else {
            self.net_requests.insert(
                request_id,
                NetworkRequest::Send {
                    request_id,
                    socket_id: id,
                    data,
                },
            );
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.send_request = Some(request_id);
            }
        }
    }

    /// Wake condition for a blocked TCP connect: state is no longer Connecting.
    pub(crate) fn net_connect_wake_ready(&self, sock: u64) -> bool {
        self.net_sockets
            .get(&sock)
            .is_none_or(|socket| !matches!(socket.state, NetState::Connecting { .. }))
    }

    /// Wake condition for a blocked TCP read/recv. `needed` is 1 for ordinary
    /// reads and the `MSG_WAITALL` byte target while waiting for a full buffer;
    /// partial buffered data must not wake a waitall retry into spinning.
    pub(crate) fn net_read_wake_ready(&self, sock: u64, needed: usize) -> bool {
        self.net_sockets
            .get(&sock)
            .is_none_or(|socket| match socket.kind {
                NetSocketKind::Datagram => {
                    !socket.udp_recv_queue.is_empty()
                        || socket.udp_error.is_some()
                        || socket.read_shutdown
                }
                NetSocketKind::Stream => {
                    if !matches!(socket.state, NetState::Connected) {
                        return true;
                    }
                    socket.recv_buf.len() >= needed.max(1)
                        || socket.peer_closed
                        || socket.read_shutdown
                        || socket.reset.is_some()
                }
            })
    }

    /// Wake condition for a blocked TCP send/write.
    pub(crate) fn net_write_wake_ready(&self, sock: u64, needed: usize) -> bool {
        self.net_sockets
            .get(&sock)
            .is_none_or(|socket| match socket.kind {
                NetSocketKind::Datagram => {
                    socket.write_shutdown
                        || socket.udp_error.is_some()
                        || (socket.udp_send_queue.len() < NET_UDP_QUEUE_PACKETS
                            && socket.udp_send_bytes().saturating_add(needed)
                                <= NET_UDP_QUEUE_BYTES)
                }
                NetSocketKind::Stream => {
                    if !matches!(socket.state, NetState::Connected) {
                        return true;
                    }
                    socket.write_shutdown
                        || socket.reset.is_some()
                        || socket.write_error.is_some()
                        || socket.hup
                        || socket.send_free() >= needed.max(1)
                }
            })
    }

    /// True when any blocked thread is waiting on host-mediated network I/O
    /// (a network block reason, a ppoll whose watches include a network socket,
    /// or an epoll wait whose interests include a network socket).
    #[must_use]
    pub fn has_network_waiter(&self) -> bool {
        for thread in self.threads.values() {
            let Some(reason) = &thread.blocked else {
                continue;
            };
            match reason {
                BlockReason::NetConnect { .. }
                | BlockReason::NetBind { .. }
                | BlockReason::NetRead { .. }
                | BlockReason::NetWrite { .. }
                | BlockReason::NetListen { .. }
                | BlockReason::NetAccept { .. } => return true,
                BlockReason::Poll { watches, .. } => {
                    let Some(process) = self.processes.get(&thread.tgid) else {
                        continue;
                    };
                    for watch in watches {
                        if watch.fd < 0 {
                            continue;
                        }
                        let Some(entry) = process.fds.get(&(watch.fd as u32)) else {
                            continue;
                        };
                        match entry {
                            FdEntry::NetSocket { .. } => return true,
                            FdEntry::Epoll { id }
                                if self.epolls.get(id).is_some_and(|epoll| {
                                    epoll.interests.values().any(|interest| {
                                        matches!(interest.target, FdEntry::NetSocket { .. })
                                    })
                                }) =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                BlockReason::EpollWait { epoll, .. }
                    if self.epolls.get(epoll).is_some_and(|epoll| {
                        epoll
                            .interests
                            .values()
                            .any(|interest| matches!(interest.target, FdEntry::NetSocket { .. }))
                    }) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Validate this kernel's network state for a snapshot. Live connections,
    /// pending requests or host attachments are rejected explicitly.
    ///
    /// # Errors
    ///
    /// Returns a message describing the first violation or live network state.
    pub fn validate_network_snapshotable(&self) -> Result<(), String> {
        if !self.net_requests.is_empty() {
            return Err(format!(
                "snapshot cannot contain {} pending network request(s)",
                self.net_requests.len()
            ));
        }
        if self.threads.values().any(|thread| {
            matches!(
                thread.blocked,
                Some(
                    BlockReason::NetConnect { .. }
                        | BlockReason::NetBind { .. }
                        | BlockReason::NetRead { .. }
                        | BlockReason::NetWrite { .. }
                        | BlockReason::NetListen { .. }
                        | BlockReason::NetAccept { .. }
                )
            )
        }) {
            return Err("snapshot cannot contain blocked network waiters".to_string());
        }
        for (&id, socket) in &self.net_sockets {
            if !socket.is_snapshotable() {
                return Err(format!("snapshot cannot contain live network socket {id}"));
            }
        }
        Ok(())
    }

    /// Validate all network state invariants. Snapshots/restores additionally
    /// require [`Self::validate_network_snapshotable`].
    ///
    /// # Errors
    ///
    /// Returns a message describing the first invariant violation.
    pub fn validate_network_state(&self) -> Result<(), String> {
        self.network_policy.validate()?;
        let total = self.total_net_socket_count();
        if total > self.limits.max_sockets {
            return Err(format!(
                "total socket count {total} exceeds max_sockets {}",
                self.limits.max_sockets
            ));
        }
        if self.next_net_socket_id == 0 {
            return Err("next network socket id is zero".to_string());
        }
        if self.next_net_request_id == 0 {
            return Err("next network request id is zero".to_string());
        }
        if self.net_requests.len() > NET_MAX_PENDING_REQUESTS {
            return Err(format!(
                "pending network request count {} exceeds limit {NET_MAX_PENDING_REQUESTS}",
                self.net_requests.len()
            ));
        }
        if self.net_request_capacity_used(0) > NET_MAX_PENDING_REQUESTS {
            return Err(format!(
                "network request capacity {} exceeds limit {NET_MAX_PENDING_REQUESTS}",
                self.net_request_capacity_used(0)
            ));
        }
        let mut expected_refs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut exposed_net: BTreeSet<u64> = BTreeSet::new();
        for (pid, process) in &self.processes {
            for (&fd, entry) in &process.fds {
                if let FdEntry::NetSocket { id } = entry {
                    if !self.net_sockets.contains_key(id) {
                        return Err(format!(
                            "process {pid} descriptor {fd} references missing network socket {id}"
                        ));
                    }
                    *expected_refs.entry(*id).or_insert(0) += 1;
                    exposed_net.insert(*id);
                }
            }
        }
        for (epoll_id, epoll) in &self.epolls {
            for (&fd, interest) in &epoll.interests {
                if let FdEntry::NetSocket { id } = &interest.target {
                    if !self.net_sockets.contains_key(id) {
                        return Err(format!(
                            "epoll {epoll_id} interest {fd} references missing network socket {id}"
                        ));
                    }
                    *expected_refs.entry(*id).or_insert(0) += 1;
                    exposed_net.insert(*id);
                }
            }
        }
        for (tid, thread) in &self.threads {
            let Some(reason) = &thread.blocked else {
                continue;
            };
            let sock = match reason {
                BlockReason::NetConnect { sock } => {
                    let Some(socket) = self.net_sockets.get(sock) else {
                        return Err(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        ));
                    };
                    if socket.kind != NetSocketKind::Stream
                        || !matches!(socket.state, NetState::Connecting { .. })
                    {
                        return Err(format!(
                            "thread {tid} network connect wait targets non-connecting socket {sock}"
                        ));
                    }
                    Some(*sock)
                }
                BlockReason::NetRead { sock, needed, .. } => {
                    if *needed == 0 || *needed > NET_STREAM_BUFFER_BYTES {
                        return Err(format!(
                            "thread {tid} has invalid network read wait size {needed}"
                        ));
                    }
                    let Some(socket) = self.net_sockets.get(sock) else {
                        return Err(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        ));
                    };
                    if !match socket.kind {
                        NetSocketKind::Stream => matches!(socket.state, NetState::Connected),
                        NetSocketKind::Datagram => matches!(socket.state, NetState::Datagram),
                    } {
                        return Err(format!(
                            "thread {tid} network read wait targets invalid socket {sock}"
                        ));
                    }
                    Some(*sock)
                }
                BlockReason::NetWrite { sock, needed, .. } => {
                    let Some(socket) = self.net_sockets.get(sock) else {
                        return Err(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        ));
                    };
                    let valid_size = match socket.kind {
                        NetSocketKind::Stream => *needed > 0 && *needed <= NET_STREAM_BUFFER_BYTES,
                        NetSocketKind::Datagram => *needed <= NET_UDP_MAX_PAYLOAD_V6,
                    };
                    if !valid_size {
                        return Err(format!(
                            "thread {tid} has invalid network write wait size {needed}"
                        ));
                    }
                    if !match socket.kind {
                        NetSocketKind::Stream => matches!(socket.state, NetState::Connected),
                        NetSocketKind::Datagram => matches!(socket.state, NetState::Datagram),
                    } {
                        return Err(format!(
                            "thread {tid} network write wait targets invalid socket {sock}"
                        ));
                    }
                    Some(*sock)
                }
                BlockReason::NetBind { sock } => {
                    let Some(socket) = self.net_sockets.get(sock) else {
                        return Err(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        ));
                    };
                    if socket.kind != NetSocketKind::Datagram || socket.bind_request.is_none() {
                        return Err(format!(
                            "thread {tid} network bind wait targets invalid socket {sock}"
                        ));
                    }
                    Some(*sock)
                }
                BlockReason::NetListen { sock } => {
                    let Some(socket) = self.net_sockets.get(sock) else {
                        return Err(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        ));
                    };
                    if socket.kind != NetSocketKind::Stream
                        || !matches!(socket.state, NetState::ListenPending { .. })
                    {
                        return Err(format!(
                            "thread {tid} network listen wait targets invalid socket {sock}"
                        ));
                    }
                    Some(*sock)
                }
                BlockReason::NetAccept { sock, .. } => {
                    let Some(socket) = self.net_sockets.get(sock) else {
                        return Err(format!(
                            "thread {tid} blocks on missing network socket {sock}"
                        ));
                    };
                    if socket.kind != NetSocketKind::Stream
                        || !matches!(
                            socket.state,
                            NetState::Listening | NetState::ListenPending { .. }
                        )
                    {
                        return Err(format!(
                            "thread {tid} network accept wait targets invalid socket {sock}"
                        ));
                    }
                    Some(*sock)
                }
                _ => None,
            };
            if let Some(sock) = sock {
                *expected_refs.entry(sock).or_insert(0) += 1;
            }
        }
        let mut queued_children = BTreeSet::new();
        let mut pending_children = BTreeMap::new();
        for (&listener_id, socket) in &self.net_sockets {
            if socket.kind != NetSocketKind::Stream {
                if !socket.accept_queue.is_empty()
                    || socket.pending_accept.is_some()
                    || socket.listener_error.is_some()
                    || socket.listen_backlog != 0
                {
                    return Err(format!(
                        "datagram socket {listener_id} has listener state/queue"
                    ));
                }
                continue;
            }
            for &child_id in &socket.accept_queue {
                if child_id == 0 || child_id == listener_id {
                    return Err(format!(
                        "listener {listener_id} has invalid queued child id {child_id}"
                    ));
                }
                if !queued_children.insert(child_id) {
                    return Err(format!(
                        "network socket {child_id} is queued on more than one listener"
                    ));
                }
                *expected_refs.entry(child_id).or_insert(0) += 1;
            }
            if let Some(pending) = socket.pending_accept {
                if pending.child_socket_id == 0
                    || pending.child_socket_id == listener_id
                    || pending.child_socket_id >= self.next_net_socket_id
                {
                    return Err(format!(
                        "listener {listener_id} has invalid pending accept child id"
                    ));
                }
                if self.net_sockets.contains_key(&pending.child_socket_id) {
                    return Err(format!(
                        "listener {listener_id} pending accept child is already live"
                    ));
                }
                if pending_children
                    .insert(pending.child_socket_id, listener_id)
                    .is_some()
                {
                    return Err(format!(
                        "pending accept child {} is reserved by multiple listeners",
                        pending.child_socket_id
                    ));
                }
            }
        }
        if queued_children
            .iter()
            .any(|child_id| pending_children.contains_key(child_id))
        {
            return Err("pending accept child id is also queued".to_string());
        }
        for (&id, socket) in &self.net_sockets {
            if id == 0 || id >= self.next_net_socket_id {
                return Err(format!(
                    "network socket id {id} is not ahead of next_net_socket_id"
                ));
            }
            if socket.kind == NetSocketKind::Datagram {
                if !socket.accept_queue.is_empty()
                    || socket.pending_accept.is_some()
                    || socket.listener_error.is_some()
                    || socket.listen_backlog != 0
                {
                    return Err(format!("datagram socket {id} has listener state/queue"));
                }
                let expected = expected_refs.get(&id).copied().unwrap_or(0);
                self.net_udp_validate_socket(id, socket, expected)?;
                continue;
            }
            if matches!(socket.state, NetState::Datagram) {
                return Err(format!("stream network socket {id} has Datagram state"));
            }
            if socket.open_request.is_some()
                || socket.bind_request.is_some()
                || socket.inbound_bound
                || !socket.learned_peers.is_empty()
                || socket.udp_bind_error.is_some()
                || !socket.udp_send_queue.is_empty()
                || !socket.udp_recv_queue.is_empty()
                || socket.udp_error.is_some()
            {
                return Err(format!("stream network socket {id} has UDP-only state"));
            }
            if socket.refs == 0 {
                return Err(format!("network socket {id} has no live references"));
            }
            let expected = expected_refs.get(&id).copied().unwrap_or(0);
            let is_queued_child = queued_children.contains(&id);
            if is_queued_child && exposed_net.contains(&id) {
                return Err(format!(
                    "queued accepted child {id} is exposed through a descriptor/epoll"
                ));
            }
            if expected != socket.refs {
                return Err(format!(
                    "network socket {id} reference count {} does not match descriptors/waits/queues {expected}",
                    socket.refs
                ));
            }
            self.net_server_validate_socket(id, socket, expected, is_queued_child)?;
            if socket.send_buf.len() > NET_STREAM_BUFFER_BYTES {
                return Err(format!("network socket {id} send buffer exceeds limit"));
            }
            if socket.recv_buf.len() > NET_STREAM_BUFFER_BYTES {
                return Err(format!("network socket {id} receive buffer exceeds limit"));
            }
            if socket.domain == NetDomain::Ipv4 && socket.v6only {
                return Err(format!("IPv4 network socket {id} has IPV6_V6ONLY set"));
            }
            if let Some(endpoint) = socket.local {
                let canonical = endpoint.canonical();
                if endpoint != canonical {
                    return Err(format!(
                        "network socket {id} local endpoint is not canonical"
                    ));
                }
                endpoint.validate_local().map_err(|err| {
                    format!("network socket {id} local endpoint is invalid: {err}")
                })?;
            }
            if let Some(endpoint) = socket.peer {
                let canonical = endpoint.canonical();
                if endpoint != canonical {
                    return Err(format!(
                        "network socket {id} peer endpoint is not canonical"
                    ));
                }
                endpoint.validate_remote().map_err(|err| {
                    format!("network socket {id} peer endpoint is invalid: {err}")
                })?;
            }
            match &socket.state {
                NetState::Datagram => {
                    return Err(format!("stream network socket {id} has Datagram state"));
                }
                NetState::Unconnected => {
                    if socket.local.is_some()
                        || socket.peer.is_some()
                        || socket.host_attached
                        || !socket.send_buf.is_empty()
                        || !socket.recv_buf.is_empty()
                        || socket.send_request.is_some()
                        || socket.recv_request.is_some()
                        || socket.shutdown_request.is_some()
                        || socket.read_shutdown
                        || socket.write_shutdown
                        || socket.write_shutdown_sent
                        || socket.peer_closed
                        || socket.reset.is_some()
                        || socket.write_error.is_some()
                        || socket.hup
                    {
                        return Err(format!(
                            "unconnected network socket {id} has retained connection state"
                        ));
                    }
                }
                NetState::Connecting { request_id } => {
                    if socket.peer.is_none() || !socket.host_attached {
                        return Err(format!(
                            "connecting network socket {id} lacks peer/host attachment"
                        ));
                    }
                    if socket.local.is_some()
                        || !socket.send_buf.is_empty()
                        || !socket.recv_buf.is_empty()
                        || socket.send_request.is_some()
                        || socket.recv_request.is_some()
                        || socket.shutdown_request.is_some()
                        || socket.read_shutdown
                        || socket.write_shutdown
                        || socket.peer_closed
                        || socket.reset.is_some()
                        || socket.write_error.is_some()
                        || socket.hup
                    {
                        return Err(format!(
                            "connecting network socket {id} has invalid pre-connect state"
                        ));
                    }
                    let request_id = *request_id;
                    let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                        request.request_id() == request_id
                            && request.socket_id() == id
                            && matches!(request, NetworkRequest::Connect { .. })
                    });
                    if !valid {
                        return Err(format!(
                            "connecting network socket {id} lacks matching connect request"
                        ));
                    }
                }
                NetState::Connected => {
                    if socket.peer.is_none() || socket.local.is_none() || !socket.host_attached {
                        return Err(format!(
                            "connected network socket {id} lacks peer/local/host attachment"
                        ));
                    }
                    if socket.write_shutdown && !socket.send_buf.is_empty() && !socket.peer_closed {
                        // Buffered sends may be in flight; fine.
                    }
                    if socket.write_shutdown_sent && !socket.write_shutdown {
                        return Err(format!(
                            "connected network socket {id} sent write shutdown without requesting it"
                        ));
                    }
                    if socket.shutdown_request.is_some() && !socket.write_shutdown {
                        return Err(format!(
                            "connected network socket {id} has shutdown request without write shutdown"
                        ));
                    }
                    if let Some(request_id) = socket.recv_request {
                        let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                            request.request_id() == request_id
                                && request.socket_id() == id
                                && matches!(request, NetworkRequest::Recv { max_len, .. }
                                    if *max_len > 0 && *max_len as usize <= NET_MAX_MESSAGE_BYTES)
                        });
                        if !valid {
                            return Err(format!(
                                "network socket {id} has invalid in-flight recv request"
                            ));
                        }
                    }
                    if let Some(request_id) = socket.send_request {
                        let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                            request.request_id() == request_id
                                && request.socket_id() == id
                                && matches!(request, NetworkRequest::Send { data, .. }
                                    if !data.is_empty()
                                        && data.len() <= NET_STREAM_BUFFER_BYTES
                                        && socket.send_buf.len() >= data.len())
                        });
                        if !valid {
                            return Err(format!(
                                "network socket {id} has invalid in-flight send request"
                            ));
                        }
                    }
                    if let Some(request_id) = socket.shutdown_request {
                        let valid = self.net_requests.get(&request_id).is_some_and(|request| {
                            request.request_id() == request_id
                                && request.socket_id() == id
                                && matches!(request, NetworkRequest::ShutdownWrite { .. })
                        });
                        if !valid {
                            return Err(format!(
                                "network socket {id} has invalid in-flight shutdown request"
                            ));
                        }
                    }
                }
                NetState::Failed { .. } => {
                    if socket.local.is_some()
                        || socket.peer.is_some()
                        || socket.host_attached
                        || !socket.send_buf.is_empty()
                        || !socket.recv_buf.is_empty()
                        || socket.send_request.is_some()
                        || socket.recv_request.is_some()
                        || socket.shutdown_request.is_some()
                        || socket.read_shutdown
                        || socket.write_shutdown
                        || socket.write_shutdown_sent
                        || socket.peer_closed
                        || socket.reset.is_some()
                        || socket.write_error.is_some()
                        || socket.hup
                    {
                        return Err(format!(
                            "failed network socket {id} has retained connection state"
                        ));
                    }
                }
                NetState::Bound
                | NetState::ListenPending { .. }
                | NetState::Listening
                | NetState::ListenFailed { .. }
                | NetState::AcceptedPending => {}
            }
        }
        for (&request_id, request) in &self.net_requests {
            if request_id == 0 || request_id >= self.next_net_request_id {
                return Err(format!(
                    "network request id {request_id} is not ahead of next_net_request_id"
                ));
            }
            if request.request_id() != request_id {
                return Err(format!(
                    "network request map key {request_id} mismatches payload"
                ));
            }
            if request.socket_id() == 0 {
                return Err(format!("network request {request_id} has zero socket id"));
            }
            match request {
                NetworkRequest::UdpOpen { .. }
                | NetworkRequest::UdpSend { .. }
                | NetworkRequest::UdpRecv { .. }
                | NetworkRequest::UdpClose { .. }
                | NetworkRequest::UdpBind { .. } => {
                    self.net_udp_validate_request(request_id, request)?;
                }
                NetworkRequest::Connect {
                    socket_id,
                    endpoint,
                    ..
                } => {
                    let canonical = endpoint.canonical();
                    if *endpoint != canonical {
                        return Err(format!(
                            "network connect request {request_id} is not canonical"
                        ));
                    }
                    endpoint.validate_remote().map_err(|err| {
                        format!("network connect request {request_id} endpoint invalid: {err}")
                    })?;
                    let valid = self.net_sockets.get(socket_id).is_some_and(|socket| {
                        matches!(socket.state, NetState::Connecting { request_id: rid } if rid == request_id)
                    });
                    if !valid {
                        return Err(format!(
                            "network connect request {request_id} lacks matching socket state"
                        ));
                    }
                }
                NetworkRequest::Send {
                    socket_id, data, ..
                } => {
                    if data.is_empty() || data.len() > NET_STREAM_BUFFER_BYTES {
                        return Err(format!(
                            "network send request {request_id} has invalid length"
                        ));
                    }
                    let valid = self
                        .net_sockets
                        .get(socket_id)
                        .is_some_and(|socket| socket.send_request == Some(request_id));
                    if !valid {
                        return Err(format!(
                            "network send request {request_id} lacks matching socket state"
                        ));
                    }
                }
                NetworkRequest::Recv {
                    socket_id, max_len, ..
                } => {
                    if *max_len == 0 || *max_len as usize > NET_STREAM_BUFFER_BYTES {
                        return Err(format!(
                            "network recv request {request_id} has invalid max_len"
                        ));
                    }
                    let valid = self
                        .net_sockets
                        .get(socket_id)
                        .is_some_and(|socket| socket.recv_request == Some(request_id));
                    if !valid {
                        return Err(format!(
                            "network recv request {request_id} lacks matching socket state"
                        ));
                    }
                }
                NetworkRequest::ShutdownWrite { socket_id, .. } => {
                    let valid = self
                        .net_sockets
                        .get(socket_id)
                        .is_some_and(|socket| socket.shutdown_request == Some(request_id));
                    if !valid {
                        return Err(format!(
                            "network shutdown request {request_id} lacks matching socket state"
                        ));
                    }
                }
                NetworkRequest::Close { socket_id, .. } => {
                    if self.net_sockets.contains_key(socket_id) {
                        return Err(format!(
                            "network close request {request_id} still references live socket {socket_id}"
                        ));
                    }
                }
                NetworkRequest::TcpListen { .. } | NetworkRequest::TcpAccept { .. } => {
                    self.net_server_validate_request(request_id, request)?;
                }
            }
        }
        Ok(())
    }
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

pub(crate) fn read_u32_mem(mem: &GuestMemory, addr: u64) -> Result<u32, Errno> {
    let raw = mem.read(addr, 4).map_err(|_| Errno::Fault)?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap_or([0; 4])))
}

pub(crate) fn write_u32_mem(mem: &mut GuestMemory, addr: u64, value: u32) -> Result<(), Errno> {
    mem.write(addr, &value.to_le_bytes())
        .map_err(|_| Errno::Fault)
}

pub(crate) fn parse_timeval_ns(raw: &[u8]) -> Result<u64, Errno> {
    if raw.len() < NET_TIMEOUT_BYTES {
        return Err(Errno::Inval);
    }
    let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
    let usec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
    if !(0..1_000_000).contains(&usec) {
        return Err(Errno::Dom);
    }
    if sec < 0 {
        return Ok(0);
    }
    let sec_ns = (sec as u64).saturating_mul(1_000_000_000);
    Ok(sec_ns.saturating_add((usec as u64).saturating_mul(1_000)))
}

pub(crate) fn encode_timeval_ns(ns: u64) -> [u8; NET_TIMEOUT_BYTES] {
    let sec = (ns / 1_000_000_000).min(i64::MAX as u64) as i64;
    let usec = ((ns % 1_000_000_000) / 1_000) as i64;
    let mut out = [0u8; NET_TIMEOUT_BYTES];
    out[0..8].copy_from_slice(&sec.to_le_bytes());
    out[8..16].copy_from_slice(&usec.to_le_bytes());
    out
}

fn encode_net_sockaddr(domain: NetDomain, endpoint: NetworkEndpoint) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.sockaddr_len());
    match domain {
        NetDomain::Ipv4 => {
            out.extend_from_slice(&(AF_INET as u16).to_le_bytes());
            out.extend_from_slice(&endpoint.port.to_be_bytes());
            let octets = match endpoint.ip {
                NetIp::V4(octets) => octets,
                NetIp::V6(_) => [0; 4],
            };
            out.extend_from_slice(&octets);
            out.extend_from_slice(&[0u8; 8]);
        }
        NetDomain::Ipv6 => {
            out.extend_from_slice(&(AF_INET6 as u16).to_le_bytes());
            out.extend_from_slice(&endpoint.port.to_be_bytes());
            out.extend_from_slice(&[0u8; 4]); // flowinfo
            match endpoint.ip {
                NetIp::V6(octets) => out.extend_from_slice(&octets),
                NetIp::V4(octets) => {
                    out.extend_from_slice(&[0u8; 10]);
                    out.push(0xff);
                    out.push(0xff);
                    out.extend_from_slice(&octets);
                }
            }
            out.extend_from_slice(&[0u8; 4]); // scope id
        }
    }
    out
}

impl Kernel {
    pub(crate) fn net_deadline(&self, timeout_ns: u64) -> Option<u64> {
        (timeout_ns != 0).then(|| self.clock_ns.saturating_add(timeout_ns))
    }

    pub(crate) fn net_epipe(&mut self, no_signal: bool) -> Errno {
        if !no_signal {
            self.active_thread_mut().signal.queue(SIGPIPE);
        }
        Errno::Pipe
    }

    fn parse_net_sockaddr(
        mem: &GuestMemory,
        addr: u64,
        addrlen: u64,
        domain: NetDomain,
    ) -> Result<NetworkEndpoint, Errno> {
        if addr == 0 {
            return Err(Errno::Fault);
        }
        let len = usize::try_from(addrlen).map_err(|_| Errno::Inval)?;
        let min = domain.connect_min_len();
        if len < min {
            return Err(Errno::Inval);
        }
        let read_len = len.min(domain.sockaddr_len());
        let raw = mem.read(addr, read_len).map_err(|_| Errno::Fault)?;
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        match domain {
            NetDomain::Ipv4 => {
                if family != AF_INET as u16 {
                    return Err(Errno::AddrFamilySupport);
                }
                let port = u16::from_be_bytes([raw[2], raw[3]]);
                let ip = NetIp::V4([raw[4], raw[5], raw[6], raw[7]]);
                Ok(NetworkEndpoint::new(ip, port))
            }
            NetDomain::Ipv6 => {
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

    pub(crate) fn write_net_sockaddr_user(
        mem: &mut GuestMemory,
        addr_ptr: u64,
        addrlen_ptr: u64,
        domain: NetDomain,
        endpoint: NetworkEndpoint,
    ) -> Result<(), Errno> {
        if addrlen_ptr == 0 {
            return Err(Errno::Fault);
        }
        let cap = read_u32_mem(mem, addrlen_ptr)? as usize;
        let encoded = encode_net_sockaddr(domain, endpoint);
        let take = cap.min(encoded.len());
        if take > 0 {
            if addr_ptr == 0 {
                return Err(Errno::Fault);
            }
            mem.write(addr_ptr, &encoded[..take])
                .map_err(|_| Errno::Fault)?;
        }
        write_u32_mem(mem, addrlen_ptr, encoded.len() as u32)?;
        Ok(())
    }

    fn net_clear_failed_to_unconnected(&mut self, id: u64) {
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            if matches!(socket.state, NetState::Failed { .. }) {
                socket.state = NetState::Unconnected;
                socket.peer = None;
                socket.local = None;
                socket.host_attached = false;
            }
        }
    }

    pub(crate) fn net_sys_socket(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let domain = match args[0] as u32 {
            AF_INET => NetDomain::Ipv4,
            AF_INET6 => NetDomain::Ipv6,
            _ => return Err(Errno::AddrFamilySupport),
        };
        let typ = args[1] as u32;
        let protocol = args[2] as u32;
        if typ & !(0xf | SOCK_NONBLOCK | dinoe_abi::socket::SOCK_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let raw_kind = typ & 0xf;
        let (kind, expected_proto) = match raw_kind {
            SOCK_STREAM => (NetSocketKind::Stream, IPPROTO_TCP),
            SOCK_DGRAM => (NetSocketKind::Datagram, IPPROTO_UDP),
            _ => return Err(Errno::SockTypeNoSupport),
        };
        if protocol != 0 && protocol != expected_proto {
            return Err(Errno::ProtoNoSupport);
        }
        let total = self.total_net_socket_count();
        if total >= self.limits.max_sockets {
            return Err(Errno::NFile);
        }
        let nonblock = typ & SOCK_NONBLOCK != 0;
        let cloexec = typ & dinoe_abi::socket::SOCK_CLOEXEC != 0;
        let fd = self.alloc_fd_from(0)?;
        let id = self.alloc_net_socket_id();
        let socket = NetSocket::new(domain, kind, nonblock);
        self.net_sockets.insert(id, socket);
        let process = self.active_process_mut();
        process.fds.insert(fd, FdEntry::NetSocket { id });
        if cloexec {
            process.cloexec.insert(fd);
        }
        Ok(SyscallReply::Value(u64::from(fd)))
    }

    pub(crate) fn net_sys_connect(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        if self.net_sockets.get(&id).ok_or(Errno::BadF)?.kind == NetSocketKind::Datagram {
            return self.net_udp_connect(id, args, mem);
        }
        let retry_completed = self.active_thread().net_connect_completed;
        if retry_completed {
            self.active_thread_mut().net_connect_completed = false;
        }
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        if retry_completed {
            match socket.state {
                NetState::Connected => {
                    return Ok(SyscallReply::Value(0));
                }
                NetState::Failed { error } => {
                    self.net_clear_failed_to_unconnected(id);
                    return Err(error.errno());
                }
                _ => {}
            }
        }
        match &socket.state {
            NetState::Datagram => return Err(Errno::BadF),
            NetState::Unconnected => {}
            NetState::Connecting { .. } => return Err(Errno::Already),
            NetState::Connected => return Err(Errno::IsConn),
            NetState::Failed { error } => {
                let error = *error;
                self.net_clear_failed_to_unconnected(id);
                return Err(error.errno());
            }
            NetState::Bound
            | NetState::ListenPending { .. }
            | NetState::ListenFailed { .. }
            | NetState::AcceptedPending => return Err(Errno::Inval),
            NetState::Listening => return Err(Errno::IsConn),
        }
        let parsed = Self::parse_net_sockaddr(mem, args[1], args[2], socket.domain)?;
        if socket.domain == NetDomain::Ipv6 && socket.v6only && parsed.ip.ipv4_mapped().is_some() {
            return Err(Errno::NetUnreach);
        }
        let endpoint = parsed.canonical();
        endpoint.validate_remote().map_err(address_error_errno)?;
        if !self.network_policy.allows(endpoint, NetworkProtocol::Tcp) {
            return Err(Errno::Acces);
        }
        if !self.net_can_attach_host_socket() {
            return Err(Errno::NoBufs);
        }
        let nonblock = socket.nonblock;
        let nodelay = socket.nodelay;
        let keepalive = socket.keepalive;
        let request_id = self.alloc_net_request_id();
        self.net_requests.insert(
            request_id,
            NetworkRequest::Connect {
                request_id,
                socket_id: id,
                endpoint,
                nodelay,
                keepalive,
            },
        );
        let socket = self.net_sockets.get_mut(&id).ok_or(Errno::BadF)?;
        socket.state = NetState::Connecting { request_id };
        socket.peer = Some(endpoint);
        socket.local = None;
        socket.host_attached = true;
        socket.read_shutdown = false;
        socket.write_shutdown = false;
        socket.write_shutdown_sent = false;
        socket.peer_closed = false;
        socket.reset = None;
        socket.write_error = None;
        socket.hup = false;
        socket.send_buf.clear();
        socket.recv_buf.clear();
        socket.send_request = None;
        socket.recv_request = None;
        socket.shutdown_request = None;
        if nonblock {
            return Err(Errno::InProgress);
        }
        self.set_blocked_reason(BlockReason::NetConnect { sock: id });
        Ok(SyscallReply::Blocked)
    }

    pub(crate) fn net_sys_sockname(
        &mut self,
        id: u64,
        peer: bool,
        addr_ptr: u64,
        len_ptr: u64,
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?;
        let domain = socket.domain;
        let endpoint = if peer {
            if socket.kind == NetSocketKind::Datagram {
                socket.peer.ok_or(Errno::NotConn)?
            } else {
                match socket.state {
                    NetState::Connected => socket.peer.ok_or(Errno::NotConn)?,
                    _ => return Err(Errno::NotConn),
                }
            }
        } else {
            socket.local.unwrap_or_else(|| domain.unspecified())
        };
        Self::write_net_sockaddr_user(mem, addr_ptr, len_ptr, domain, endpoint)?;
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn net_sys_shutdown(&mut self, id: u64, how: u32) -> Result<SyscallReply, Errno> {
        if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
            return Err(Errno::Inval);
        }
        if self.net_sockets.get(&id).ok_or(Errno::BadF)?.kind == NetSocketKind::Datagram {
            return self.net_udp_shutdown(id, how);
        }
        let state = self.net_sockets.get(&id).ok_or(Errno::BadF)?.state.clone();
        if matches!(state, NetState::Listening) && how == SHUT_RD {
            return Ok(SyscallReply::Value(0));
        }
        if !matches!(state, NetState::Connected) {
            return Err(Errno::NotConn);
        }
        let socket = self.net_sockets.get_mut(&id).ok_or(Errno::BadF)?;
        if how == SHUT_RD || how == SHUT_RDWR {
            socket.read_shutdown = true;
            socket.recv_buf.clear();
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            socket.write_shutdown = true;
        }
        if how == SHUT_RDWR
            || (socket.read_shutdown && socket.write_shutdown)
            || (socket.write_shutdown && socket.peer_closed)
        {
            socket.hup = true;
        }
        self.net_maybe_enqueue_send(id);
        Ok(SyscallReply::Value(0))
    }

    fn read_sockopt_i32(mem: &GuestMemory, value_ptr: u64, optlen: usize) -> Result<i32, Errno> {
        if optlen < 4 {
            return Err(Errno::Inval);
        }
        if value_ptr == 0 {
            return Err(Errno::Fault);
        }
        let raw = mem.read(value_ptr, 4).map_err(|_| Errno::Fault)?;
        Ok(i32::from_le_bytes(raw.try_into().unwrap_or([0; 4])))
    }

    pub(crate) fn net_sys_setsockopt(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let level = args[1] as u32;
        let option = args[2] as u32;
        let value_ptr = args[3];
        let optlen = usize::try_from(args[4]).map_err(|_| Errno::Inval)?;
        let (domain, kind) = {
            let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?;
            (socket.domain, socket.kind)
        };
        if kind == NetSocketKind::Datagram {
            return self.net_udp_setsockopt(id, level, option, value_ptr, optlen, mem);
        }
        match level {
            SOL_SOCKET => match option {
                SO_REUSEADDR => {
                    let value = Self::read_sockopt_i32(mem, value_ptr, optlen)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        socket.reuseaddr = value != 0;
                    }
                }
                SO_KEEPALIVE => {
                    let value = Self::read_sockopt_i32(mem, value_ptr, optlen)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        socket.keepalive = value != 0;
                    }
                }
                SO_SNDBUF | SO_RCVBUF => {
                    let _ = Self::read_sockopt_i32(mem, value_ptr, optlen)?;
                }
                SO_RCVTIMEO | SO_SNDTIMEO => {
                    if optlen < NET_TIMEOUT_BYTES {
                        return Err(Errno::Inval);
                    }
                    if value_ptr == 0 {
                        return Err(Errno::Fault);
                    }
                    let raw = mem
                        .read(value_ptr, NET_TIMEOUT_BYTES)
                        .map_err(|_| Errno::Fault)?;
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
            IPPROTO_TCP => match option {
                TCP_NODELAY => {
                    let value = Self::read_sockopt_i32(mem, value_ptr, optlen)?;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        socket.nodelay = value != 0;
                    }
                }
                _ => return Err(Errno::NoProtoOpt),
            },
            IPPROTO_IPV6 => {
                if domain != NetDomain::Ipv6 {
                    return Err(Errno::NoProtoOpt);
                }
                match option {
                    IPV6_V6ONLY => {
                        let value = Self::read_sockopt_i32(mem, value_ptr, optlen)?;
                        let state = self.net_sockets.get(&id).ok_or(Errno::BadF)?.state.clone();
                        if matches!(
                            state,
                            NetState::Bound
                                | NetState::ListenPending { .. }
                                | NetState::Listening
                                | NetState::ListenFailed { .. }
                                | NetState::AcceptedPending
                                | NetState::Connecting { .. }
                                | NetState::Connected
                                | NetState::Failed { .. }
                        ) {
                            return Err(Errno::Inval);
                        }
                        if let Some(socket) = self.net_sockets.get_mut(&id) {
                            socket.v6only = value != 0;
                        }
                    }
                    _ => return Err(Errno::NoProtoOpt),
                }
            }
            _ => return Err(Errno::NotSup),
        }
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn net_sys_getsockopt(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let level = args[1] as u32;
        let option = args[2] as u32;
        let value_ptr = args[3];
        let len_ptr = args[4];
        if len_ptr == 0 {
            return Err(Errno::Fault);
        }
        let user_len = read_u32_mem(mem, len_ptr)? as usize;
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        if socket.kind == NetSocketKind::Datagram {
            return self.net_udp_getsockopt(id, level, option, value_ptr, len_ptr, user_len, mem);
        }
        let value: Vec<u8> = match level {
            SOL_SOCKET => match option {
                SO_TYPE => (SOCK_STREAM as i32).to_le_bytes().to_vec(),
                SO_DOMAIN => (socket.domain.code() as i32).to_le_bytes().to_vec(),
                SO_PROTOCOL => (IPPROTO_TCP as i32).to_le_bytes().to_vec(),
                SO_ACCEPTCONN => i32::from(matches!(socket.state, NetState::Listening))
                    .to_le_bytes()
                    .to_vec(),
                SO_SNDBUF | SO_RCVBUF => (NET_STREAM_BUFFER_BYTES as i32).to_le_bytes().to_vec(),
                SO_REUSEADDR => i32::from(socket.reuseaddr).to_le_bytes().to_vec(),
                SO_KEEPALIVE => i32::from(socket.keepalive).to_le_bytes().to_vec(),
                SO_RCVTIMEO => encode_timeval_ns(socket.recv_timeout_ns).to_vec(),
                SO_SNDTIMEO => encode_timeval_ns(socket.send_timeout_ns).to_vec(),
                SO_ERROR => {
                    let mut value = 0i32;
                    let mut rescan = false;
                    if let Some(socket) = self.net_sockets.get_mut(&id) {
                        match socket.state {
                            NetState::Failed { error } => {
                                value = error.errno() as i32;
                                socket.state = NetState::Unconnected;
                                socket.peer = None;
                                socket.local = None;
                                socket.host_attached = false;
                            }
                            NetState::Connected => {
                                if let Some(error) = socket.reset.take() {
                                    value = error.errno() as i32;
                                    socket.peer_closed = true;
                                    socket.hup = true;
                                    socket.recv_buf.clear();
                                }
                            }
                            NetState::ListenFailed { error } => {
                                value = error.errno() as i32;
                                socket.state = NetState::Bound;
                                socket.listen_backlog = 0;
                            }
                            NetState::Listening => {
                                if let Some(error) = socket.listener_error.take() {
                                    value = error.errno() as i32;
                                    rescan = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    if rescan {
                        self.net_enqueue_due_requests();
                    }
                    value.to_le_bytes().to_vec()
                }
                _ => return Err(Errno::NoProtoOpt),
            },
            IPPROTO_TCP => match option {
                TCP_NODELAY => i32::from(socket.nodelay).to_le_bytes().to_vec(),
                _ => return Err(Errno::NoProtoOpt),
            },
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

    /// Linux TCP `recvfrom` does not return a source address: with a non-null
    /// address and length pointer it writes a zero address length; a non-null
    /// address with null length faults; null address succeeds without writes.
    pub(crate) fn net_write_peer_name(
        mem: &mut GuestMemory,
        src_ptr: u64,
        src_len_ptr: u64,
    ) -> Result<(), Errno> {
        if src_ptr == 0 {
            return Ok(());
        }
        if src_len_ptr == 0 {
            return Err(Errno::Fault);
        }
        write_u32_mem(mem, src_len_ptr, 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn net_socket_send_io(
        &mut self,
        id: u64,
        buf: u64,
        count: u64,
        flags: u32,
        dest_ptr: u64,
        dest_len: u64,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if self.net_sockets.get(&id).ok_or(Errno::BadF)?.kind == NetSocketKind::Datagram {
            return self.net_udp_send_io(id, buf, count, flags, dest_ptr, dest_len, mem);
        }
        if flags & MSG_OOB != 0 {
            return Err(Errno::Inval);
        }
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let nonblock = socket.nonblock || flags & MSG_DONTWAIT != 0;
        let no_signal = flags & MSG_NOSIGNAL != 0;
        match &socket.state {
            NetState::Datagram => return Err(Errno::NotConn),
            NetState::Unconnected => return Err(self.net_epipe(no_signal)),
            NetState::Failed { error } | NetState::ListenFailed { error } => {
                return Err(error.errno());
            }
            NetState::Connecting { .. } => {
                if nonblock {
                    return Err(Errno::Again);
                }
                return Ok(IoOutcome::Blocked(BlockReason::NetConnect { sock: id }));
            }
            NetState::Bound
            | NetState::ListenPending { .. }
            | NetState::Listening
            | NetState::AcceptedPending => return Err(self.net_epipe(no_signal)),
            NetState::Connected => {}
        }
        if dest_ptr != 0 && dest_len != 0 {
            return Err(Errno::IsConn);
        }
        if let Some(error) = socket.write_error {
            return Err(error.errno());
        }
        if socket.write_shutdown || socket.hup || socket.reset.is_some() {
            return Err(self.net_epipe(no_signal));
        }
        if timed_out {
            return Err(Errno::Again);
        }
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        if want == 0 {
            return Ok(IoOutcome::Done(0));
        }
        let data = if buf == 0 {
            return Err(Errno::Fault);
        } else {
            mem.read(buf, want).map_err(|_| Errno::Fault)?
        };
        let free = socket.send_free();
        let atomic = want <= NET_STREAM_BUFFER_BYTES;
        let deadline = self.net_deadline(socket.send_timeout_ns);
        if atomic && free < want && !nonblock {
            let reason = BlockReason::NetWrite {
                sock: id,
                needed: want,
                deadline,
            };
            return Ok(IoOutcome::Blocked(reason));
        }
        if free == 0 {
            if nonblock {
                return Err(Errno::Again);
            }
            let reason = BlockReason::NetWrite {
                sock: id,
                needed: 1,
                deadline,
            };
            return Ok(IoOutcome::Blocked(reason));
        }
        let take = want.min(free);
        if let Some(socket) = self.net_sockets.get_mut(&id) {
            socket.send_buf.extend(data[..take].iter().copied());
        }
        self.net_maybe_enqueue_send(id);
        Ok(IoOutcome::Done(take as u64))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn net_socket_recv_io(
        &mut self,
        id: u64,
        buf: u64,
        count: u64,
        flags: u32,
        src_ptr: u64,
        src_len_ptr: u64,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if self.net_sockets.get(&id).ok_or(Errno::BadF)?.kind == NetSocketKind::Datagram {
            return self.net_udp_recv_io(id, buf, count, flags, src_ptr, src_len_ptr, mem);
        }
        if flags & MSG_OOB != 0 {
            return Err(Errno::Inval);
        }
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let nonblock = socket.nonblock || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let waitall = flags & MSG_WAITALL != 0;
        let _ = flags & MSG_TRUNC;
        match &socket.state {
            NetState::Datagram => return Err(Errno::NotConn),
            NetState::Unconnected
            | NetState::Bound
            | NetState::ListenPending { .. }
            | NetState::Listening
            | NetState::AcceptedPending => return Err(Errno::NotConn),
            NetState::Failed { error } | NetState::ListenFailed { error } => {
                return Err(error.errno());
            }
            NetState::Connecting { .. } => {
                if nonblock {
                    return Err(Errno::Again);
                }
                return Ok(IoOutcome::Blocked(BlockReason::NetConnect { sock: id }));
            }
            NetState::Connected => {}
        }
        if let Some(error) = socket.reset {
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.reset = None;
                socket.peer_closed = true;
                socket.hup = true;
                socket.recv_buf.clear();
            }
            return Err(error.errno());
        }
        if socket.read_shutdown {
            Self::net_write_peer_name(mem, src_ptr, src_len_ptr)?;
            return Ok(IoOutcome::Done(0));
        }
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        if want == 0 {
            return Ok(IoOutcome::Done(0));
        }
        let avail = socket.recv_buf.len();
        let wait_target = want.min(NET_STREAM_BUFFER_BYTES);
        if waitall && !peek && !nonblock && !socket.peer_closed && avail < wait_target && !timed_out
        {
            self.net_maybe_enqueue_recv(id);
            let deadline = self.net_deadline(socket.recv_timeout_ns);
            return Ok(IoOutcome::Blocked(BlockReason::NetRead {
                sock: id,
                needed: wait_target,
                deadline,
            }));
        }
        if avail == 0 {
            if socket.peer_closed {
                Self::net_write_peer_name(mem, src_ptr, src_len_ptr)?;
                return Ok(IoOutcome::Done(0));
            }
            if timed_out {
                return Err(Errno::Again);
            }
            self.net_maybe_enqueue_recv(id);
            if nonblock {
                return Err(Errno::Again);
            }
            let deadline = self.net_deadline(socket.recv_timeout_ns);
            return Ok(IoOutcome::Blocked(BlockReason::NetRead {
                sock: id,
                needed: 1,
                deadline,
            }));
        }
        let take = want.min(avail);
        if buf == 0 {
            return Err(Errno::Fault);
        }
        let data: Vec<u8> = socket.recv_buf.iter().take(take).copied().collect();
        mem.write(buf, &data).map_err(|_| Errno::Fault)?;
        Self::net_write_peer_name(mem, src_ptr, src_len_ptr)?;
        if !peek {
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.recv_buf.drain(..take);
            }
            self.net_maybe_enqueue_recv(id);
        }
        Ok(IoOutcome::Done(take as u64))
    }

    pub(crate) fn net_socket_writev_io(
        &mut self,
        id: u64,
        iov: u64,
        count: usize,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if self.net_sockets.get(&id).ok_or(Errno::BadF)?.kind == NetSocketKind::Datagram {
            return self.net_udp_writev_io(id, iov, count, mem);
        }
        let mut total = 0u64;
        for index in 0..count {
            let (base, len) = read_iovec_entry(mem, iov, index)?;
            if len == 0 {
                continue;
            }
            match self.net_socket_send_io(id, base, len, 0, 0, 0, mem) {
                Ok(IoOutcome::Done(0)) => break,
                Ok(IoOutcome::Done(n)) => {
                    total = total.saturating_add(n);
                    if n < len {
                        break;
                    }
                }
                Ok(IoOutcome::Blocked(reason)) => {
                    return if total > 0 {
                        Ok(IoOutcome::Done(total))
                    } else {
                        Ok(IoOutcome::Blocked(reason))
                    };
                }
                Err(err) => {
                    return if total > 0 {
                        Ok(IoOutcome::Done(total))
                    } else {
                        Err(err)
                    };
                }
            }
        }
        Ok(IoOutcome::Done(total))
    }

    pub(crate) fn net_socket_readv_io(
        &mut self,
        id: u64,
        iov: u64,
        count: usize,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if self.net_sockets.get(&id).ok_or(Errno::BadF)?.kind == NetSocketKind::Datagram {
            return self.net_udp_readv_io(id, iov, count, mem);
        }
        let timed_out = self.active_thread().retry_timed_out;
        if timed_out {
            self.active_thread_mut().retry_timed_out = false;
        }
        let socket = self.net_sockets.get(&id).ok_or(Errno::BadF)?.clone();
        match &socket.state {
            NetState::Datagram => return Err(Errno::NotConn),
            NetState::Unconnected
            | NetState::Bound
            | NetState::ListenPending { .. }
            | NetState::Listening
            | NetState::AcceptedPending => return Err(Errno::NotConn),
            NetState::Failed { error } | NetState::ListenFailed { error } => {
                return Err(error.errno());
            }
            NetState::Connecting { .. } => {
                if socket.nonblock {
                    return Err(Errno::Again);
                }
                return Ok(IoOutcome::Blocked(BlockReason::NetConnect { sock: id }));
            }
            NetState::Connected => {}
        }
        if let Some(error) = socket.reset {
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.reset = None;
                socket.peer_closed = true;
                socket.hup = true;
                socket.recv_buf.clear();
            }
            return Err(error.errno());
        }
        if socket.read_shutdown {
            return Ok(IoOutcome::Done(0));
        }
        if socket.recv_buf.is_empty() {
            if socket.peer_closed {
                return Ok(IoOutcome::Done(0));
            }
            if timed_out {
                return Err(Errno::Again);
            }
            self.net_maybe_enqueue_recv(id);
            if socket.nonblock {
                return Err(Errno::Again);
            }
            let deadline = self.net_deadline(socket.recv_timeout_ns);
            return Ok(IoOutcome::Blocked(BlockReason::NetRead {
                sock: id,
                needed: 1,
                deadline,
            }));
        }
        let _ = iovec_total(mem, iov, count)?;
        let mut remaining: Vec<u8> = socket.recv_buf.iter().copied().collect();
        let mut written = 0usize;
        for index in 0..count {
            if remaining.is_empty() {
                break;
            }
            let (base, len) = read_iovec_entry(mem, iov, index)?;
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
            remaining.drain(..take);
            written += take;
        }
        if written > 0 {
            if let Some(socket) = self.net_sockets.get_mut(&id) {
                socket.recv_buf.drain(..written);
            }
            self.net_maybe_enqueue_recv(id);
        }
        Ok(IoOutcome::Done(written as u64))
    }

    pub(crate) fn net_sys_sendto(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let outcome =
            self.net_socket_send_io(id, args[1], args[2], args[3] as u32, args[4], args[5], mem)?;
        match outcome {
            IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
            IoOutcome::Blocked(reason) => {
                self.set_blocked_reason(reason);
                Ok(SyscallReply::Blocked)
            }
        }
    }

    pub(crate) fn net_sys_recvfrom(
        &mut self,
        id: u64,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let outcome =
            self.net_socket_recv_io(id, args[1], args[2], args[3] as u32, args[4], args[5], mem)?;
        match outcome {
            IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
            IoOutcome::Blocked(reason) => {
                self.set_blocked_reason(reason);
                Ok(SyscallReply::Blocked)
            }
        }
    }

    pub(crate) fn net_socket_poll_revents(&self, id: u64, events: i16) -> i16 {
        let Some(socket) = self.net_sockets.get(&id) else {
            return POLLERR;
        };
        if socket.kind == NetSocketKind::Datagram {
            return self.net_udp_poll_revents(socket, events);
        }
        if matches!(
            socket.state,
            NetState::Bound
                | NetState::ListenPending { .. }
                | NetState::Listening
                | NetState::ListenFailed { .. }
                | NetState::AcceptedPending
        ) {
            return self.net_listener_poll_revents(socket, events);
        }
        let want_in = events & POLLIN != 0;
        let want_out = events & POLLOUT != 0;
        let want_rdhup = events & POLLRDHUP != 0;
        let mut out = 0i16;
        match socket.state {
            NetState::Datagram
            | NetState::Bound
            | NetState::ListenPending { .. }
            | NetState::Listening
            | NetState::ListenFailed { .. }
            | NetState::AcceptedPending => return self.net_listener_poll_revents(socket, events),
            NetState::Unconnected => {
                if want_out {
                    out |= POLLOUT;
                }
                out |= POLLHUP;
            }
            NetState::Connecting { .. } => {}
            NetState::Failed { .. } => {
                out |= POLLERR | POLLHUP;
                if want_in {
                    out |= POLLIN;
                }
                if want_out {
                    out |= POLLOUT;
                }
                if want_rdhup {
                    out |= POLLRDHUP;
                }
            }
            NetState::Connected => {
                if socket.reset.is_some() {
                    out |= POLLERR | POLLHUP;
                    if want_in {
                        out |= POLLIN;
                    }
                    if want_out {
                        out |= POLLOUT;
                    }
                    if want_rdhup {
                        out |= POLLRDHUP;
                    }
                } else {
                    if socket.write_error.is_some() {
                        out |= POLLERR;
                    }
                    if want_in
                        && (!socket.recv_buf.is_empty()
                            || socket.peer_closed
                            || socket.read_shutdown)
                    {
                        out |= POLLIN;
                    }
                    if want_out && (socket.send_free() > 0 || socket.write_shutdown || socket.hup) {
                        out |= POLLOUT;
                    }
                    if want_rdhup && (socket.peer_closed || socket.read_shutdown) {
                        out |= POLLRDHUP;
                    }
                    if socket.hup
                        || (socket.write_shutdown && (socket.read_shutdown || socket.peer_closed))
                    {
                        out |= POLLHUP;
                    }
                }
            }
        }
        out
    }

    /// Apply one host transport completion. Stale completion ids (for requests
    /// cancelled by close) return `Ok(false)`; malformed or mismatched
    /// completions return an error without mutating state.
    ///
    /// # Errors
    ///
    /// Returns a message for unknown future ids or malformed/mismatched
    /// completions.
    pub fn complete_network_request(
        &mut self,
        completion: NetworkCompletion,
    ) -> Result<bool, String> {
        let request_id = completion.request_id();
        if request_id == 0 || request_id >= self.next_net_request_id {
            return Err(format!("unknown network request id {request_id}"));
        }
        let Some(request) = self.net_requests.get(&request_id).cloned() else {
            return Ok(false);
        };
        if matches!(
            request,
            NetworkRequest::UdpOpen { .. }
                | NetworkRequest::UdpSend { .. }
                | NetworkRequest::UdpRecv { .. }
                | NetworkRequest::UdpClose { .. }
                | NetworkRequest::UdpBind { .. }
        ) {
            return self.net_udp_complete_request(request_id, &request, completion);
        }
        if matches!(
            request,
            NetworkRequest::TcpListen { .. } | NetworkRequest::TcpAccept { .. }
        ) {
            return self.net_server_complete_request(request_id, &request, completion);
        }
        // Validate completion against request before removing/mutating state.
        match (&request, &completion) {
            (
                NetworkRequest::Connect {
                    endpoint,
                    socket_id,
                    ..
                },
                NetworkCompletion::Connect {
                    result: Ok(local), ..
                },
            ) => {
                if local.canonical() != *local {
                    return Err("connect completion local endpoint is not canonical".to_string());
                }
                local
                    .validate_local()
                    .map_err(|err| format!("invalid connect local endpoint: {err}"))?;
                let req_is_v4 = matches!(endpoint.ip, NetIp::V4(_));
                let local_is_v4 = matches!(local.ip, NetIp::V4(_));
                if req_is_v4 != local_is_v4 {
                    return Err(format!(
                        "connect completion local family does not match socket {socket_id}"
                    ));
                }
            }
            (NetworkRequest::Connect { .. }, NetworkCompletion::Connect { result: Err(_), .. }) => {
            }
            (
                NetworkRequest::Send { data, .. },
                NetworkCompletion::Send {
                    result: Ok(bytes), ..
                },
            ) => {
                if *bytes == 0 || *bytes as usize > data.len() {
                    return Err(format!(
                        "send completion length {bytes} exceeds request {} bytes",
                        data.len()
                    ));
                }
            }
            (NetworkRequest::Send { .. }, NetworkCompletion::Send { result: Err(_), .. }) => {}
            (
                NetworkRequest::Recv { max_len, .. },
                NetworkCompletion::Recv {
                    result: Ok(Some(data)),
                    ..
                },
            ) => {
                if data.is_empty() || data.len() > *max_len as usize {
                    return Err(format!(
                        "recv completion length {} exceeds request max_len {max_len}",
                        data.len()
                    ));
                }
            }
            (
                NetworkRequest::Recv { .. },
                NetworkCompletion::Recv {
                    result: Ok(None), ..
                },
            ) => {}
            (NetworkRequest::Recv { .. }, NetworkCompletion::Recv { result: Err(_), .. }) => {}
            (NetworkRequest::ShutdownWrite { .. }, NetworkCompletion::ShutdownWrite { .. }) => {}
            (NetworkRequest::Close { .. }, NetworkCompletion::Close { .. }) => {}
            _ => {
                return Err(format!(
                    "completion does not match pending network request {request_id}"
                ));
            }
        }
        self.net_requests.remove(&request_id);
        let completed = match (request, completion) {
            (NetworkRequest::Close { .. }, NetworkCompletion::Close { .. }) => true,
            (
                NetworkRequest::Connect {
                    socket_id,
                    endpoint,
                    ..
                },
                NetworkCompletion::Connect { result, .. },
            ) => {
                if let Some(socket) = self.net_sockets.get_mut(&socket_id) {
                    if matches!(socket.state, NetState::Connecting { request_id: rid } if rid == request_id)
                    {
                        match result {
                            Ok(local) => {
                                socket.state = NetState::Connected;
                                socket.local = Some(local);
                                socket.peer = Some(endpoint);
                                socket.host_attached = true;
                            }
                            Err(error) => {
                                socket.state = NetState::Failed { error };
                                socket.local = None;
                                socket.peer = None;
                                socket.host_attached = false;
                            }
                        }
                    }
                }
                true
            }
            (NetworkRequest::Send { socket_id, .. }, NetworkCompletion::Send { result, .. }) => {
                if let Some(socket) = self.net_sockets.get_mut(&socket_id) {
                    if socket.send_request == Some(request_id) {
                        socket.send_request = None;
                        match result {
                            Ok(bytes) => {
                                let bytes = bytes as usize;
                                socket.send_buf.drain(..bytes);
                            }
                            Err(error) => {
                                // Write-side failures must not poison the read
                                // side or discard already-delivered recv data.
                                socket.write_error = Some(error);
                                socket.send_buf.clear();
                            }
                        }
                    }
                }
                true
            }
            (NetworkRequest::Recv { socket_id, .. }, NetworkCompletion::Recv { result, .. }) => {
                if let Some(socket) = self.net_sockets.get_mut(&socket_id) {
                    if socket.recv_request == Some(request_id) {
                        socket.recv_request = None;
                        match result {
                            Ok(Some(data)) => {
                                if !socket.read_shutdown
                                    && socket.reset.is_none()
                                    && matches!(socket.state, NetState::Connected)
                                {
                                    let free = socket.recv_free();
                                    let take = data.len().min(free);
                                    socket.recv_buf.extend(data[..take].iter().copied());
                                }
                            }
                            Ok(None) => {
                                if !socket.read_shutdown {
                                    socket.peer_closed = true;
                                }
                            }
                            Err(error) => {
                                if !socket.read_shutdown {
                                    socket.reset = Some(error);
                                    socket.peer_closed = true;
                                    socket.hup = true;
                                    socket.recv_buf.clear();
                                }
                            }
                        }
                    }
                }
                true
            }
            (
                NetworkRequest::ShutdownWrite { socket_id, .. },
                NetworkCompletion::ShutdownWrite { result, .. },
            ) => {
                if let Some(socket) = self.net_sockets.get_mut(&socket_id) {
                    if socket.shutdown_request == Some(request_id) {
                        socket.shutdown_request = None;
                        match result {
                            Ok(()) => {
                                socket.write_shutdown_sent = true;
                            }
                            Err(error) => {
                                socket.write_error = Some(error);
                                socket.hup = true;
                            }
                        }
                    }
                }
                true
            }
            _ => false,
        };
        if completed {
            self.net_enqueue_due_requests();
        }
        Ok(completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    #[test]
    fn mapped_addresses_canonicalize_and_policy_matches_canonical_form() {
        let mapped = NetworkEndpoint::from_ip(v6("::ffff:127.0.0.1"), 8080);
        assert_eq!(mapped.ip, NetIp::V4([127, 0, 0, 1]));
        let raw = NetworkEndpoint::new(
            NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
            8080,
        );
        assert_eq!(raw.canonical(), mapped);
        // Policy construction accepts IPv4-mapped IPv6 input and canonicalizes it.
        let mapped_policy = NetworkPolicy::new()
            .allow_tcp(v6("::ffff:127.0.0.1"), 8080)
            .unwrap();
        assert!(mapped_policy.allows(mapped, NetworkProtocol::Tcp));
        let policy = NetworkPolicy::new()
            .allow_tcp(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert!(policy.allows(raw, NetworkProtocol::Tcp));
        assert!(policy.allows(mapped, NetworkProtocol::Tcp));
        assert!(!policy.allows(
            NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 8081),
            NetworkProtocol::Tcp
        ));
    }

    #[test]
    fn policy_is_default_deny_bounded_deduplicated_and_sorted() {
        assert!(NetworkPolicy::new().is_empty());
        let a = v4(192, 0, 2, 10);
        let b = v4(198, 51, 100, 7);
        let mut policy = NetworkPolicy::new();
        for _ in 0..NET_MAX_POLICY_ENTRIES {
            let octet = (policy.len() + 1) as u8;
            policy = policy.allow_tcp(v4(10, 0, 0, octet), 443).unwrap();
        }
        assert_eq!(policy.len(), NET_MAX_POLICY_ENTRIES);
        let err = policy.clone().allow_tcp(v4(10, 0, 1, 1), 443).unwrap_err();
        assert!(matches!(err, NetworkPolicyError::TooManyEntries));
        let err = policy.clone().allow_udp(v4(10, 0, 1, 1), 443).unwrap_err();
        assert!(matches!(err, NetworkPolicyError::TooManyEntries));
        let dup = policy.allow_tcp(v4(10, 0, 0, 1), 443).unwrap();
        assert_eq!(dup.len(), NET_MAX_POLICY_ENTRIES);
        let p2 = NetworkPolicy::new()
            .allow_tcp(b, 80)
            .unwrap()
            .allow_udp(b, 80)
            .unwrap()
            .allow_tcp(a, 443)
            .unwrap()
            .allow_udp(a, 443)
            .unwrap()
            .allow_tcp(b, 80)
            .unwrap();
        let entries: Vec<_> = p2.entries().copied().collect();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].endpoint, NetworkEndpoint::from_ip(a, 443));
        assert_eq!(entries[1].endpoint, NetworkEndpoint::from_ip(a, 443));
        assert_eq!(entries[2].endpoint, NetworkEndpoint::from_ip(b, 80));
        assert_eq!(entries[3].endpoint, NetworkEndpoint::from_ip(b, 80));
        assert!(entries[0].endpoint < entries[2].endpoint);
        assert_eq!(entries[0].protocol, NetworkProtocol::Tcp);
        assert_eq!(entries[1].protocol, NetworkProtocol::Udp);
        assert_eq!(p2.validate(), Ok(()));
        assert!(!p2.allows(
            NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 80),
            NetworkProtocol::Tcp
        ));
    }

    #[test]
    fn invalid_remote_and_local_endpoints_are_rejected() {
        for (ip, port, expected) in [
            (v4(127, 0, 0, 1), 0, NetworkAddressError::PortZero),
            (v4(0, 0, 0, 0), 80, NetworkAddressError::Unspecified),
            (v6("::"), 80, NetworkAddressError::Unspecified),
            (v4(224, 0, 0, 1), 80, NetworkAddressError::Multicast),
            (v6("ff02::1"), 80, NetworkAddressError::Multicast),
            (v4(255, 255, 255, 255), 80, NetworkAddressError::Broadcast),
            (v6("fe80::1"), 80, NetworkAddressError::Ipv6LinkLocal),
        ] {
            assert_eq!(
                NetworkEndpoint::from_ip(ip, port)
                    .validate_remote()
                    .unwrap_err(),
                expected,
                "{ip} {port}"
            );
            assert_eq!(
                NetworkPolicy::new().allow_tcp(ip, port).unwrap_err(),
                NetworkPolicyError::InvalidEndpoint(expected)
            );
            assert_eq!(
                NetworkPolicy::new().allow_udp(ip, port).unwrap_err(),
                NetworkPolicyError::InvalidEndpoint(expected)
            );
        }
        // Explicitly allowed loopback/private/IPv4 link-local destinations.
        for ip in [v4(127, 0, 0, 1), v4(10, 0, 0, 1), v4(169, 254, 169, 254)] {
            NetworkPolicy::new().allow_tcp(ip, 80).unwrap();
            NetworkPolicy::new().allow_udp(ip, 80).unwrap();
        }
        assert!(
            NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 1)
                .validate_local()
                .is_ok()
        );
        assert_eq!(
            NetworkEndpoint::new(NetIp::V4([0, 0, 0, 0]), 1)
                .validate_local()
                .unwrap_err(),
            NetworkAddressError::Unspecified
        );
        // UDP local endpoints may be wildcard unspecified with an assigned port.
        assert_eq!(
            NetworkEndpoint::new(NetIp::V4([0, 0, 0, 0]), 40000).validate_udp_local(),
            Ok(())
        );
        assert_eq!(
            NetworkEndpoint::new(NetIp::V6([0; 16]), 40000).validate_udp_local(),
            Ok(())
        );
        assert_eq!(
            NetworkEndpoint::new(NetIp::V4([0, 0, 0, 0]), 0)
                .validate_udp_local()
                .unwrap_err(),
            NetworkAddressError::PortZero
        );
        assert_eq!(
            NetworkEndpoint::new(NetIp::V4([224, 0, 0, 1]), 53)
                .validate_udp_local()
                .unwrap_err(),
            NetworkAddressError::Multicast
        );
        assert_eq!(
            NetworkEndpoint::new(
                NetIp::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                53
            )
            .validate_udp_local()
            .unwrap_err(),
            NetworkAddressError::Ipv6LinkLocal
        );
    }

    #[test]
    fn deserialized_noncanonical_or_invalid_policy_is_rejected() {
        let mapped = NetworkRule {
            endpoint: NetworkEndpoint::new(
                NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4]),
                80,
            ),
            protocol: NetworkProtocol::Tcp,
            direction: NetworkDirection::Outbound,
        };
        let mut rules = std::collections::BTreeSet::new();
        rules.insert(mapped);
        let policy = NetworkPolicy { rules };
        assert!(policy.validate().unwrap_err().contains("not canonical"));

        let mut rules = std::collections::BTreeSet::new();
        rules.insert(NetworkRule {
            endpoint: NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 0),
            protocol: NetworkProtocol::Tcp,
            direction: NetworkDirection::Outbound,
        });
        assert!(
            NetworkPolicy { rules }
                .validate()
                .unwrap_err()
                .contains("invalid")
        );

        let mut rules = std::collections::BTreeSet::new();
        rules.insert(NetworkRule {
            endpoint: NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 80),
            protocol: NetworkProtocol::Udp,
            direction: NetworkDirection::Inbound,
        });
        assert_eq!(NetworkPolicy { rules }.validate(), Ok(()));
    }

    #[test]
    fn inbound_policy_is_exact_default_deny_and_direction_separated() {
        let local = NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 8080);
        let policy = NetworkPolicy::new()
            .allow_tcp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert!(policy.allows_tcp_inbound(local));
        assert!(!policy.allows(local, NetworkProtocol::Tcp));
        assert!(!policy.allows(local, NetworkProtocol::Udp));
        assert!(policy.validate().is_ok());

        let outbound = NetworkPolicy::new()
            .allow_tcp(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert!(!outbound.allows_tcp_inbound(local));
        assert!(outbound.allows(local, NetworkProtocol::Tcp));

        let mapped = NetworkPolicy::new()
            .allow_tcp_inbound(v6("::ffff:127.0.0.1"), 8080)
            .unwrap();
        assert_eq!(
            mapped.entries().next().unwrap().endpoint,
            NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 8080)
        );
        assert!(mapped.allows_tcp_inbound(local));
        assert!(!mapped.allows(local, NetworkProtocol::Tcp));

        let udp = NetworkPolicy::new()
            .allow_udp(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert!(!udp.allows_tcp_inbound(local));
        assert!(!udp.allows_udp_inbound(local));
        assert!(udp.allows(local, NetworkProtocol::Udp));

        let udp_inbound = NetworkPolicy::new()
            .allow_udp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert!(udp_inbound.allows_udp_inbound(local));
        assert!(!udp_inbound.allows_tcp_inbound(local));
        assert!(!udp_inbound.allows(local, NetworkProtocol::Tcp));
        assert!(!udp_inbound.allows(local, NetworkProtocol::Udp));
        assert!(udp_inbound.validate().is_ok());

        let tcp_inbound = NetworkPolicy::new()
            .allow_tcp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert!(!tcp_inbound.allows_udp_inbound(local));
        let both_inbound = tcp_inbound
            .clone()
            .allow_udp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert_eq!(both_inbound.len(), 2);
        assert!(both_inbound.allows_tcp_inbound(local));
        assert!(both_inbound.allows_udp_inbound(local));
        assert!(both_inbound.validate().is_ok());
        let mapped_udp_inbound = NetworkPolicy::new()
            .allow_udp_inbound(v6("::ffff:127.0.0.1"), 8080)
            .unwrap();
        assert_eq!(
            mapped_udp_inbound.entries().next().unwrap().endpoint,
            NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 8080)
        );
        assert!(mapped_udp_inbound.allows_udp_inbound(local));
        assert!(
            !mapped_udp_inbound
                .allows_udp_inbound(NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 8081))
        );
        assert!(!mapped_udp_inbound.allows(local, NetworkProtocol::Udp));

        let mut combined = NetworkPolicy::new();
        for octet in 1..=32u8 {
            combined = combined.allow_tcp(v4(10, 0, 0, octet), 443).unwrap();
            combined = combined.allow_udp(v4(10, 0, 1, octet), 443).unwrap();
        }
        assert_eq!(combined.len(), 64);
        assert!(matches!(
            combined.clone().allow_tcp_inbound(v4(127, 0, 0, 1), 8080),
            Err(NetworkPolicyError::TooManyEntries)
        ));
        assert!(matches!(
            combined.clone().allow_tcp_inbound(v4(10, 0, 0, 1), 443),
            Err(NetworkPolicyError::TooManyEntries)
        ));
        let mut dedup = NetworkPolicy::new()
            .allow_tcp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap()
            .allow_tcp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        assert_eq!(dedup.len(), 1);
        dedup = dedup.allow_tcp_inbound(v4(127, 0, 0, 1), 8081).unwrap();
        assert_eq!(dedup.len(), 2);
        let entries: Vec<_> = dedup.entries().copied().collect();
        assert_eq!(entries[0].direction, NetworkDirection::Inbound);

        let ordered = NetworkPolicy::new()
            .allow_tcp(v4(127, 0, 0, 1), 8080)
            .unwrap()
            .allow_tcp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        let entries: Vec<_> = ordered.entries().copied().collect();
        assert_eq!(entries[0].direction, NetworkDirection::Outbound);
        assert_eq!(entries[1].direction, NetworkDirection::Inbound);

        assert!(matches!(
            combined.clone().allow_udp_inbound(v4(127, 0, 0, 1), 8080),
            Err(NetworkPolicyError::TooManyEntries)
        ));
        for (ip, port, expected) in [
            (v4(0, 0, 0, 0), 80, NetworkAddressError::Unspecified),
            (v6("::"), 80, NetworkAddressError::Unspecified),
            (v4(127, 0, 0, 1), 0, NetworkAddressError::PortZero),
            (v4(224, 0, 0, 1), 80, NetworkAddressError::Multicast),
            (v4(255, 255, 255, 255), 80, NetworkAddressError::Broadcast),
            (v6("ff02::1"), 80, NetworkAddressError::Multicast),
            (v6("fe80::1"), 80, NetworkAddressError::Ipv6LinkLocal),
        ] {
            assert_eq!(
                NetworkPolicy::new()
                    .allow_tcp_inbound(ip, port)
                    .unwrap_err(),
                NetworkPolicyError::InvalidEndpoint(expected),
                "tcp {ip}:{port}"
            );
            assert_eq!(
                NetworkPolicy::new()
                    .allow_udp_inbound(ip, port)
                    .unwrap_err(),
                NetworkPolicyError::InvalidEndpoint(expected),
                "udp {ip}:{port}"
            );
        }
    }

    #[test]
    fn net_error_codes_and_errnos_are_stable() {
        let all = [
            (NetError::Denied, 1, Errno::Acces),
            (NetError::Refused, 2, Errno::ConnRefused),
            (NetError::TimedOut, 3, Errno::TimedOut),
            (NetError::Unreachable, 4, Errno::NetUnreach),
            (NetError::HostUnreachable, 5, Errno::HostUnreach),
            (NetError::Reset, 6, Errno::ConnReset),
            (NetError::Aborted, 7, Errno::ConnAborted),
            (NetError::AddrNotAvail, 8, Errno::AddrNotAvail),
            (NetError::NoBuffer, 9, Errno::NoBufs),
            (NetError::Other, 10, Errno::Io),
            (NetError::BrokenPipe, 11, Errno::Pipe),
            (NetError::MessageTooLarge, 12, Errno::MsgSize),
            (NetError::AddrInUse, 13, Errno::AddrInUse),
        ];
        for (err, code, errno) in all {
            assert_eq!(err.code(), code);
            assert_eq!(NetError::from_code(code), Some(err));
            assert_eq!(err.errno(), errno);
        }
        assert_eq!(NetError::from_code(0), None);
        assert_eq!(NetError::from_code(14), None);
    }

    #[test]
    fn mapped_helpers_and_roundtrips() {
        let mapped = NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 9]);
        assert_eq!(mapped.ipv4_mapped(), Some([192, 168, 1, 9]));
        assert_eq!(mapped.to_canonical(), NetIp::V4([192, 168, 1, 9]));
        let not_mapped = NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 1, 2, 3, 4]);
        assert_eq!(not_mapped.ipv4_mapped(), None);
        assert_eq!(not_mapped.to_canonical(), not_mapped);
        let ep = NetworkEndpoint::new(NetIp::V4([1, 2, 3, 4]), 443);
        assert_eq!(ep.to_socket_addr().port(), 443);
        assert!(matches!(NetIp::from_ip(v6("::1")), NetIp::V6(_)));
    }
    #[test]
    fn validation_rejects_corrupt_network_state_and_policy() {
        use crate::vfs::MemFs;
        let mut k = Kernel::new(
            MemFs::with_default_devices(),
            Vec::new(),
            0x4_0000,
            crate::Limits::default(),
            1,
        );
        // Policy validation catches oversized/invalid deserialized rule sets.
        let mut invalid = NetworkPolicy::new();
        invalid.rules.insert(NetworkRule {
            endpoint: NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 0),
            protocol: NetworkProtocol::Tcp,
            direction: NetworkDirection::Outbound,
        });
        assert!(invalid.validate().unwrap_err().contains("invalid"));
        assert!(k.set_network_policy(invalid).is_err());

        // A live socket without a descriptor reference fails ref validation.
        let mut socket = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Stream, false);
        socket.refs = 0;
        k.net_sockets.insert(1, socket.clone());
        k.next_net_socket_id = 2;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("no live references")
        );
        socket.refs = 1;
        k.net_sockets.insert(1, socket);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("reference count")
        );

        // Corrupt ids/request map/endpoint/options are rejected.
        k.net_sockets.clear();
        k.next_net_socket_id = 0;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("next network socket id is zero")
        );
        k.next_net_socket_id = 1;
        k.next_net_request_id = 0;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("next network request id is zero")
        );
        k.next_net_request_id = 1;
        k.net_requests.insert(
            1,
            NetworkRequest::Close {
                request_id: 2,
                socket_id: 1,
            },
        );
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("not ahead of next_net_request_id")
        );
        k.net_requests.clear();

        // Invalid state-specific combinations.
        socket = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Stream, false);
        socket.v6only = true;
        // Give it a descriptor reference so only the v6only option error remains.
        let mut fd_socket = socket.clone();
        fd_socket.v6only = false;
        k.net_sockets.insert(7, fd_socket);
        k.next_net_socket_id = 8;
        // Attach fd 3 in process 1 (root's first free fd is 3).
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(3, FdEntry::NetSocket { id: 7 });
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets.get_mut(&7).unwrap().v6only = true;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("IPV6_V6ONLY")
        );
        k.net_sockets.get_mut(&7).unwrap().v6only = false;
        k.net_sockets.get_mut(&7).unwrap().state = NetState::Failed {
            error: NetError::Refused,
        };
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets.get_mut(&7).unwrap().hup = true;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("retained connection state")
        );
    }

    #[test]
    fn blocked_network_waiters_require_matching_socket_state() {
        use crate::vfs::MemFs;
        let mut k = Kernel::new(
            MemFs::with_default_devices(),
            Vec::new(),
            0x4_0000,
            crate::Limits::default(),
            1,
        );
        let socket = NetSocket {
            refs: 2,
            ..NetSocket::new(NetDomain::Ipv4, NetSocketKind::Stream, false)
        };
        k.net_sockets.insert(1, socket);
        k.next_net_socket_id = 2;
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(3, FdEntry::NetSocket { id: 1 });
        for reason in [
            BlockReason::NetConnect { sock: 1 },
            BlockReason::NetBind { sock: 1 },
            BlockReason::NetRead {
                sock: 1,
                needed: 1,
                deadline: None,
            },
            BlockReason::NetWrite {
                sock: 1,
                needed: 1,
                deadline: None,
            },
            BlockReason::NetListen { sock: 1 },
            BlockReason::NetAccept {
                sock: 1,
                deadline: None,
            },
        ] {
            k.threads.get_mut(&1).unwrap().blocked = Some(reason);
            assert!(
                k.validate_network_state().is_err(),
                "blocked wait on unconnected socket must fail validation"
            );
            assert!(k.validate_network_snapshotable().is_err());
        }
    }

    #[test]
    fn validation_rejects_corrupt_listener_queues_and_requests() {
        use crate::vfs::MemFs;
        let mut k = Kernel::new(
            MemFs::with_default_devices(),
            Vec::new(),
            0x4_0000,
            crate::Limits::default(),
            1,
        );
        let policy = NetworkPolicy::new()
            .allow_tcp_inbound(v4(127, 0, 0, 1), 8080)
            .unwrap();
        k.set_network_policy(policy).unwrap();
        let local = NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 8080);
        let peer = NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 40000);
        let mut listener = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Stream, false);
        listener.refs = 1;
        listener.local = Some(local);
        listener.state = NetState::Bound;
        k.net_sockets.insert(1, listener);
        k.next_net_socket_id = 2;
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(3, FdEntry::NetSocket { id: 1 });
        assert_eq!(k.validate_network_state(), Ok(()));
        // Stream sockets may not retain UDP-only queues/errors/open requests.
        k.net_sockets.get_mut(&1).unwrap().open_request = Some(9);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("UDP-only state")
        );
        k.net_sockets.get_mut(&1).unwrap().open_request = None;
        k.net_sockets.get_mut(&1).unwrap().udp_error = Some(NetError::Aborted);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("UDP-only state")
        );
        k.net_sockets.get_mut(&1).unwrap().udp_error = None;
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_send_queue
            .push_back(UdpOutbound {
                endpoint: peer,
                data: vec![1],
            });
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("UDP-only state")
        );
        k.net_sockets.get_mut(&1).unwrap().udp_send_queue.clear();
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_recv_queue
            .push_back(UdpDatagram {
                source: peer,
                data: vec![1],
            });
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("UDP-only state")
        );
        k.net_sockets.get_mut(&1).unwrap().udp_recv_queue.clear();
        assert_eq!(k.validate_network_state(), Ok(()));
        // Bound listener with host attachment or missing local is invalid.
        k.net_sockets.get_mut(&1).unwrap().host_attached = true;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("bound listener")
        );
        k.net_sockets.get_mut(&1).unwrap().host_attached = false;
        k.net_sockets.get_mut(&1).unwrap().local = None;
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().local = Some(local);

        // Valid listening socket with one queued AcceptedPending child.
        {
            let listener = k.net_sockets.get_mut(&1).unwrap();
            listener.state = NetState::Listening;
            listener.host_attached = true;
            listener.listen_backlog = 4;
        }
        assert_eq!(k.validate_network_state(), Ok(()));
        let mut child = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Stream, false);
        child.refs = 1;
        child.local = Some(local);
        child.peer = Some(peer);
        child.state = NetState::AcceptedPending;
        child.host_attached = true;
        k.net_sockets.insert(2, child);
        k.next_net_socket_id = 3;
        k.net_sockets.get_mut(&1).unwrap().accept_queue.push_back(2);
        assert_eq!(k.validate_network_state(), Ok(()));
        // Missing queued child.
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .accept_queue
            .push_back(99);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("missing child")
        );
        k.net_sockets.get_mut(&1).unwrap().accept_queue.pop_back();
        // Queued child ref mismatch.
        k.net_sockets.get_mut(&2).unwrap().refs = 2;
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&2).unwrap().refs = 1;
        // Exposed queued child.
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(4, FdEntry::NetSocket { id: 2 });
        assert!(k.validate_network_state().unwrap_err().contains("exposed"));
        k.processes.get_mut(&1).unwrap().fds.remove(&4);
        // Duplicate queue entries.
        k.net_sockets.get_mut(&1).unwrap().accept_queue.push_back(2);
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().accept_queue.pop_back();
        // Pending accept without matching request.
        k.net_sockets.get_mut(&1).unwrap().pending_accept = Some(PendingAccept {
            request_id: 1,
            child_socket_id: 3,
        });
        k.next_net_socket_id = 4;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("without matching request")
        );
        k.net_requests.insert(
            1,
            NetworkRequest::TcpAccept {
                request_id: 1,
                socket_id: 1,
                accepted_socket_id: 3,
            },
        );
        k.next_net_request_id = 2;
        assert_eq!(k.validate_network_state(), Ok(()));
        // Pending child id must not be live or duplicated.
        k.net_requests.get_mut(&1).unwrap();
        let mut bad_socket = k.net_sockets.get(&2).unwrap().clone();
        bad_socket.refs = 1;
        k.net_sockets.insert(3, bad_socket);
        k.next_net_socket_id = 4;
        assert!(k.validate_network_state().is_err());
        k.net_sockets.remove(&3);
        // Invalid TcpAccept request fields.
        k.net_requests.insert(
            1,
            NetworkRequest::TcpAccept {
                request_id: 1,
                socket_id: 1,
                accepted_socket_id: 1,
            },
        );
        assert!(k.validate_network_state().is_err());
        k.net_requests.insert(
            1,
            NetworkRequest::TcpAccept {
                request_id: 1,
                socket_id: 1,
                accepted_socket_id: 3,
            },
        );

        // ListenPending requires a matching TcpListen request.
        k.net_requests.clear();
        k.net_sockets.get_mut(&1).unwrap().pending_accept = None;
        k.net_sockets.get_mut(&1).unwrap().accept_queue.clear();
        k.net_sockets.remove(&2);
        k.net_sockets.get_mut(&1).unwrap().state = NetState::ListenPending { request_id: 1 };
        k.net_sockets.get_mut(&1).unwrap().listen_backlog = 7;
        k.next_net_request_id = 2;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("lacks matching tcp listen request")
        );
        k.net_requests.insert(
            1,
            NetworkRequest::TcpListen {
                request_id: 1,
                socket_id: 1,
                endpoint: local,
                backlog: 7,
                nodelay: false,
                keepalive: false,
                reuseaddr: false,
            },
        );
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_requests.insert(
            1,
            NetworkRequest::TcpListen {
                request_id: 1,
                socket_id: 1,
                endpoint: local,
                backlog: 128,
                nodelay: false,
                keepalive: false,
                reuseaddr: false,
            },
        );
        assert!(k.validate_network_state().is_err());
    }
    #[test]
    fn validation_rejects_corrupt_udp_server_state() {
        use crate::vfs::MemFs;
        let mut k = Kernel::new(
            MemFs::with_default_devices(),
            Vec::new(),
            0x4_0000,
            crate::Limits::default(),
            1,
        );
        let policy = NetworkPolicy::new()
            .allow_udp_inbound(v4(127, 0, 0, 1), 5353)
            .unwrap();
        k.set_network_policy(policy).unwrap();
        let local = NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 5353);
        let peer = NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 40001);
        let other = NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 40002);
        let mut bound = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Datagram, false);
        bound.refs = 1;
        bound.local = Some(local);
        bound.host_attached = true;
        bound.inbound_bound = true;
        k.net_sockets.insert(1, bound);
        k.next_net_socket_id = 2;
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(3, FdEntry::NetSocket { id: 1 });
        assert_eq!(k.validate_network_state(), Ok(()));
        assert!(k.validate_network_snapshotable().is_err());

        // Learned peers: valid, duplicate, invalid endpoint/family, and bound.
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .learned_peers
            .push_back(peer);
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .learned_peers
            .push_back(peer);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("duplicate learned")
        );
        k.net_sockets.get_mut(&1).unwrap().learned_peers.pop_back();
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .learned_peers
            .push_back(NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 0));
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().learned_peers.pop_back();
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .learned_peers
            .push_back(NetworkEndpoint::new(NetIp::V6([0; 16]), 40001));
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().learned_peers.pop_back();
        for port in 40010..(40010 + NET_UDP_MAX_LEARNED_PEERS as u16 + 1) {
            k.net_sockets
                .get_mut(&1)
                .unwrap()
                .learned_peers
                .push_back(NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), port));
        }
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("exceed bound")
        );
        k.net_sockets.get_mut(&1).unwrap().learned_peers.clear();
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .learned_peers
            .push_back(peer);

        // Outbound queue allows learned reply peers (no outbound policy) and
        // rejects unlearned peers.
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_send_queue
            .push_back(UdpOutbound {
                endpoint: peer,
                data: vec![1],
            });
        assert_eq!(k.validate_network_state(), Ok(()));
        // Retained learned peers must be a unique subset of learned peers
        // referenced by the current send queue.
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .queued_learned_peers
            .push_back(peer);
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .queued_learned_peers
            .push_back(peer);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("queued retained learned peer")
        );
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .queued_learned_peers
            .pop_back();
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .queued_learned_peers
            .front_mut()
            .unwrap()
            .port = 40002;
        assert!(k.validate_network_state().is_err());
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .queued_learned_peers
            .front_mut()
            .unwrap()
            .port = 40001;
        k.net_sockets.get_mut(&1).unwrap().udp_send_queue.clear();
        assert!(k.validate_network_state().is_err());
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .queued_learned_peers
            .clear();
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_send_queue
            .push_back(UdpOutbound {
                endpoint: peer,
                data: vec![1],
            });
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_send_queue
            .front_mut()
            .unwrap()
            .endpoint = other;
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().udp_send_queue.clear();

        // Inbound queue accepts arbitrary valid sources but rejects peer
        // mismatch and invalid sources; non-inbound sockets keep source policy.
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_recv_queue
            .push_back(UdpDatagram {
                source: peer,
                data: vec![1],
            });
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets
            .get_mut(&1)
            .unwrap()
            .udp_recv_queue
            .front_mut()
            .unwrap()
            .source = other;
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets.get_mut(&1).unwrap().peer = Some(peer);
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().peer = None;
        k.net_sockets.get_mut(&1).unwrap().udp_recv_queue.clear();

        // Corrupt inbound local endpoints and flags.
        k.net_sockets.get_mut(&1).unwrap().local =
            Some(NetworkEndpoint::new(NetIp::V4([0, 0, 0, 0]), 5353));
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().local =
            Some(NetworkEndpoint::from_ip(v4(127, 0, 0, 1), 5354));
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&1).unwrap().local = Some(local);
        k.net_sockets.get_mut(&1).unwrap().inbound_bound = false;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("learned reply peers")
        );
        k.net_sockets.get_mut(&1).unwrap().inbound_bound = true;
        assert_eq!(k.validate_network_state(), Ok(()));

        // Bind-pending state invariants and matching request.
        let mut pending = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Datagram, false);
        pending.refs = 1;
        pending.local = Some(local);
        pending.host_attached = true;
        pending.inbound_bound = true;
        pending.bind_request = Some(5);
        k.net_sockets.insert(2, pending);
        k.next_net_socket_id = 3;
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(4, FdEntry::NetSocket { id: 2 });
        k.next_net_request_id = 6;
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("invalid in-flight bind request")
        );
        k.net_requests.insert(
            5,
            NetworkRequest::UdpBind {
                request_id: 5,
                socket_id: 2,
                endpoint: local,
            },
        );
        assert_eq!(k.validate_network_state(), Ok(()));
        k.net_sockets
            .get_mut(&2)
            .unwrap()
            .learned_peers
            .push_back(peer);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("bind-pending")
        );
        k.net_sockets.get_mut(&2).unwrap().learned_peers.clear();
        k.net_sockets.get_mut(&2).unwrap().peer = Some(peer);
        assert!(
            k.validate_network_state()
                .unwrap_err()
                .contains("bind-pending")
        );
        k.net_sockets.get_mut(&2).unwrap().peer = None;
        k.net_requests.insert(
            5,
            NetworkRequest::UdpBind {
                request_id: 5,
                socket_id: 2,
                endpoint: other,
            },
        );
        assert!(k.validate_network_state().is_err());
        k.net_requests.remove(&5);
        k.net_sockets.remove(&2);
        k.processes.get_mut(&1).unwrap().fds.remove(&4);

        // One-shot bind error state must be fresh/unattached.
        let mut failed = NetSocket::new(NetDomain::Ipv4, NetSocketKind::Datagram, false);
        failed.refs = 1;
        failed.udp_bind_error = Some(NetError::AddrInUse);
        k.net_sockets.insert(3, failed);
        k.next_net_socket_id = 4;
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(5, FdEntry::NetSocket { id: 3 });
        assert_eq!(k.validate_network_state(), Ok(()));
        assert!(k.validate_network_snapshotable().is_err());
        k.net_sockets.get_mut(&3).unwrap().local = Some(local);
        assert!(k.validate_network_state().is_err());
        k.net_sockets.get_mut(&3).unwrap().local = None;
        k.net_sockets.get_mut(&3).unwrap().host_attached = true;
        assert!(k.validate_network_state().is_err());
    }
}
