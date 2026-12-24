//! Host-mediated TCP client address, policy and protocol types.
//!
//! The kernel never performs host network I/O. It validates literal endpoints
//! against an explicit default-deny [`NetworkPolicy`], maintains deterministic
//! socket state and exports [`NetworkRequest`] values for a host transport to
//! execute. Results come back as [`NetworkCompletion`] values. See
//! `docs/superpowers/specs/2026-12-23-dinoe-design.md` §21.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use dinoe_abi::errno::Errno;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed per-direction TCP kernel buffer bound (send and receive).
pub const NET_STREAM_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum number of explicit policy rules.
pub const NET_MAX_POLICY_ENTRIES: usize = 64;
/// Maximum number of pending host requests in one encoded batch.
pub const NET_MAX_PENDING_REQUESTS: usize = 4096;
/// Maximum single `NetworkRequest` payload (Send/Recv).
pub const NET_MAX_MESSAGE_BYTES: usize = NET_STREAM_BUFFER_BYTES;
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
}

/// One explicit egress permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkRule {
    /// Exact canonical literal endpoint.
    pub endpoint: NetworkEndpoint,
    /// Transport protocol (always TCP in M3h2a).
    pub protocol: NetworkProtocol,
}

/// Default-deny host network egress policy.
///
/// Rules are exact canonical literal IP + port + TCP entries; no hostnames,
/// DNS resolution, wildcards, CIDR ranges, proxies or environment settings are
/// ever consulted.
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
    pub fn allow_tcp(mut self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError> {
        let endpoint = NetworkEndpoint::from_ip(ip, port);
        endpoint
            .validate_remote()
            .map_err(NetworkPolicyError::InvalidEndpoint)?;
        let rule = NetworkRule {
            endpoint,
            protocol: NetworkProtocol::Tcp,
        };
        if !self.rules.contains(&rule) && self.rules.len() >= NET_MAX_POLICY_ENTRIES {
            return Err(NetworkPolicyError::TooManyEntries);
        }
        self.rules.insert(rule);
        Ok(self)
    }

    /// Return true when `endpoint` (canonicalized) is explicitly allowed for
    /// `protocol`.
    #[must_use]
    pub fn allows(&self, endpoint: NetworkEndpoint, protocol: NetworkProtocol) -> bool {
        let rule = NetworkRule {
            endpoint: endpoint.canonical(),
            protocol,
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
}

impl NetError {
    /// Stable wire/codec code (1..=10).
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
            | Self::Close { request_id, .. } => *request_id,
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
            | Self::Close { socket_id, .. } => *socket_id,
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
        }
    }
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
            | Self::Close { request_id } => *request_id,
        }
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
        let dup = policy.allow_tcp(v4(10, 0, 0, 1), 443).unwrap();
        assert_eq!(dup.len(), NET_MAX_POLICY_ENTRIES);
        let p2 = NetworkPolicy::new()
            .allow_tcp(b, 80)
            .unwrap()
            .allow_tcp(a, 443)
            .unwrap()
            .allow_tcp(b, 80)
            .unwrap();
        let entries: Vec<_> = p2.entries().copied().collect();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].endpoint < entries[1].endpoint);
        assert_eq!(p2.validate(), Ok(()));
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
        }
        // Explicitly allowed loopback/private/IPv4 link-local destinations.
        for ip in [v4(127, 0, 0, 1), v4(10, 0, 0, 1), v4(169, 254, 169, 254)] {
            NetworkPolicy::new().allow_tcp(ip, 80).unwrap();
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
    }

    #[test]
    fn deserialized_noncanonical_or_invalid_policy_is_rejected() {
        let mapped = NetworkRule {
            endpoint: NetworkEndpoint::new(
                NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4]),
                80,
            ),
            protocol: NetworkProtocol::Tcp,
        };
        let mut rules = std::collections::BTreeSet::new();
        rules.insert(mapped);
        let policy = NetworkPolicy { rules };
        assert!(policy.validate().unwrap_err().contains("not canonical"));

        let mut rules = std::collections::BTreeSet::new();
        rules.insert(NetworkRule {
            endpoint: NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 0),
            protocol: NetworkProtocol::Tcp,
        });
        assert!(
            NetworkPolicy { rules }
                .validate()
                .unwrap_err()
                .contains("invalid")
        );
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
        ];
        for (err, code, errno) in all {
            assert_eq!(err.code(), code);
            assert_eq!(NetError::from_code(code), Some(err));
            assert_eq!(err.errno(), errno);
        }
        assert_eq!(NetError::from_code(0), None);
        assert_eq!(NetError::from_code(11), None);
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
}
