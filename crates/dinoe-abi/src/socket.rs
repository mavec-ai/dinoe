//! Linux `AF_UNIX` socket constants from the asm-generic AArch64 UAPI.
//!
//! Values are pinned by `tests/abi_contract.rs`. Dinoe's M3h1 socket surface
//! implements only local `AF_UNIX` IPC with explicit deterministic bounds.

use crate::fcntl::{O_CLOEXEC, O_NONBLOCK};

/// `AF_UNSPEC` wildcard/no family.
pub const AF_UNSPEC: u32 = 0;
/// `AF_UNIX` address family.
pub const AF_UNIX: u32 = 1;
/// `AF_INET` IPv4 address family.
pub const AF_INET: u32 = 2;
/// `AF_INET6` IPv6 address family.
pub const AF_INET6: u32 = 10;
/// `SOCK_STREAM` sequenced byte stream.
pub const SOCK_STREAM: u32 = 1;
/// `SOCK_DGRAM` unreliable datagrams (local delivery is reliable in Dinoe).
pub const SOCK_DGRAM: u32 = 2;
/// `SOCK_SEQPACKET` sequenced packet stream.
pub const SOCK_SEQPACKET: u32 = 5;
/// `SOCK_RAW` raw protocol socket.
pub const SOCK_RAW: u32 = 3;
/// Set `O_NONBLOCK` on a new socket descriptor (`SOCK_NONBLOCK`).
pub const SOCK_NONBLOCK: u32 = O_NONBLOCK;
/// Set close-on-exec on a new socket descriptor (`SOCK_CLOEXEC`).
pub const SOCK_CLOEXEC: u32 = O_CLOEXEC;

/// `IPPROTO_IP` pseudo protocol for IPv4 socket options.
pub const IPPROTO_IP: u32 = 0;
/// `IPPROTO_TCP` transmission control protocol.
pub const IPPROTO_TCP: u32 = 6;
/// `IPPROTO_UDP` user datagram protocol.
pub const IPPROTO_UDP: u32 = 17;
/// `IPPROTO_IPV6` pseudo protocol for IPv6 socket options.
pub const IPPROTO_IPV6: u32 = 41;

/// `SOL_SOCKET` option level.
pub const SOL_SOCKET: u32 = 1;
/// `SO_REUSEADDR` (accepted; AF_UNIX duplicate bind still fails).
pub const SO_REUSEADDR: u32 = 2;
/// `SO_TYPE` (read-only int: stream/dgram/seqpacket).
pub const SO_TYPE: u32 = 3;
/// `SO_ERROR` (read-only int: always zero in deterministic Dinoe).
pub const SO_ERROR: u32 = 4;
/// `SO_SNDBUF` (fixed 64 KiB bound).
pub const SO_SNDBUF: u32 = 7;
/// `SO_RCVBUF` (fixed 64 KiB bound).
pub const SO_RCVBUF: u32 = 8;
/// `SO_BROADCAST` (stored boolean; broadcast sends are policy-rejected).
pub const SO_BROADCAST: u32 = 6;
/// `SO_KEEPALIVE` (stored client-side; probing is host-mediated in M3h2b).
pub const SO_KEEPALIVE: u32 = 9;
/// `SO_REUSEPORT` (probed constant; not supported as a client option).
pub const SO_REUSEPORT: u32 = 15;
/// `SO_RCVLOWAT` (probed constant; fixed low-water behavior).
pub const SO_RCVLOWAT: u32 = 18;
/// `SO_SNDLOWAT` (probed constant; fixed low-water behavior).
pub const SO_SNDLOWAT: u32 = 19;
/// `SO_RCVTIMEO` (`struct timeval` receive timeout).
pub const SO_RCVTIMEO: u32 = 20;
/// `SO_SNDTIMEO` (`struct timeval` send timeout).
pub const SO_SNDTIMEO: u32 = 21;
/// `SO_PASSCRED` (accepted boolean; ancillary delivery is not implemented).
pub const SO_PASSCRED: u32 = 16;
/// `SO_PEERCRED` (read-only `struct ucred`: 12 bytes).
pub const SO_PEERCRED: u32 = 17;
/// `SO_ACCEPTCONN` (read-only int: listening socket).
pub const SO_ACCEPTCONN: u32 = 30;
/// `SO_PROTOCOL` (read-only int: zero for AF_UNIX).
pub const SO_PROTOCOL: u32 = 38;
/// `SO_DOMAIN` (read-only int: `AF_UNIX`/`AF_INET`/`AF_INET6`).
pub const SO_DOMAIN: u32 = 39;

/// `TCP_NODELAY` (`IPPROTO_TCP` option, int boolean).
pub const TCP_NODELAY: u32 = 1;
/// `TCP_MAXSEG` (`IPPROTO_TCP` option, probed constant only).
pub const TCP_MAXSEG: u32 = 2;
/// `TCP_KEEPIDLE` (`IPPROTO_TCP` option, probed constant only).
pub const TCP_KEEPIDLE: u32 = 4;
/// `TCP_KEEPINTVL` (`IPPROTO_TCP` option, probed constant only).
pub const TCP_KEEPINTVL: u32 = 5;
/// `TCP_KEEPCNT` (`IPPROTO_TCP` option, probed constant only).
pub const TCP_KEEPCNT: u32 = 6;
/// `TCP_INFO` (`IPPROTO_TCP` option, probed constant only).
pub const TCP_INFO: u32 = 11;
/// `IPV6_V6ONLY` (`IPPROTO_IPV6` option, int boolean).
pub const IPV6_V6ONLY: u32 = 26;

/// `struct sockaddr_in` size on Linux AArch64.
pub const SOCKADDR_IN_LEN: usize = 16;
/// Minimum `sockaddr_in` length accepted by Linux connect (16 bytes).
pub const SOCKADDR_IN_MIN_LEN: usize = 16;
/// `struct sockaddr_in6` size on Linux AArch64.
pub const SOCKADDR_IN6_LEN: usize = 28;
/// Minimum `sockaddr_in6` length accepted by Linux connect (through `sin6_addr`).
pub const SOCKADDR_IN6_MIN_LEN: usize = 24;
/// `struct timeval` size (`SO_RCVTIMEO`/`SO_SNDTIMEO` payload).
pub const INET_TIMEOUT_TIMEVAL_LEN: usize = 16;

/// `SHUT_RD` shutdown flag.
pub const SHUT_RD: u32 = 0;
/// `SHUT_WR` shutdown flag.
pub const SHUT_WR: u32 = 1;
/// `SHUT_RDWR` shutdown flag.
pub const SHUT_RDWR: u32 = 2;

/// Out-of-band data send flag (receive rejects it with `EINVAL`).
pub const MSG_OOB: u32 = 0x1;
/// Peek without consuming received data.
pub const MSG_PEEK: u32 = 0x2;
/// Return the real packet length while truncating datagram/seqpacket copies.
pub const MSG_TRUNC: u32 = 0x20;
/// Nonblocking operation for one send/receive call.
pub const MSG_DONTWAIT: u32 = 0x40;
/// Accepted compatibility flag (AF_UNIX probes ignore it).
pub const MSG_WAITALL: u32 = 0x100;
/// Do not raise `SIGPIPE` when a send hits a closed peer.
pub const MSG_NOSIGNAL: u32 = 0x4000;
/// Request/return queued socket error information (unsupported for UDP recv -> EAGAIN).
pub const MSG_ERRQUEUE: u32 = 0x2000;

/// Size of `sockaddr_un::sun_path` bytes.
pub const SUN_PATH_MAX: usize = 108;
/// Maximum sockaddr length accepted for `AF_UNIX` (`family + sun_path`).
pub const UNIX_SOCKADDR_MAX: usize = 2 + SUN_PATH_MAX;
/// Maximum pathname bytes accepted in M3h1 (requires a terminating NUL in 108).
pub const UNIX_PATHNAME_MAX: usize = SUN_PATH_MAX - 1;
/// Maximum abstract-name bytes after the leading NUL.
pub const UNIX_ABSTRACT_MAX: usize = SUN_PATH_MAX - 1;

/// Fixed per-direction stream receive buffer bound.
pub const SOCKET_STREAM_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum single datagram/seqpacket payload.
pub const SOCKET_PACKET_MAX_BYTES: usize = 32 * 1024;
/// Maximum queued datagram/seqpacket packets per endpoint.
pub const SOCKET_PACKET_QUEUE_PACKETS: usize = 32;
/// Maximum cumulative payload bytes queued per datagram/seqpacket endpoint.
pub const SOCKET_PACKET_QUEUE_BYTES: usize = 64 * 1024;
/// Maximum configured listen backlog (effective accept queue capacity is +1).
pub const SOCKET_MAX_BACKLOG: u32 = 127;
/// `struct ucred` size on AArch64 (`pid`, `uid`, `gid` 32-bit fields).
pub const UCRED_SIZE: usize = 12;
