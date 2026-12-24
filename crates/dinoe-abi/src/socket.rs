//! Linux `AF_UNIX` socket constants from the asm-generic AArch64 UAPI.
//!
//! Values are pinned by `tests/abi_contract.rs`. Dinoe's M3h1 socket surface
//! implements only local `AF_UNIX` IPC with explicit deterministic bounds.

use crate::fcntl::{O_CLOEXEC, O_NONBLOCK};

/// `AF_UNIX` address family.
pub const AF_UNIX: u32 = 1;
/// `SOCK_STREAM` sequenced byte stream.
pub const SOCK_STREAM: u32 = 1;
/// `SOCK_DGRAM` unreliable datagrams (local delivery is reliable in Dinoe).
pub const SOCK_DGRAM: u32 = 2;
/// `SOCK_SEQPACKET` sequenced packet stream.
pub const SOCK_SEQPACKET: u32 = 5;
/// Set `O_NONBLOCK` on a new socket descriptor (`SOCK_NONBLOCK`).
pub const SOCK_NONBLOCK: u32 = O_NONBLOCK;
/// Set close-on-exec on a new socket descriptor (`SOCK_CLOEXEC`).
pub const SOCK_CLOEXEC: u32 = O_CLOEXEC;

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
/// `SO_PASSCRED` (accepted boolean; ancillary delivery is not implemented).
pub const SO_PASSCRED: u32 = 16;
/// `SO_PEERCRED` (read-only `struct ucred`: 12 bytes).
pub const SO_PEERCRED: u32 = 17;
/// `SO_ACCEPTCONN` (read-only int: listening socket).
pub const SO_ACCEPTCONN: u32 = 30;
/// `SO_PROTOCOL` (read-only int: zero for AF_UNIX).
pub const SO_PROTOCOL: u32 = 38;
/// `SO_DOMAIN` (read-only int: `AF_UNIX`).
pub const SO_DOMAIN: u32 = 39;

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
