//! Deterministic `AF_UNIX` sockets for Dinoe's user-space kernel.
//!
//! All socket state lives in the kernel's bounded socket table and `MemFs`
//! socket nodes; the kernel never performs a host socket syscall. Stream,
//! datagram and seqpacket endpoints share the fd/epoll/blocking machinery with
//! pipes and eventfds. See `docs/research/2026-12-24-m3h1-unix-sockets-ipc.md`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use dinoe_abi::AT_FDCWD;
use dinoe_abi::errno::Errno;
use dinoe_abi::socket::{
    AF_UNIX, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_OOB, MSG_PEEK, MSG_TRUNC, SHUT_RD, SHUT_RDWR, SHUT_WR,
    SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_PASSCRED, SO_PEERCRED, SO_PROTOCOL, SO_RCVBUF,
    SO_REUSEADDR, SO_SNDBUF, SO_TYPE, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET,
    SOCK_STREAM, SOCKET_MAX_BACKLOG, SOCKET_PACKET_MAX_BYTES, SOCKET_PACKET_QUEUE_BYTES,
    SOCKET_PACKET_QUEUE_PACKETS, SOCKET_STREAM_BUFFER_BYTES, SOL_SOCKET, SUN_PATH_MAX, UCRED_SIZE,
    UNIX_ABSTRACT_MAX, UNIX_SOCKADDR_MAX,
};
use dinoe_abi::time::REALTIME_EPOCH_NS;
use dinoe_mem::GuestMemory;
use serde::{Deserialize, Serialize};

use crate::credentials::MAY_WRITE;
use crate::process::{BlockReason, SIGPIPE};
use crate::procfs::is_proc_path;
use crate::sys::IoOutcome;
use crate::sys_poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP};
use crate::vfs::{FileKind, Timestamp};
use crate::{FdEntry, Kernel, MAX_IO_CHUNK, MAX_OPEN_FDS, SyscallReply};

/// `AF_UNIX` socket type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SocketKind {
    /// `SOCK_STREAM` byte stream.
    Stream,
    /// `SOCK_DGRAM` datagrams.
    Dgram,
    /// `SOCK_SEQPACKET` sequenced packets.
    Seqpacket,
}

impl SocketKind {
    /// Linux `SOCK_*` type value.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Stream => SOCK_STREAM,
            Self::Dgram => SOCK_DGRAM,
            Self::Seqpacket => SOCK_SEQPACKET,
        }
    }
}

/// Raw AF_UNIX address stored on a socket. `Unnamed` represents the empty
/// peer address of an unnamed connected socket (sockaddr length 2) and is
/// never a bound local address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnixAddress {
    /// Pathname bytes exactly as supplied by the guest (not normalized).
    Path(String),
    /// Abstract name bytes after the leading NUL.
    Abstract(Vec<u8>),
    /// Empty AF_UNIX sockaddr (family only, output length 2).
    Unnamed,
}

impl UnixAddress {
    /// Validate stored address invariants.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Path(name) => {
                !name.is_empty()
                    && name.len() < SUN_PATH_MAX
                    && !name.contains('\0')
                    && !name.is_empty()
            }
            Self::Abstract(name) => name.len() <= UNIX_ABSTRACT_MAX,
            Self::Unnamed => true,
        }
    }
}

/// Peer credentials stored for `SO_PEERCRED` (`struct ucred` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCred {
    /// Process id (thread-group id) of the peer at capture time.
    pub pid: u32,
    /// Effective user id of the peer at capture time.
    pub uid: u32,
    /// Effective group id of the peer at capture time.
    pub gid: u32,
}

impl PeerCred {
    const UNSET: Self = Self {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };

    /// Encode `struct ucred` (little-endian arm64 layout, 12 bytes).
    #[must_use]
    pub fn encode(self) -> [u8; UCRED_SIZE] {
        let mut out = [0u8; UCRED_SIZE];
        out[0..4].copy_from_slice(&(self.pid as i32).to_le_bytes());
        out[4..8].copy_from_slice(&self.uid.to_le_bytes());
        out[8..12].copy_from_slice(&self.gid.to_le_bytes());
        out
    }
}

/// One sequenced packet for `SOCK_SEQPACKET` queues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packet {
    /// Payload bytes.
    pub data: Vec<u8>,
}

/// One datagram and the sender's bound source address (if any).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Datagram {
    /// Payload bytes.
    pub data: Vec<u8>,
    /// Sender's local bound address; `None` for an unbound sender.
    pub src: Option<UnixAddress>,
}

/// Connected destination of a datagram socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DgramPeer {
    /// Unconnected (`sendto` destinations still work).
    Unconnected,
    /// Connected to a live socket id.
    Connected(u64),
    /// Connected target closed; the next default send reports ECONNREFUSED
    /// and clears the connection.
    Closed,
}

/// Protocol state of one AF_UNIX socket endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketState {
    /// A connection-oriented socket that is not connected and not listening.
    Unconnected,
    /// Listening stream/seqpacket socket with pending accepted children.
    Listening {
        /// Clamped configured backlog.
        backlog: u32,
        /// Queue of accepted child socket ids (each holds one table ref).
        queue: VecDeque<u64>,
    },
    /// Connected byte stream.
    Stream {
        /// Peer socket id while attached (`None` after peer close).
        peer: Option<u64>,
        /// Bytes received from peer and not yet read by this endpoint.
        recv: VecDeque<u8>,
        /// Peer is closed for writing (EOF to this reader).
        peer_closed: bool,
        /// Peer fully closed/reset from a write EOF perspective (POLLHUP).
        peer_full_close: bool,
        /// Peer was reset by listener teardown (ECONNRESET/POLLERR).
        peer_reset: bool,
    },
    /// Connected sequenced packet stream.
    Seqpacket {
        /// Peer socket id while attached (`None` after peer close).
        peer: Option<u64>,
        /// Packets received from peer and not yet read.
        recv: VecDeque<Packet>,
        /// Peer is closed for writing (EOF to this reader).
        peer_closed: bool,
        /// Peer fully closed (POLLHUP).
        peer_full_close: bool,
        /// Peer was reset by listener teardown.
        peer_reset: bool,
    },
    /// Datagram endpoint.
    Dgram {
        /// Queued received datagrams.
        recv: VecDeque<Datagram>,
        /// Current default destination.
        peer: DgramPeer,
    },
}

/// One kernel AF_UNIX socket endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socket {
    /// Reference count: fds + epoll clones + accept queue + blocked waits.
    pub refs: u32,
    /// Stream/dgram/seqpacket type.
    pub kind: SocketKind,
    /// Shared file status `O_NONBLOCK` flag (fds duplicated from one socket
    /// share this socket object).
    pub nonblock: bool,
    /// Credentials captured when the socket was created.
    pub self_cred: PeerCred,
    /// `SO_PEERCRED` value, if captured.
    pub peer_cred: Option<PeerCred>,
    /// Bound local address.
    pub local: Option<UnixAddress>,
    /// Connected peer address (`None` unconnected, `Unnamed` empty address).
    pub peer_addr: Option<UnixAddress>,
    /// Pathname socket inode owned by this socket while bound (may become
    /// unlinked before close, in which case the inode is simply absent).
    pub bind_inode: Option<u64>,
    /// Local read side shut down with `shutdown(SHUT_RD)`.
    pub read_shutdown: bool,
    /// Local write side shut down with `shutdown(SHUT_WR)`.
    pub write_shutdown: bool,
    /// `SO_REUSEADDR` boolean (accepted; no duplicate-bind semantics).
    pub reuseaddr: bool,
    /// `SO_PASSCRED` boolean (stored; ancillary delivery not implemented).
    pub passcred: bool,
    /// Current protocol state.
    pub state: SocketState,
}

enum ParsedAddress {
    AutoBind,
    Abstract(Vec<u8>),
    Path(String),
}

impl ParsedAddress {
    fn to_address(&self) -> Result<UnixAddress, Errno> {
        match self {
            Self::AutoBind => Err(Errno::Inval),
            Self::Abstract(name) => Ok(UnixAddress::Abstract(name.clone())),
            Self::Path(name) => Ok(UnixAddress::Path(name.clone())),
        }
    }
}

fn socket_parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
    }
}

fn encode_address(addr: &UnixAddress) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(AF_UNIX as u16).to_le_bytes());
    match addr {
        UnixAddress::Path(name) => {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        UnixAddress::Abstract(name) => {
            out.push(0);
            out.extend_from_slice(name);
        }
        UnixAddress::Unnamed => {}
    }
    out
}

fn read_u32(mem: &GuestMemory, addr: u64) -> Result<u32, Errno> {
    let raw = mem.read(addr, 4).map_err(|_| Errno::Fault)?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap_or([0; 4])))
}

fn write_u32(mem: &mut GuestMemory, addr: u64, value: u32) -> Result<(), Errno> {
    mem.write(addr, &value.to_le_bytes())
        .map_err(|_| Errno::Fault)
}

impl Kernel {
    fn socket_self_cred(&self) -> PeerCred {
        let creds = self.active_credentials();
        PeerCred {
            pid: self.active_tgid() as u32,
            uid: creds.euid,
            gid: creds.egid,
        }
    }

    fn fd_socket_id(&self, fd_arg: u64) -> Result<u64, Errno> {
        let fd = u32::try_from(fd_arg).map_err(|_| Errno::BadF)?;
        match self.active_process().fds.get(&fd) {
            Some(FdEntry::Socket { id }) => Ok(*id),
            Some(_) => Err(Errno::NotSock),
            None => Err(Errno::BadF),
        }
    }

    fn alloc_socket_id(&mut self) -> u64 {
        let mut id = self.next_socket_id.max(1);
        loop {
            self.next_socket_id = id.wrapping_add(1).max(1);
            if !self.sockets.contains_key(&id) {
                return id;
            }
            id = self.next_socket_id.max(1);
        }
    }

    fn next_socket_id_after(&self, mut id: u64, skip: Option<u64>) -> (u64, u64) {
        if id == 0 {
            id = 1;
        }
        loop {
            let candidate = id;
            id = id.wrapping_add(1).max(1);
            if skip != Some(candidate) && !self.sockets.contains_key(&candidate) {
                return (candidate, id);
            }
        }
    }

    fn alloc_two_fds(&self) -> Result<(u32, u32), Errno> {
        let fds = &self.active_process().fds;
        if fds.len().saturating_add(2) > MAX_OPEN_FDS {
            return Err(Errno::MFile);
        }
        let mut first = None;
        let mut second = None;
        for candidate in 0..MAX_OPEN_FDS as u32 {
            if fds.contains_key(&candidate) {
                continue;
            }
            if first.is_none() {
                first = Some(candidate);
            } else {
                second = Some(candidate);
                break;
            }
        }
        match (first, second) {
            (Some(a), Some(b)) => Ok((a, b)),
            _ => Err(Errno::MFile),
        }
    }

    fn abstract_exists(&self, kind: SocketKind, name: &[u8], skip: Option<u64>) -> bool {
        self.sockets.iter().any(|(id, socket)| {
            Some(*id) != skip
                && socket.kind == kind
                && socket.local.as_ref().is_some_and(
                    |addr| matches!(addr, UnixAddress::Abstract(existing) if existing == name),
                )
        })
    }

    fn next_autobind_name(&mut self, kind: SocketKind) -> Result<Vec<u8>, Errno> {
        for _ in 0..=0x10_0000usize {
            let n = self.next_autobind_id;
            let next = if n >= 0xf_ffff { 1 } else { n + 1 };
            self.next_autobind_id = next;
            let candidate = format!("{:05x}", n & 0xf_ffff).into_bytes();
            if !self.abstract_exists(kind, &candidate, None) {
                return Ok(candidate);
            }
        }
        Err(Errno::AddrInUse)
    }

    fn parse_sockaddr(mem: &GuestMemory, addr: u64, addrlen: u64) -> Result<ParsedAddress, Errno> {
        let len = usize::try_from(addrlen).map_err(|_| Errno::Inval)?;
        if !(2..=UNIX_SOCKADDR_MAX).contains(&len) {
            return Err(Errno::Inval);
        }
        if addr == 0 {
            return Err(Errno::Fault);
        }
        let raw = mem.read(addr, len).map_err(|_| Errno::Fault)?;
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family != AF_UNIX as u16 {
            return Err(Errno::Inval);
        }
        let path = &raw[2..];
        if path.is_empty() {
            return Ok(ParsedAddress::AutoBind);
        }
        if path[0] == 0 {
            return Ok(ParsedAddress::Abstract(path[1..].to_vec()));
        }
        let (bytes, terminated) = match path.iter().position(|byte| *byte == 0) {
            Some(index) => (&path[..index], true),
            None => (path, false),
        };
        if bytes.len() > SUN_PATH_MAX - 1 || (!terminated && bytes.len() >= SUN_PATH_MAX) {
            return Err(Errno::NameTooLong);
        }
        if bytes.is_empty() {
            return Err(Errno::Inval);
        }
        let name = std::str::from_utf8(bytes).map_err(|_| Errno::Inval)?;
        Ok(ParsedAddress::Path(name.to_string()))
    }

    fn write_sockaddr_user(
        mem: &mut GuestMemory,
        addr_ptr: u64,
        addrlen_ptr: u64,
        address: Option<&UnixAddress>,
    ) -> Result<(), Errno> {
        if addrlen_ptr == 0 {
            return Err(Errno::Fault);
        }
        let cap = read_u32(mem, addrlen_ptr)? as usize;
        let Some(address) = address else {
            return write_u32(mem, addrlen_ptr, 0);
        };
        let encoded = encode_address(address);
        let take = cap.min(encoded.len());
        if take > 0 {
            if addr_ptr == 0 {
                return Err(Errno::Fault);
            }
            mem.write(addr_ptr, &encoded[..take])
                .map_err(|_| Errno::Fault)?;
        }
        write_u32(mem, addrlen_ptr, encoded.len() as u32)
    }

    fn create_socket_object(&self, kind: SocketKind, nonblock: bool) -> Socket {
        let cred = self.socket_self_cred();
        let state = match kind {
            SocketKind::Dgram => SocketState::Dgram {
                recv: VecDeque::new(),
                peer: DgramPeer::Unconnected,
            },
            SocketKind::Stream | SocketKind::Seqpacket => SocketState::Unconnected,
        };
        Socket {
            refs: 1,
            kind,
            nonblock,
            self_cred: cred,
            peer_cred: None,
            local: None,
            peer_addr: None,
            bind_inode: None,
            read_shutdown: false,
            write_shutdown: false,
            reuseaddr: false,
            passcred: false,
            state,
        }
    }

    fn validate_socket_type(typ: u32, protocol: u32) -> Result<(SocketKind, bool, bool), Errno> {
        let allowed_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
        if typ & !(0xf | allowed_flags) != 0 {
            return Err(Errno::Inval);
        }
        let kind = match typ & 0xf {
            SOCK_STREAM => SocketKind::Stream,
            SOCK_DGRAM => SocketKind::Dgram,
            SOCK_SEQPACKET => SocketKind::Seqpacket,
            _ => return Err(Errno::SockTypeNoSupport),
        };
        if protocol != 0 && protocol != AF_UNIX {
            return Err(Errno::ProtoNoSupport);
        }
        Ok((kind, typ & SOCK_NONBLOCK != 0, typ & SOCK_CLOEXEC != 0))
    }

    pub(crate) fn sys_socket(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let domain = args[0] as u32;
        if domain == dinoe_abi::socket::AF_INET || domain == dinoe_abi::socket::AF_INET6 {
            return self.net_sys_socket(args);
        }
        if domain != AF_UNIX {
            return Err(Errno::AddrFamilySupport);
        }
        self.sys_socket_unix(args)
    }

    pub(crate) fn sys_socket_unix(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let (kind, nonblock, cloexec) = Self::validate_socket_type(args[1] as u32, args[2] as u32)?;
        let total = self.total_net_socket_count();
        if total >= self.limits.max_sockets {
            return Err(Errno::NFile);
        }
        let fd = self.alloc_fd_from(0)?;
        let id = self.alloc_socket_id();
        let socket = self.create_socket_object(kind, nonblock);
        self.sockets.insert(id, socket);
        let process = self.active_process_mut();
        process.fds.insert(fd, FdEntry::Socket { id });
        if cloexec {
            process.cloexec.insert(fd);
        }
        Ok(SyscallReply::Value(u64::from(fd)))
    }

    pub(crate) fn sys_socketpair(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let domain = args[0] as u32;
        if domain != AF_UNIX {
            return Err(Errno::NotSup);
        }
        let (kind, nonblock, cloexec) = Self::validate_socket_type(args[1] as u32, args[2] as u32)?;
        let total = self.total_net_socket_count().saturating_add(2);
        if total > self.limits.max_sockets {
            return Err(Errno::NFile);
        }
        let (fd_a, fd_b) = self.alloc_two_fds()?;
        let cred = self.socket_self_cred();
        let start = self.next_socket_id.max(1);
        let (id_a, next) = self.next_socket_id_after(start, None);
        let (id_b, next) = self.next_socket_id_after(next, Some(id_a));
        // Build peer addresses before moving values into the state helper.
        let unnamed = UnixAddress::Unnamed;
        let mut a = self.create_socket_object(kind, nonblock);
        let mut b = self.create_socket_object(kind, nonblock);
        a.self_cred = cred;
        b.self_cred = cred;
        a.peer_cred = Some(cred);
        b.peer_cred = Some(cred);
        a.peer_addr = Some(unnamed.clone());
        b.peer_addr = Some(unnamed.clone());
        a.state = match kind {
            SocketKind::Stream => SocketState::Stream {
                peer: Some(id_b),
                recv: VecDeque::new(),
                peer_closed: false,
                peer_full_close: false,
                peer_reset: false,
            },
            SocketKind::Seqpacket => SocketState::Seqpacket {
                peer: Some(id_b),
                recv: VecDeque::new(),
                peer_closed: false,
                peer_full_close: false,
                peer_reset: false,
            },
            SocketKind::Dgram => SocketState::Dgram {
                recv: VecDeque::new(),
                peer: DgramPeer::Connected(id_b),
            },
        };
        b.state = match kind {
            SocketKind::Stream => SocketState::Stream {
                peer: Some(id_a),
                recv: VecDeque::new(),
                peer_closed: false,
                peer_full_close: false,
                peer_reset: false,
            },
            SocketKind::Seqpacket => SocketState::Seqpacket {
                peer: Some(id_a),
                recv: VecDeque::new(),
                peer_closed: false,
                peer_full_close: false,
                peer_reset: false,
            },
            SocketKind::Dgram => SocketState::Dgram {
                recv: VecDeque::new(),
                peer: DgramPeer::Connected(id_a),
            },
        };
        let mut pair = [0u8; 8];
        pair[0..4].copy_from_slice(&fd_a.to_le_bytes());
        pair[4..8].copy_from_slice(&fd_b.to_le_bytes());
        mem.write(args[3], &pair).map_err(|_| Errno::Fault)?;
        self.sockets.insert(id_a, a);
        self.sockets.insert(id_b, b);
        self.next_socket_id = next;
        let process = self.active_process_mut();
        process.fds.insert(fd_a, FdEntry::Socket { id: id_a });
        process.fds.insert(fd_b, FdEntry::Socket { id: id_b });
        if cloexec {
            process.cloexec.insert(fd_a);
            process.cloexec.insert(fd_b);
        }
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn sys_bind(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        if let Ok(fd) = u32::try_from(args[0]) {
            if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
                let id = *id;
                return self.net_sys_bind(id, args, mem);
            }
        }
        let id = self.fd_socket_id(args[0])?;
        let parsed = Self::parse_sockaddr(mem, args[1], args[2])?;
        let kind = {
            let socket = self.sockets.get(&id).ok_or(Errno::BadF)?;
            if socket.local.is_some()
                || !matches!(
                    socket.state,
                    SocketState::Unconnected
                        | SocketState::Dgram {
                            peer: DgramPeer::Unconnected,
                            ..
                        }
                )
            {
                return Err(Errno::Inval);
            }
            socket.kind
        };
        match parsed {
            ParsedAddress::AutoBind => {
                let name = self.next_autobind_name(kind)?;
                let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
                socket.local = Some(UnixAddress::Abstract(name));
                Ok(SyscallReply::Value(0))
            }
            ParsedAddress::Abstract(name) => {
                if self.abstract_exists(kind, &name, Some(id)) {
                    return Err(Errno::AddrInUse);
                }
                let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
                socket.local = Some(UnixAddress::Abstract(name));
                Ok(SyscallReply::Value(0))
            }
            ParsedAddress::Path(name) => {
                if name.ends_with('/') {
                    let trimmed = name.trim_end_matches('/');
                    if trimmed.is_empty() {
                        return Err(Errno::AddrInUse);
                    }
                    let resolved = self.resolve_at(AT_FDCWD as i32, trimmed, false)?;
                    if self.fs.node_info(&resolved).is_some() {
                        return Err(Errno::AddrInUse);
                    }
                    return Err(Errno::NoEnt);
                }
                let resolved = self.resolve_at(AT_FDCWD as i32, &name, false)?;
                if is_proc_path(&resolved) {
                    return Err(Errno::Acces);
                }
                if self.fs.node_info(&resolved).is_some() {
                    return Err(Errno::AddrInUse);
                }
                let parent = self.require_dir_modify(socket_parent(&resolved))?;
                if self.fs.entry_count() >= self.limits.max_files {
                    return Err(Errno::NoSpc);
                }
                let now = self.now_timestamp()?;
                let umask = self.active_process().umask & 0o777;
                let mode = 0o777 & !umask;
                let meta = self.new_child_meta(&parent, mode, false, now);
                let inode = self
                    .fs
                    .create_socket_at(&resolved, meta, now, Some(id))
                    .map_err(crate::sys::fs_errno)?;
                self.bump_fs_generation();
                let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
                socket.local = Some(UnixAddress::Path(name));
                socket.bind_inode = Some(inode);
                Ok(SyscallReply::Value(0))
            }
        }
    }

    pub(crate) fn sys_listen(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        if let Ok(fd) = u32::try_from(args[0]) {
            if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
                let id = *id;
                return self.net_sys_listen(id, args);
            }
        }
        let id = self.fd_socket_id(args[0])?;
        let raw_backlog = args[1] as u32 as i32;
        let backlog = raw_backlog.clamp(0, SOCKET_MAX_BACKLOG as i32) as u32;
        let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
        match socket.kind {
            SocketKind::Dgram => Err(Errno::NotSup),
            SocketKind::Stream | SocketKind::Seqpacket => match &mut socket.state {
                SocketState::Listening {
                    backlog: current, ..
                } => {
                    *current = backlog;
                    Ok(SyscallReply::Value(0))
                }
                SocketState::Unconnected => {
                    if socket.local.is_none() {
                        return Err(Errno::Inval);
                    }
                    socket.state = SocketState::Listening {
                        backlog,
                        queue: VecDeque::new(),
                    };
                    if socket.peer_cred.is_none() {
                        socket.peer_cred = Some(socket.self_cred);
                    }
                    Ok(SyscallReply::Value(0))
                }
                _ => Err(Errno::Inval),
            },
        }
    }

    fn resolve_socket_target(
        &self,
        parsed: &ParsedAddress,
        expected_kind: SocketKind,
    ) -> Result<(u64, SocketKind), Errno> {
        match parsed {
            ParsedAddress::AutoBind => Err(Errno::Inval),
            ParsedAddress::Path(name) => {
                let resolved = self.resolve_at(AT_FDCWD as i32, name, true)?;
                if is_proc_path(&resolved) {
                    return Err(Errno::ConnRefused);
                }
                let info = self.fs.node_info(&resolved).ok_or(Errno::NoEnt)?;
                if info.kind != FileKind::Socket {
                    return Err(Errno::ConnRefused);
                }
                self.require_access_info(&info, MAY_WRITE)?;
                let Some(Some(owner)) = self.fs.socket_owner(&resolved) else {
                    return Err(Errno::ConnRefused);
                };
                let Some(socket) = self.sockets.get(&owner) else {
                    return Err(Errno::ConnRefused);
                };
                Ok((owner, socket.kind))
            }
            ParsedAddress::Abstract(name) => {
                for (id, socket) in &self.sockets {
                    if socket.kind == expected_kind
                        && matches!(
                            &socket.local,
                            Some(UnixAddress::Abstract(existing)) if existing == name
                        )
                    {
                        return Ok((*id, socket.kind));
                    }
                }
                Err(Errno::ConnRefused)
            }
        }
    }

    pub(crate) fn sys_connect(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_connect(id, args, mem);
        }
        let id = self.fd_socket_id(args[0])?;
        let parsed = Self::parse_sockaddr(mem, args[1], args[2])?;
        if matches!(parsed, ParsedAddress::AutoBind) {
            return Err(Errno::Inval);
        }
        let (kind, nonblock) = {
            let socket = self.sockets.get(&id).ok_or(Errno::BadF)?;
            (socket.kind, socket.nonblock)
        };
        match kind {
            SocketKind::Dgram => {
                let (target, target_kind) =
                    self.resolve_socket_target(&parsed, SocketKind::Dgram)?;
                if target_kind != SocketKind::Dgram {
                    return Err(Errno::ProtoType);
                }
                let peer_addr = parsed.to_address()?;
                let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
                let recv = match &mut socket.state {
                    SocketState::Dgram { recv, .. } => std::mem::take(recv),
                    _ => return Err(Errno::Inval),
                };
                socket.state = SocketState::Dgram {
                    recv,
                    peer: DgramPeer::Connected(target),
                };
                socket.peer_addr = Some(peer_addr);
                Ok(SyscallReply::Value(0))
            }
            SocketKind::Stream | SocketKind::Seqpacket => {
                match &self.sockets.get(&id).ok_or(Errno::BadF)?.state {
                    SocketState::Unconnected => {}
                    SocketState::Listening { .. } => return Err(Errno::Inval),
                    SocketState::Stream { .. } | SocketState::Seqpacket { .. } => {
                        return Err(Errno::IsConn);
                    }
                    SocketState::Dgram { .. } => return Err(Errno::Inval),
                }
                let (target, target_kind) = self.resolve_socket_target(&parsed, kind)?;
                if target_kind != kind {
                    return Err(Errno::ProtoType);
                }
                let (backlog, queue_len) =
                    match &self.sockets.get(&target).ok_or(Errno::BadF)?.state {
                        SocketState::Listening { backlog, queue } => (*backlog, queue.len()),
                        _ => return Err(Errno::ConnRefused),
                    };
                if queue_len > backlog as usize {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    self.set_blocked_reason(BlockReason::SocketConnect { listener: target });
                    return Ok(SyscallReply::Blocked);
                }
                if self.total_net_socket_count() >= self.limits.max_sockets {
                    return Err(Errno::NFile);
                }
                let child_id = self.alloc_socket_id();
                let listener = self.sockets.get(&target).ok_or(Errno::BadF)?.clone();
                let client = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
                let listener_local = listener.local.ok_or(Errno::Inval)?;
                let client_local = client.local.clone();
                let mut child = self.create_socket_object(kind, false);
                child.self_cred = listener.self_cred;
                child.peer_cred = Some(client.self_cred);
                child.local = Some(listener_local.clone());
                child.peer_addr = Some(client_local.clone().unwrap_or(UnixAddress::Unnamed));
                child.state = match kind {
                    SocketKind::Stream => SocketState::Stream {
                        peer: Some(id),
                        recv: VecDeque::new(),
                        peer_closed: false,
                        peer_full_close: false,
                        peer_reset: false,
                    },
                    SocketKind::Seqpacket => SocketState::Seqpacket {
                        peer: Some(id),
                        recv: VecDeque::new(),
                        peer_closed: false,
                        peer_full_close: false,
                        peer_reset: false,
                    },
                    SocketKind::Dgram => return Err(Errno::Inval),
                };
                self.sockets.insert(child_id, child);
                {
                    let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
                    socket.peer_addr = Some(listener_local);
                    socket.peer_cred = Some(listener.peer_cred.unwrap_or(listener.self_cred));
                    socket.state = match kind {
                        SocketKind::Stream => SocketState::Stream {
                            peer: Some(child_id),
                            recv: VecDeque::new(),
                            peer_closed: false,
                            peer_full_close: false,
                            peer_reset: false,
                        },
                        SocketKind::Seqpacket => SocketState::Seqpacket {
                            peer: Some(child_id),
                            recv: VecDeque::new(),
                            peer_closed: false,
                            peer_full_close: false,
                            peer_reset: false,
                        },
                        SocketKind::Dgram => return Err(Errno::Inval),
                    };
                }
                if let SocketState::Listening { queue, .. } =
                    &mut self.sockets.get_mut(&target).ok_or(Errno::BadF)?.state
                {
                    queue.push_back(child_id);
                }
                Ok(SyscallReply::Value(0))
            }
        }
    }

    pub(crate) fn sys_accept(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        with_flags: bool,
    ) -> Result<SyscallReply, Errno> {
        if let Ok(fd) = u32::try_from(args[0]) {
            if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
                let id = *id;
                return self.net_sys_accept(id, args, mem, with_flags);
            }
        }
        let flags = if with_flags { args[3] as u32 } else { 0 };
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let id = self.fd_socket_id(args[0])?;
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        if socket.kind == SocketKind::Dgram {
            return Err(Errno::NotSup);
        }
        let SocketState::Listening { queue, .. } = &socket.state else {
            return Err(Errno::Inval);
        };
        if queue.is_empty() {
            if socket.nonblock {
                return Err(Errno::Again);
            }
            self.set_blocked_reason(BlockReason::SocketAccept { sock: id });
            return Ok(SyscallReply::Blocked);
        }
        let newfd = self.alloc_fd_from(0)?;
        let child_id = queue.front().copied().ok_or(Errno::Inval)?;
        let child = self.sockets.get(&child_id).ok_or(Errno::BadF)?.clone();
        if args[1] != 0 {
            let peer = child.peer_addr.clone().unwrap_or(UnixAddress::Unnamed);
            Self::write_sockaddr_user(mem, args[1], args[2], Some(&peer))?;
        }
        if let SocketState::Listening { queue, .. } =
            &mut self.sockets.get_mut(&id).ok_or(Errno::BadF)?.state
        {
            queue.pop_front();
        }
        if let Some(child_socket) = self.sockets.get_mut(&child_id) {
            child_socket.nonblock = flags & SOCK_NONBLOCK != 0;
        }
        let process = self.active_process_mut();
        process.fds.insert(newfd, FdEntry::Socket { id: child_id });
        if flags & SOCK_CLOEXEC != 0 {
            process.cloexec.insert(newfd);
        }
        Ok(SyscallReply::Value(u64::from(newfd)))
    }

    pub(crate) fn sys_getsockname(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        peer: bool,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_sockname(id, peer, args[1], args[2], mem);
        }
        let id = self.fd_socket_id(args[0])?;
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let address = if peer {
            let connected = match &socket.state {
                SocketState::Stream { .. } | SocketState::Seqpacket { .. } => true,
                SocketState::Dgram { peer, .. } => !matches!(peer, DgramPeer::Unconnected),
                SocketState::Unconnected | SocketState::Listening { .. } => false,
            };
            if !connected {
                return Err(Errno::NotConn);
            }
            socket.peer_addr.clone().unwrap_or(UnixAddress::Unnamed)
        } else {
            socket.local.clone().unwrap_or(UnixAddress::Unnamed)
        };
        if args[1] == 0 || args[2] == 0 {
            return Err(Errno::Fault);
        }
        Self::write_sockaddr_user(mem, args[1], args[2], Some(&address))?;
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn sys_shutdown(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_shutdown(id, args[1] as u32);
        }
        let id = self.fd_socket_id(args[0])?;
        let how = args[1] as u32;
        if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
            return Err(Errno::Inval);
        }
        let (kind, peer) = {
            let socket = self.sockets.get(&id).ok_or(Errno::BadF)?;
            let peer = match &socket.state {
                SocketState::Stream { peer, .. } | SocketState::Seqpacket { peer, .. } => *peer,
                _ => None,
            };
            (socket.kind, peer)
        };
        let socket = self.sockets.get_mut(&id).ok_or(Errno::BadF)?;
        if how == SHUT_RD || how == SHUT_RDWR {
            socket.read_shutdown = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            socket.write_shutdown = true;
        }
        if matches!(kind, SocketKind::Stream | SocketKind::Seqpacket) {
            if let Some(peer_id) = peer {
                if let Some(peer_socket) = self.sockets.get_mut(&peer_id) {
                    if how == SHUT_WR || how == SHUT_RDWR {
                        match &mut peer_socket.state {
                            SocketState::Stream { peer_closed, .. }
                            | SocketState::Seqpacket { peer_closed, .. } => {
                                *peer_closed = true;
                            }
                            _ => {}
                        }
                    }
                    if how == SHUT_RDWR {
                        match &mut peer_socket.state {
                            SocketState::Stream {
                                peer_full_close, ..
                            }
                            | SocketState::Seqpacket {
                                peer_full_close, ..
                            } => {
                                *peer_full_close = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(SyscallReply::Value(0))
    }

    fn socket_option_present(value: bool) -> [u8; 4] {
        i32::from(value).to_le_bytes()
    }

    pub(crate) fn sys_getsockopt(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_getsockopt(id, args, mem);
        }
        let id = self.fd_socket_id(args[0])?;
        let level = args[1] as u32;
        let option = args[2] as u32;
        let value_ptr = args[3];
        let len_ptr = args[4];
        if len_ptr == 0 {
            return Err(Errno::Fault);
        }
        let user_len = read_u32(mem, len_ptr)? as usize;
        if level != SOL_SOCKET {
            return Err(Errno::NotSup);
        }
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let value: Vec<u8> = match option {
            SO_TYPE => (socket.kind.code() as i32).to_le_bytes().to_vec(),
            SO_DOMAIN => (AF_UNIX as i32).to_le_bytes().to_vec(),
            SO_PROTOCOL => 0i32.to_le_bytes().to_vec(),
            SO_ACCEPTCONN => {
                Self::socket_option_present(matches!(socket.state, SocketState::Listening { .. }))
                    .to_vec()
            }
            SO_ERROR => 0i32.to_le_bytes().to_vec(),
            SO_SNDBUF | SO_RCVBUF => (SOCKET_STREAM_BUFFER_BYTES as i32).to_le_bytes().to_vec(),
            SO_REUSEADDR => Self::socket_option_present(socket.reuseaddr).to_vec(),
            SO_PASSCRED => Self::socket_option_present(socket.passcred).to_vec(),
            SO_PEERCRED => socket
                .peer_cred
                .unwrap_or(PeerCred::UNSET)
                .encode()
                .to_vec(),
            _ => return Err(Errno::NoProtoOpt),
        };
        let take = user_len.min(value.len());
        if take > 0 {
            if value_ptr == 0 {
                return Err(Errno::Fault);
            }
            mem.write(value_ptr, &value[..take])
                .map_err(|_| Errno::Fault)?;
        }
        write_u32(mem, len_ptr, take as u32)?;
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn sys_setsockopt(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_setsockopt(id, args, mem);
        }
        let id = self.fd_socket_id(args[0])?;
        let level = args[1] as u32;
        let option = args[2] as u32;
        let value_ptr = args[3];
        let optlen = usize::try_from(args[4]).map_err(|_| Errno::Inval)?;
        if optlen < 4 {
            return Err(Errno::Inval);
        }
        if value_ptr == 0 {
            return Err(Errno::Fault);
        }
        if level != SOL_SOCKET {
            return Err(Errno::NotSup);
        }
        let value = read_u32(mem, value_ptr)? as i32;
        match option {
            SO_REUSEADDR => {
                if let Some(socket) = self.sockets.get_mut(&id) {
                    socket.reuseaddr = value != 0;
                }
                Ok(SyscallReply::Value(0))
            }
            SO_PASSCRED => {
                if let Some(socket) = self.sockets.get_mut(&id) {
                    socket.passcred = value != 0;
                }
                Ok(SyscallReply::Value(0))
            }
            SO_SNDBUF | SO_RCVBUF => Ok(SyscallReply::Value(0)),
            _ => Err(Errno::NoProtoOpt),
        }
    }

    /// Increment a live socket reference (fd dup/fork/epoll clone).
    pub(crate) fn clone_socket_ref(&mut self, id: u64) {
        if let Some(socket) = self.sockets.get_mut(&id) {
            socket.refs = socket.refs.saturating_add(1);
        }
    }

    /// Drop one socket reference and perform final teardown at zero.
    pub(crate) fn release_socket_ref(&mut self, id: u64) {
        let Some(socket) = self.sockets.get_mut(&id) else {
            return;
        };
        if socket.refs == 0 {
            return;
        }
        socket.refs -= 1;
        if socket.refs > 0 {
            return;
        }
        let Some(socket) = self.sockets.remove(&id) else {
            return;
        };
        let now = Timestamp::from_unix_ns(REALTIME_EPOCH_NS.saturating_add(self.clock_ns));
        if let Some(inode) = socket.bind_inode {
            let _ = self.fs.set_socket_owner_by_inode(inode, None, now);
        }
        // Close detaches a stream/seqpacket peer (normal EOF/HUP, not reset).
        if let Some(peer_id) = match &socket.state {
            SocketState::Stream { peer, .. } | SocketState::Seqpacket { peer, .. } => *peer,
            _ => None,
        } {
            if let Some(peer) = self.sockets.get_mut(&peer_id) {
                match &mut peer.state {
                    SocketState::Stream {
                        peer: peer_link,
                        peer_closed,
                        peer_full_close,
                        ..
                    }
                    | SocketState::Seqpacket {
                        peer: peer_link,
                        peer_closed,
                        peer_full_close,
                        ..
                    } if *peer_link == Some(id) => {
                        *peer_link = None;
                        *peer_closed = true;
                        *peer_full_close = true;
                    }
                    _ => {}
                }
            }
        }
        // Datagram connections targeting this socket become Closed and report
        // ECONNREFUSED once on their next default send.
        let mut dgram_watchers = Vec::new();
        for (other_id, other) in &self.sockets {
            if let SocketState::Dgram {
                peer: DgramPeer::Connected(target),
                ..
            } = &other.state
            {
                if *target == id {
                    dgram_watchers.push(*other_id);
                }
            }
        }
        for other_id in dgram_watchers {
            if let Some(other) = self.sockets.get_mut(&other_id) {
                if let SocketState::Dgram { peer, .. } = &mut other.state {
                    if *peer == DgramPeer::Connected(id) {
                        *peer = DgramPeer::Closed;
                    }
                }
            }
        }
        // A listening socket resets every queued unaccepted client and drops
        // the queue references.
        if let SocketState::Listening { queue, .. } = &socket.state {
            let children: Vec<u64> = queue.iter().copied().collect();
            for child_id in &children {
                let client_id = match self.sockets.get(child_id).map(|child| &child.state) {
                    Some(SocketState::Stream {
                        peer: Some(client), ..
                    })
                    | Some(SocketState::Seqpacket {
                        peer: Some(client), ..
                    }) => Some(*client),
                    _ => None,
                };
                if let Some(client_id) = client_id {
                    if let Some(client) = self.sockets.get_mut(&client_id) {
                        match &mut client.state {
                            SocketState::Stream {
                                peer,
                                peer_closed,
                                peer_full_close,
                                peer_reset,
                                ..
                            }
                            | SocketState::Seqpacket {
                                peer,
                                peer_closed,
                                peer_full_close,
                                peer_reset,
                                ..
                            } if *peer == Some(*child_id) => {
                                *peer = None;
                                *peer_closed = true;
                                *peer_full_close = true;
                                *peer_reset = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            for child_id in children {
                self.release_socket_ref(child_id);
            }
        }
        // An AF_UNIX close may free a slot reserved for a standing TCP accept.
        self.net_enqueue_due_requests();
    }
}

const MAX_SOCKET_WRITE_PAYLOAD: usize = MAX_IO_CHUNK;

fn packet_total_bytes(packets: &VecDeque<Packet>) -> usize {
    packets.iter().map(|packet| packet.data.len()).sum()
}

fn dgram_total_bytes(datagrams: &VecDeque<Datagram>) -> usize {
    datagrams.iter().map(|datagram| datagram.data.len()).sum()
}

fn packet_queue_can_fit(packets_len: usize, bytes: usize, needed: usize) -> bool {
    packets_len < SOCKET_PACKET_QUEUE_PACKETS
        && bytes
            .checked_add(needed)
            .is_some_and(|total| total <= SOCKET_PACKET_QUEUE_BYTES)
}

fn dgram_queue_can_fit(datagrams_len: usize, bytes: usize, needed: usize) -> bool {
    datagrams_len < SOCKET_PACKET_QUEUE_PACKETS
        && bytes
            .checked_add(needed)
            .is_some_and(|total| total <= SOCKET_PACKET_QUEUE_BYTES)
}

fn stream_peer_free(socket: &Socket) -> Option<usize> {
    let SocketState::Stream { recv, .. } = &socket.state else {
        return None;
    };
    Some(SOCKET_STREAM_BUFFER_BYTES.saturating_sub(recv.len()))
}

fn seqpacket_peer_room(socket: &Socket, needed: usize) -> Option<bool> {
    let SocketState::Seqpacket { recv, .. } = &socket.state else {
        return None;
    };
    Some(packet_queue_can_fit(
        recv.len(),
        packet_total_bytes(recv),
        needed,
    ))
}

fn dgram_peer_room(socket: &Socket, needed: usize) -> Option<bool> {
    let SocketState::Dgram { recv, .. } = &socket.state else {
        return None;
    };
    Some(dgram_queue_can_fit(
        recv.len(),
        dgram_total_bytes(recv),
        needed,
    ))
}

pub(crate) fn read_iovec_entry(
    mem: &GuestMemory,
    iov: u64,
    index: usize,
) -> Result<(u64, u64), Errno> {
    let offset = (index as u64).checked_mul(16).ok_or(Errno::Fault)?;
    let entry = iov.checked_add(offset).ok_or(Errno::Fault)?;
    let base = mem.read_u64(entry).map_err(|_| Errno::Fault)?;
    let len = mem
        .read_u64(entry.checked_add(8).ok_or(Errno::Fault)?)
        .map_err(|_| Errno::Fault)?;
    Ok((base, len))
}

pub(crate) fn gather_iovecs(
    mem: &GuestMemory,
    iov: u64,
    count: usize,
    max: usize,
) -> Result<Vec<u8>, Errno> {
    let mut entries = Vec::with_capacity(count);
    let mut total = 0usize;
    for index in 0..count {
        let (base, len) = read_iovec_entry(mem, iov, index)?;
        let len = usize::try_from(len).map_err(|_| Errno::MsgSize)?;
        total = total.checked_add(len).ok_or(Errno::MsgSize)?;
        if total > max {
            return Err(Errno::MsgSize);
        }
        entries.push((base, len));
    }
    let mut out = Vec::with_capacity(total);
    for (base, len) in entries {
        if len == 0 {
            continue;
        }
        let bytes = mem.read(base, len).map_err(|_| Errno::Fault)?;
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

pub(crate) fn scatter_to_iovecs(
    mem: &mut GuestMemory,
    iov: u64,
    count: usize,
    data: &[u8],
    limit: usize,
) -> Result<usize, Errno> {
    let mut written = 0usize;
    for index in 0..count {
        if written >= limit || written >= data.len() {
            break;
        }
        let (base, len) = read_iovec_entry(mem, iov, index)?;
        let len = usize::try_from(len).map_err(|_| Errno::Inval)?;
        let take = len.min(limit - written).min(data.len() - written);
        if take > 0 {
            mem.write(base, &data[written..written + take])
                .map_err(|_| Errno::Fault)?;
            written += take;
        }
    }
    Ok(written)
}

pub(crate) fn iovec_total(mem: &GuestMemory, iov: u64, count: usize) -> Result<usize, Errno> {
    let mut total = 0usize;
    for index in 0..count {
        let (_, len) = read_iovec_entry(mem, iov, index)?;
        let len = usize::try_from(len).map_err(|_| Errno::MsgSize)?;
        total = total.checked_add(len).ok_or(Errno::MsgSize)?;
    }
    Ok(total)
}

fn socket_state_has_data(state: &SocketState) -> bool {
    match state {
        SocketState::Stream { recv, .. } => !recv.is_empty(),
        SocketState::Seqpacket { recv, .. } => !recv.is_empty(),
        SocketState::Dgram { recv, .. } => !recv.is_empty(),
        SocketState::Unconnected | SocketState::Listening { .. } => false,
    }
}

impl Kernel {
    fn socket_epipe(&mut self, no_signal: bool) -> Errno {
        if !no_signal {
            self.active_thread_mut().signal.queue(SIGPIPE);
        }
        Errno::Pipe
    }

    fn socket_recv_source(&self, socket: &Socket) -> Option<UnixAddress> {
        socket
            .peer_addr
            .clone()
            .filter(|addr| !matches!(addr, UnixAddress::Unnamed))
    }

    fn stream_peer_readable_error(
        &mut self,
        id: u64,
        peer: Option<u64>,
        peer_closed: bool,
        peer_reset: bool,
        no_signal: bool,
    ) -> Result<u64, Errno> {
        if self.sockets.get(&id).is_some_and(|s| s.write_shutdown) {
            return Err(self.socket_epipe(no_signal));
        }
        let _ = (peer_closed, peer_reset);
        let Some(peer_id) = peer else {
            return Err(self.socket_epipe(no_signal));
        };
        match self.sockets.get(&peer_id) {
            Some(peer_socket) if !peer_socket.read_shutdown => Ok(peer_id),
            _ => Err(self.socket_epipe(no_signal)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn socket_recv_io(
        &mut self,
        id: u64,
        buf: u64,
        count: u64,
        flags: u32,
        src_addr_ptr: u64,
        src_len_ptr: u64,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        if flags & MSG_OOB != 0 {
            return Err(Errno::Inval);
        }
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let nonblock = socket.nonblock || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let trunc = flags & MSG_TRUNC != 0;
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        match socket.kind {
            SocketKind::Stream => {
                let SocketState::Stream {
                    peer,
                    recv,
                    peer_closed,
                    peer_full_close,
                    peer_reset,
                } = &socket.state
                else {
                    return Err(Errno::Inval);
                };
                if !recv.is_empty() {
                    let take = want.min(recv.len());
                    let source = self.socket_recv_source(&socket);
                    if src_addr_ptr != 0 {
                        Self::write_sockaddr_user(mem, src_addr_ptr, src_len_ptr, source.as_ref())?;
                    }
                    if take > 0 {
                        let data: Vec<u8> = recv.iter().take(take).copied().collect();
                        mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                    }
                    if !peek && take > 0 {
                        if let Some(SocketState::Stream { recv, .. }) =
                            &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                        {
                            recv.drain(..take);
                        }
                    }
                    return Ok(IoOutcome::Done(take as u64));
                }
                if *peer_reset {
                    if let Some(SocketState::Stream { peer_reset, .. }) =
                        &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                    {
                        *peer_reset = false;
                    }
                    return Err(Errno::ConnReset);
                }
                if *peer_closed || *peer_full_close || socket.read_shutdown {
                    if src_addr_ptr != 0 {
                        let source = self.socket_recv_source(&socket);
                        Self::write_sockaddr_user(mem, src_addr_ptr, src_len_ptr, source.as_ref())?;
                    }
                    return Ok(IoOutcome::Done(0));
                }
                let _ = peer;
                if nonblock {
                    return Err(Errno::Again);
                }
                Ok(IoOutcome::Blocked(BlockReason::SocketRead { sock: id }))
            }
            SocketKind::Seqpacket => {
                let SocketState::Seqpacket {
                    recv,
                    peer_closed,
                    peer_full_close,
                    peer_reset,
                    ..
                } = &socket.state
                else {
                    return Err(Errno::Inval);
                };
                if let Some(packet) = recv.front() {
                    let full_len = packet.data.len();
                    let copied = want.min(full_len);
                    let source = self.socket_recv_source(&socket);
                    if src_addr_ptr != 0 {
                        Self::write_sockaddr_user(mem, src_addr_ptr, src_len_ptr, source.as_ref())?;
                    }
                    if copied > 0 {
                        mem.write(buf, &packet.data[..copied])
                            .map_err(|_| Errno::Fault)?;
                    }
                    if !peek {
                        if let Some(SocketState::Seqpacket { recv, .. }) =
                            &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                        {
                            recv.pop_front();
                        }
                    }
                    let reported = if trunc { full_len } else { copied };
                    return Ok(IoOutcome::Done(reported as u64));
                }
                if *peer_reset {
                    if let Some(SocketState::Seqpacket { peer_reset, .. }) =
                        &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                    {
                        *peer_reset = false;
                    }
                    return Err(Errno::ConnReset);
                }
                if *peer_closed || *peer_full_close || socket.read_shutdown {
                    if src_addr_ptr != 0 {
                        let source = self.socket_recv_source(&socket);
                        Self::write_sockaddr_user(mem, src_addr_ptr, src_len_ptr, source.as_ref())?;
                    }
                    return Ok(IoOutcome::Done(0));
                }
                if nonblock {
                    return Err(Errno::Again);
                }
                Ok(IoOutcome::Blocked(BlockReason::SocketRead { sock: id }))
            }
            SocketKind::Dgram => {
                let SocketState::Dgram { recv, .. } = &socket.state else {
                    return Err(Errno::Inval);
                };
                if let Some(datagram) = recv.front() {
                    let full_len = datagram.data.len();
                    let copied = want.min(full_len);
                    if src_addr_ptr != 0 {
                        Self::write_sockaddr_user(
                            mem,
                            src_addr_ptr,
                            src_len_ptr,
                            datagram.src.as_ref(),
                        )?;
                    }
                    if copied > 0 {
                        mem.write(buf, &datagram.data[..copied])
                            .map_err(|_| Errno::Fault)?;
                    }
                    if !peek {
                        if let Some(SocketState::Dgram { recv, .. }) =
                            &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                        {
                            recv.pop_front();
                        }
                    }
                    let reported = if trunc { full_len } else { copied };
                    return Ok(IoOutcome::Done(reported as u64));
                }
                if nonblock {
                    return Err(Errno::Again);
                }
                Ok(IoOutcome::Blocked(BlockReason::SocketRead { sock: id }))
            }
        }
    }

    fn resolve_dgram_destination(
        &self,
        dest_ptr: u64,
        dest_len: u64,
        mem: &GuestMemory,
    ) -> Result<u64, Errno> {
        let parsed = Self::parse_sockaddr(mem, dest_ptr, dest_len)?;
        if matches!(parsed, ParsedAddress::AutoBind) {
            return Err(Errno::Inval);
        }
        let (target, kind) = self.resolve_socket_target(&parsed, SocketKind::Dgram)?;
        if kind != SocketKind::Dgram {
            return Err(Errno::ProtoType);
        }
        Ok(target)
    }

    fn socket_send_data(
        &mut self,
        id: u64,
        data: &[u8],
        flags: u32,
        explicit_dgram_target: Option<u64>,
    ) -> Result<IoOutcome, Errno> {
        let no_signal = flags & MSG_NOSIGNAL != 0;
        let dontwait = flags & MSG_DONTWAIT != 0;
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let nonblock = socket.nonblock || dontwait;
        match socket.kind {
            SocketKind::Stream => {
                let SocketState::Stream {
                    peer,
                    peer_closed,
                    peer_reset,
                    ..
                } = &socket.state
                else {
                    return Err(Errno::NotConn);
                };
                if !matches!(socket.state, SocketState::Stream { .. }) {
                    return Err(Errno::NotConn);
                }
                let peer_id = self.stream_peer_readable_error(
                    id,
                    *peer,
                    *peer_closed,
                    *peer_reset,
                    no_signal,
                )?;
                if data.is_empty() {
                    return Ok(IoOutcome::Done(0));
                }
                let want = data.len().min(MAX_SOCKET_WRITE_PAYLOAD);
                let free = self
                    .sockets
                    .get(&peer_id)
                    .and_then(stream_peer_free)
                    .ok_or_else(|| self.socket_epipe(no_signal))?;
                let atomic = want <= SOCKET_STREAM_BUFFER_BYTES;
                if atomic && free < want && !nonblock {
                    return Ok(IoOutcome::Blocked(BlockReason::SocketWrite {
                        sock: id,
                        peer: Some(peer_id),
                        needed: want,
                    }));
                }
                if free == 0 {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::SocketWrite {
                        sock: id,
                        peer: Some(peer_id),
                        needed: 1,
                    }));
                }
                let take = want.min(free);
                if let Some(peer_socket) = self.sockets.get_mut(&peer_id) {
                    if let SocketState::Stream { recv, .. } = &mut peer_socket.state {
                        recv.extend(data[..take].iter().copied());
                    }
                }
                Ok(IoOutcome::Done(take as u64))
            }
            SocketKind::Seqpacket => {
                let SocketState::Seqpacket {
                    peer,
                    peer_closed,
                    peer_reset,
                    ..
                } = &socket.state
                else {
                    return Err(Errno::NotConn);
                };
                let peer_id = self.stream_peer_readable_error(
                    id,
                    *peer,
                    *peer_closed,
                    *peer_reset,
                    no_signal,
                )?;
                let want = data.len();
                if want > SOCKET_PACKET_MAX_BYTES {
                    return Err(Errno::MsgSize);
                }
                let fits = self
                    .sockets
                    .get(&peer_id)
                    .and_then(|peer_socket| seqpacket_peer_room(peer_socket, want))
                    .ok_or_else(|| self.socket_epipe(no_signal))?;
                if !fits {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::SocketWrite {
                        sock: id,
                        peer: Some(peer_id),
                        needed: want,
                    }));
                }
                if let Some(peer_socket) = self.sockets.get_mut(&peer_id) {
                    if let SocketState::Seqpacket { recv, .. } = &mut peer_socket.state {
                        recv.push_back(Packet {
                            data: data.to_vec(),
                        });
                    }
                }
                Ok(IoOutcome::Done(want as u64))
            }
            SocketKind::Dgram => {
                if socket.write_shutdown {
                    return Err(self.socket_epipe(no_signal));
                }
                let target =
                    if let Some(target) = explicit_dgram_target {
                        target
                    } else {
                        let SocketState::Dgram { peer, .. } = &socket.state else {
                            return Err(Errno::Inval);
                        };
                        match *peer {
                            DgramPeer::Unconnected => return Err(Errno::NotConn),
                            DgramPeer::Closed => {
                                if let Some(socket) = self.sockets.get_mut(&id) {
                                    let recv = match &socket.state {
                                        SocketState::Dgram { recv, .. } => recv.clone(),
                                        _ => VecDeque::new(),
                                    };
                                    socket.state = SocketState::Dgram {
                                        recv,
                                        peer: DgramPeer::Unconnected,
                                    };
                                    socket.peer_addr = None;
                                }
                                return Err(Errno::ConnRefused);
                            }
                            DgramPeer::Connected(target) => {
                                if !self.sockets.get(&target).is_some_and(|peer_socket| {
                                    peer_socket.kind == SocketKind::Dgram
                                }) {
                                    if let Some(socket) = self.sockets.get_mut(&id) {
                                        let recv = match &socket.state {
                                            SocketState::Dgram { recv, .. } => recv.clone(),
                                            _ => VecDeque::new(),
                                        };
                                        socket.state = SocketState::Dgram {
                                            recv,
                                            peer: DgramPeer::Unconnected,
                                        };
                                        socket.peer_addr = None;
                                    }
                                    return Err(Errno::ConnRefused);
                                }
                                target
                            }
                        }
                    };
                let target_socket = self.sockets.get(&target).ok_or(Errno::ConnRefused)?;
                if target_socket.read_shutdown {
                    return Err(self.socket_epipe(no_signal));
                }
                let want = data.len();
                if want > SOCKET_PACKET_MAX_BYTES {
                    return Err(Errno::MsgSize);
                }
                let fits = dgram_peer_room(target_socket, want).ok_or(Errno::ConnRefused)?;
                if !fits {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::SocketWrite {
                        sock: id,
                        peer: Some(target),
                        needed: want,
                    }));
                }
                let src = socket.local.clone();
                if let Some(target_socket) = self.sockets.get_mut(&target) {
                    if let SocketState::Dgram { recv, .. } = &mut target_socket.state {
                        recv.push_back(Datagram {
                            data: data.to_vec(),
                            src,
                        });
                    }
                }
                Ok(IoOutcome::Done(want as u64))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn socket_send_io(
        &mut self,
        id: u64,
        buf: u64,
        count: u64,
        flags: u32,
        dest_ptr: u64,
        dest_len: u64,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let no_signal = flags & MSG_NOSIGNAL != 0;
        if socket.kind != SocketKind::Dgram && dest_ptr != 0 && dest_len != 0 {
            return match socket.state {
                SocketState::Stream { .. } | SocketState::Seqpacket { .. } => Err(Errno::IsConn),
                _ => Err(Errno::NotSup),
            };
        }
        if socket.kind == SocketKind::Dgram && socket.write_shutdown {
            return Err(self.socket_epipe(no_signal));
        }
        let explicit_target = if socket.kind == SocketKind::Dgram && dest_ptr != 0 && dest_len != 0
        {
            Some(self.resolve_dgram_destination(dest_ptr, dest_len, mem)?)
        } else {
            None
        };
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        if want > 0 && socket.kind == SocketKind::Dgram && want > SOCKET_PACKET_MAX_BYTES {
            return Err(Errno::MsgSize);
        }
        if want > 0 && socket.kind == SocketKind::Seqpacket && want > SOCKET_PACKET_MAX_BYTES {
            return Err(Errno::MsgSize);
        }
        let data = if want > 0 {
            if buf == 0 {
                return Err(Errno::Fault);
            }
            mem.read(buf, want).map_err(|_| Errno::Fault)?
        } else {
            Vec::new()
        };
        if matches!(socket.kind, SocketKind::Dgram | SocketKind::Seqpacket) {
            if let SocketState::Dgram { .. } = socket.state {
                // explicit_target None handled inside socket_send_data
            }
        }
        self.socket_send_data(id, &data, flags, explicit_target)
    }

    pub(crate) fn sys_sendto(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_sendto(id, args, mem);
        }
        let id = self.fd_socket_id(args[0])?;
        let outcome =
            self.socket_send_io(id, args[1], args[2], args[3] as u32, args[4], args[5], mem)?;
        match outcome {
            IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
            IoOutcome::Blocked(reason) => {
                self.set_blocked_reason(reason);
                Ok(SyscallReply::Blocked)
            }
        }
    }

    pub(crate) fn sys_recvfrom(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            return self.net_sys_recvfrom(id, args, mem);
        }
        let id = self.fd_socket_id(args[0])?;
        let outcome =
            self.socket_recv_io(id, args[1], args[2], args[3] as u32, args[4], args[5], mem)?;
        match outcome {
            IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
            IoOutcome::Blocked(reason) => {
                self.set_blocked_reason(reason);
                Ok(SyscallReply::Blocked)
            }
        }
    }

    pub(crate) fn socket_writev_io(
        &mut self,
        id: u64,
        iov: u64,
        count: usize,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        let kind = self.sockets.get(&id).ok_or(Errno::BadF)?.kind;
        if kind == SocketKind::Stream {
            let mut total = 0u64;
            for index in 0..count {
                let (base, len) = read_iovec_entry(mem, iov, index)?;
                if len == 0 {
                    continue;
                }
                match self.socket_send_io(id, base, len, 0, 0, 0, mem) {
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
            return Ok(IoOutcome::Done(total));
        }
        let data = gather_iovecs(mem, iov, count, SOCKET_PACKET_MAX_BYTES)?;
        self.socket_send_data(id, &data, 0, None)
    }

    pub(crate) fn socket_readv_packet_io(
        &mut self,
        id: u64,
        iov: u64,
        count: usize,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        let socket = self.sockets.get(&id).ok_or(Errno::BadF)?.clone();
        let total = iovec_total(mem, iov, count)?;
        match &socket.state {
            SocketState::Dgram { recv, .. } => {
                if let Some(datagram) = recv.front() {
                    let copied = total.min(datagram.data.len());
                    if copied > 0 {
                        scatter_to_iovecs(mem, iov, count, &datagram.data, copied)?;
                    }
                    if let Some(SocketState::Dgram { recv, .. }) =
                        &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                    {
                        recv.pop_front();
                    }
                    return Ok(IoOutcome::Done(copied as u64));
                }
                if socket.nonblock {
                    return Err(Errno::Again);
                }
                Ok(IoOutcome::Blocked(BlockReason::SocketRead { sock: id }))
            }
            SocketState::Seqpacket {
                recv,
                peer_closed,
                peer_full_close,
                peer_reset,
                ..
            } => {
                if let Some(packet) = recv.front() {
                    let copied = total.min(packet.data.len());
                    if copied > 0 {
                        scatter_to_iovecs(mem, iov, count, &packet.data, copied)?;
                    }
                    if let Some(SocketState::Seqpacket { recv, .. }) =
                        &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                    {
                        recv.pop_front();
                    }
                    return Ok(IoOutcome::Done(copied as u64));
                }
                if *peer_reset {
                    if let Some(SocketState::Seqpacket { peer_reset, .. }) =
                        &mut self.sockets.get_mut(&id).map(|s| &mut s.state)
                    {
                        *peer_reset = false;
                    }
                    return Err(Errno::ConnReset);
                }
                if *peer_closed || *peer_full_close || socket.read_shutdown {
                    return Ok(IoOutcome::Done(0));
                }
                if socket.nonblock {
                    return Err(Errno::Again);
                }
                Ok(IoOutcome::Blocked(BlockReason::SocketRead { sock: id }))
            }
            _ => Err(Errno::Inval),
        }
    }

    pub(crate) fn socket_poll_revents(&self, id: u64, events: i16) -> i16 {
        let Some(socket) = self.sockets.get(&id) else {
            return POLLERR;
        };
        let want_in = events & POLLIN != 0;
        let want_out = events & POLLOUT != 0;
        let want_rdhup = events & POLLRDHUP != 0;
        let mut out = 0i16;
        match &socket.state {
            SocketState::Unconnected => {
                if want_out {
                    out |= POLLOUT;
                }
                out |= POLLHUP;
            }
            SocketState::Listening { queue, .. } => {
                if want_in && !queue.is_empty() {
                    out |= POLLIN;
                }
            }
            SocketState::Stream {
                peer,
                peer_closed,
                peer_full_close,
                peer_reset,
                ..
            }
            | SocketState::Seqpacket {
                peer,
                peer_closed,
                peer_full_close,
                peer_reset,
                ..
            } => {
                let has_data = socket_state_has_data(&socket.state);
                if want_in && (has_data || *peer_closed || *peer_reset || socket.read_shutdown) {
                    out |= POLLIN;
                }
                if want_out {
                    let writable = if *peer_closed || *peer_reset || peer.is_none() {
                        true
                    } else if let Some(peer_id) = peer {
                        match &socket.state {
                            SocketState::Stream { .. } => self
                                .sockets
                                .get(peer_id)
                                .and_then(stream_peer_free)
                                .is_some_and(|free| free > 0),
                            SocketState::Seqpacket { .. } => self
                                .sockets
                                .get(peer_id)
                                .and_then(|peer_socket| seqpacket_peer_room(peer_socket, 1))
                                .unwrap_or(false),
                            _ => false,
                        }
                    } else {
                        true
                    };
                    if writable {
                        out |= POLLOUT;
                    }
                }
                if (*peer_closed || socket.read_shutdown) && want_rdhup {
                    out |= POLLRDHUP;
                }
                if *peer_reset {
                    out |= POLLERR | POLLHUP;
                } else if *peer_full_close || (socket.read_shutdown && socket.write_shutdown) {
                    out |= POLLHUP;
                }
            }
            SocketState::Dgram { recv, peer } => {
                if want_in && (!recv.is_empty() || socket.read_shutdown) {
                    out |= POLLIN;
                }
                if want_rdhup && socket.read_shutdown {
                    out |= POLLRDHUP;
                }
                if want_out {
                    let writable = match peer {
                        DgramPeer::Unconnected => true,
                        DgramPeer::Connected(target) => self
                            .sockets
                            .get(target)
                            .and_then(|target_socket| dgram_peer_room(target_socket, 1))
                            .unwrap_or(false),
                        DgramPeer::Closed => false,
                    };
                    if writable {
                        out |= POLLOUT;
                    }
                }
                if socket.read_shutdown && socket.write_shutdown {
                    out |= POLLHUP;
                }
            }
        }
        out
    }

    pub(crate) fn socket_read_wake_ready(&self, sock: u64) -> bool {
        let Some(socket) = self.sockets.get(&sock) else {
            return true;
        };
        match &socket.state {
            SocketState::Stream {
                peer_closed,
                peer_reset,
                ..
            }
            | SocketState::Seqpacket {
                peer_closed,
                peer_reset,
                ..
            } => {
                socket_state_has_data(&socket.state)
                    || *peer_closed
                    || *peer_reset
                    || socket.read_shutdown
            }
            SocketState::Dgram { recv, .. } => !recv.is_empty(),
            SocketState::Unconnected | SocketState::Listening { .. } => true,
        }
    }

    pub(crate) fn socket_accept_wake_ready(&self, sock: u64) -> bool {
        match self.sockets.get(&sock) {
            Some(socket) => match &socket.state {
                SocketState::Listening { queue, .. } => !queue.is_empty(),
                _ => true,
            },
            None => true,
        }
    }

    pub(crate) fn socket_connect_wake_ready(&self, listener: u64) -> bool {
        match self.sockets.get(&listener) {
            Some(socket) => match &socket.state {
                SocketState::Listening { backlog, queue } => queue.len() <= *backlog as usize,
                _ => true,
            },
            None => true,
        }
    }

    pub(crate) fn socket_write_wake_ready(
        &self,
        sock: u64,
        peer: Option<u64>,
        needed: usize,
    ) -> bool {
        let Some(socket) = self.sockets.get(&sock) else {
            return true;
        };
        if socket.write_shutdown {
            return true;
        }
        match socket.kind {
            SocketKind::Stream => {
                let SocketState::Stream {
                    peer: linked,
                    peer_closed,
                    peer_reset,
                    ..
                } = &socket.state
                else {
                    return true;
                };
                let Some(peer_id) = peer.or(*linked) else {
                    return true;
                };
                if *peer_closed || *peer_reset {
                    return true;
                }
                let Some(peer_socket) = self.sockets.get(&peer_id) else {
                    return true;
                };
                if peer_socket.read_shutdown {
                    return true;
                }
                stream_peer_free(peer_socket).is_some_and(|free| free >= needed)
            }
            SocketKind::Seqpacket => {
                let SocketState::Seqpacket {
                    peer: linked,
                    peer_closed,
                    peer_reset,
                    ..
                } = &socket.state
                else {
                    return true;
                };
                let Some(peer_id) = peer.or(*linked) else {
                    return true;
                };
                if *peer_closed || *peer_reset {
                    return true;
                }
                let Some(peer_socket) = self.sockets.get(&peer_id) else {
                    return true;
                };
                if peer_socket.read_shutdown {
                    return true;
                }
                seqpacket_peer_room(peer_socket, needed).unwrap_or(true)
            }
            SocketKind::Dgram => {
                let target = match peer {
                    Some(target) => Some(target),
                    None => match &socket.state {
                        SocketState::Dgram {
                            peer: DgramPeer::Connected(target),
                            ..
                        } => Some(*target),
                        _ => None,
                    },
                };
                let Some(target) = target else {
                    return true;
                };
                let Some(target_socket) = self.sockets.get(&target) else {
                    return true;
                };
                dgram_peer_room(target_socket, needed).unwrap_or(true)
            }
        }
    }
}

impl Kernel {
    fn validate_unix_address(address: &UnixAddress, allow_unnamed: bool) -> Result<(), String> {
        if !address.is_valid() {
            return Err("invalid AF_UNIX address".to_string());
        }
        if matches!(address, UnixAddress::Unnamed) && !allow_unnamed {
            return Err("unnamed AF_UNIX address is not allowed here".to_string());
        }
        Ok(())
    }

    /// Validate the complete socket table, pathname bindings, queue bounds and
    /// exact reference counts. Called by machine snapshot validation.
    ///
    /// # Errors
    ///
    /// Returns a description of the first corrupt socket invariant.
    pub fn validate_socket_state(&self) -> Result<(), String> {
        if self.sockets.len() > self.limits.max_sockets {
            return Err(format!(
                "socket count {} exceeds max_sockets {}",
                self.sockets.len(),
                self.limits.max_sockets
            ));
        }
        if self.next_socket_id == 0 {
            return Err("next socket id is zero".to_string());
        }
        if self.next_autobind_id == 0 || self.next_autobind_id > 0xf_ffff {
            return Err("next autobind id is out of range".to_string());
        }
        let mut expected_refs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut exposed: BTreeSet<u64> = BTreeSet::new();
        let mut abstract_names: BTreeSet<(SocketKind, Vec<u8>)> = BTreeSet::new();
        let mut queued_children: BTreeSet<u64> = BTreeSet::new();

        for (pid, process) in &self.processes {
            for (&fd, entry) in &process.fds {
                if let FdEntry::Socket { id } = entry {
                    if !self.sockets.contains_key(id) {
                        return Err(format!(
                            "process {pid} descriptor {fd} references missing socket {id}"
                        ));
                    }
                    *expected_refs.entry(*id).or_insert(0) += 1;
                    exposed.insert(*id);
                }
            }
        }
        for (epoll_id, epoll) in &self.epolls {
            for (&fd, interest) in &epoll.interests {
                if let FdEntry::Socket { id } = &interest.target {
                    if !self.sockets.contains_key(id) {
                        return Err(format!(
                            "epoll {epoll_id} interest {fd} references missing socket {id}"
                        ));
                    }
                    *expected_refs.entry(*id).or_insert(0) += 1;
                    exposed.insert(*id);
                }
            }
        }
        for (tid, thread) in &self.threads {
            let Some(reason) = &thread.blocked else {
                continue;
            };
            match reason {
                BlockReason::SocketRead { sock } | BlockReason::SocketAccept { sock } => {
                    if !self.sockets.contains_key(sock) {
                        return Err(format!("thread {tid} blocks on missing socket {sock}"));
                    }
                    *expected_refs.entry(*sock).or_insert(0) += 1;
                }
                BlockReason::SocketWrite { sock, peer, needed } => {
                    let socket = self
                        .sockets
                        .get(sock)
                        .ok_or_else(|| format!("thread {tid} blocks on missing socket {sock}"))?;
                    let limit = if socket.kind == SocketKind::Stream {
                        if *needed == 0 {
                            return Err(format!("thread {tid} has zero-length stream socket wait"));
                        }
                        SOCKET_STREAM_BUFFER_BYTES
                    } else {
                        SOCKET_PACKET_MAX_BYTES
                    };
                    if *needed > limit {
                        return Err(format!("thread {tid} has invalid socket write wait size"));
                    }
                    let _ = peer;
                    *expected_refs.entry(*sock).or_insert(0) += 1;
                }
                BlockReason::SocketConnect { listener } => {
                    if let Some(socket) = self.sockets.get(listener) {
                        if !matches!(socket.state, SocketState::Listening { .. }) {
                            return Err(format!(
                                "thread {tid} connects to non-listening socket {listener}"
                            ));
                        }
                    }
                }
                _ => {}
            }
        }

        for (&id, socket) in &self.sockets {
            if id == 0 || id >= self.next_socket_id {
                return Err(format!("socket id {id} is not ahead of next_socket_id"));
            }
            if socket.refs == 0 {
                return Err(format!("socket {id} has no live references"));
            }
            if socket.self_cred.pid == 0 {
                return Err(format!("socket {id} has invalid self credentials"));
            }
            if socket.peer_cred.is_some_and(|cred| cred.pid == 0) {
                return Err(format!("socket {id} has invalid peer credentials"));
            }
            if let Some(local) = &socket.local {
                Self::validate_unix_address(local, false)
                    .map_err(|message| format!("socket {id} local {message}"))?;
                match local {
                    UnixAddress::Path(path) => {
                        if path.len() > SUN_PATH_MAX - 1 {
                            return Err(format!("socket {id} pathname exceeds limit"));
                        }
                        if socket.bind_inode.is_none()
                            && (!matches!(socket.kind, SocketKind::Stream | SocketKind::Seqpacket)
                                || !matches!(
                                    socket.state,
                                    SocketState::Stream { .. } | SocketState::Seqpacket { .. }
                                ))
                        {
                            return Err(format!(
                                "socket {id} pathname address lacks a binding inode"
                            ));
                        }
                    }
                    UnixAddress::Abstract(name) => {
                        if !abstract_names.insert((socket.kind, name.clone())) {
                            return Err(format!("socket {id} duplicates an abstract name"));
                        }
                    }
                    UnixAddress::Unnamed => unreachable!(),
                }
            }
            if let Some(peer) = &socket.peer_addr {
                Self::validate_unix_address(peer, true)
                    .map_err(|message| format!("socket {id} peer {message}"))?;
            }
            if let Some(inode) = socket.bind_inode {
                if !matches!(socket.local, Some(UnixAddress::Path(_))) {
                    return Err(format!(
                        "socket {id} has a pathname binding without a pathname address"
                    ));
                }
                if let Some(info) = self.fs.inode_info(inode) {
                    if info.kind != FileKind::Socket
                        || self.fs.socket_owner_by_inode(inode) != Some(Some(id))
                    {
                        return Err(format!(
                            "socket {id} binding inode {inode} is not owned by the socket"
                        ));
                    }
                }
            }
            match (&socket.kind, &socket.state) {
                (SocketKind::Dgram, SocketState::Dgram { recv, peer }) => {
                    if recv.len() > SOCKET_PACKET_QUEUE_PACKETS {
                        return Err(format!("socket {id} datagram queue is too long"));
                    }
                    let mut total = 0usize;
                    for datagram in recv {
                        if datagram.data.len() > SOCKET_PACKET_MAX_BYTES {
                            return Err(format!("socket {id} datagram exceeds maximum size"));
                        }
                        total = total
                            .checked_add(datagram.data.len())
                            .ok_or_else(|| format!("socket {id} datagram queue overflow"))?;
                        if let Some(src) = &datagram.src {
                            Self::validate_unix_address(src, false).map_err(|message| {
                                format!("socket {id} datagram source {message}")
                            })?;
                        }
                    }
                    if total > SOCKET_PACKET_QUEUE_BYTES {
                        return Err(format!("socket {id} datagram queue exceeds byte limit"));
                    }
                    match peer {
                        DgramPeer::Unconnected => {
                            if socket.peer_addr.is_some() {
                                return Err(format!(
                                    "unconnected datagram socket {id} has a peer address"
                                ));
                            }
                        }
                        DgramPeer::Connected(target) => {
                            if socket.peer_addr.is_none() {
                                return Err(format!(
                                    "connected datagram socket {id} lacks a peer address"
                                ));
                            }
                            let Some(target_socket) = self.sockets.get(target) else {
                                return Err(format!(
                                    "datagram socket {id} references missing peer {target}"
                                ));
                            };
                            if target_socket.kind != SocketKind::Dgram {
                                return Err(format!(
                                    "datagram socket {id} peer {target} is not a datagram socket"
                                ));
                            }
                        }
                        DgramPeer::Closed => {
                            if socket.peer_addr.is_none() {
                                return Err(format!(
                                    "closed datagram socket {id} lacks a retained peer address"
                                ));
                            }
                        }
                    }
                }
                (SocketKind::Stream, SocketState::Unconnected)
                | (SocketKind::Seqpacket, SocketState::Unconnected) => {
                    if socket.peer_addr.is_some() {
                        return Err(format!("unconnected socket {id} has a peer address"));
                    }
                }
                (kind, SocketState::Listening { backlog, queue })
                    if matches!(kind, SocketKind::Stream | SocketKind::Seqpacket) =>
                {
                    if *backlog > SOCKET_MAX_BACKLOG {
                        return Err(format!("socket {id} has an invalid listen backlog"));
                    }
                    if queue.len() > SOCKET_MAX_BACKLOG as usize + 1 {
                        return Err(format!(
                            "socket {id} accept queue exceeds hard backlog capacity"
                        ));
                    }
                    if socket.local.is_none() {
                        return Err(format!("listening socket {id} is unbound"));
                    }
                    if socket.peer_addr.is_some() {
                        return Err(format!("listening socket {id} has a peer address"));
                    }
                    if socket.peer_cred.is_none() {
                        return Err(format!("listening socket {id} lacks peer credentials"));
                    }
                    let mut queued = BTreeSet::new();
                    for &child_id in queue {
                        if !queued.insert(child_id) || !queued_children.insert(child_id) {
                            return Err(format!(
                                "socket {id} accept queue has duplicate child {child_id}"
                            ));
                        }
                        if child_id == id || exposed.contains(&child_id) {
                            return Err(format!(
                                "socket {id} queued child {child_id} is invalid or exposed"
                            ));
                        }
                        let child = self.sockets.get(&child_id).ok_or_else(|| {
                            format!("socket {id} accept queue references missing child {child_id}")
                        })?;
                        if child.kind != *kind
                            || child.local != socket.local
                            || child.bind_inode.is_some()
                            || child.peer_cred.is_none()
                            || !matches!(
                                child.state,
                                SocketState::Stream { .. } | SocketState::Seqpacket { .. }
                            )
                        {
                            return Err(format!(
                                "socket {id} accept queue child {child_id} is invalid"
                            ));
                        }
                        *expected_refs.entry(child_id).or_insert(0) += 1;
                    }
                }
                (
                    SocketKind::Stream,
                    SocketState::Stream {
                        peer,
                        recv,
                        peer_closed,
                        peer_full_close,
                        peer_reset,
                    },
                ) => {
                    if recv.len() > SOCKET_STREAM_BUFFER_BYTES {
                        return Err(format!("socket {id} stream buffer exceeds limit"));
                    }
                    if socket.peer_addr.is_none() {
                        return Err(format!("connected stream socket {id} lacks peer address"));
                    }
                    if socket.peer_cred.is_none() {
                        return Err(format!(
                            "connected stream socket {id} lacks peer credentials"
                        ));
                    }
                    if (*peer_full_close || *peer_reset) && !*peer_closed {
                        return Err(format!("stream socket {id} has inconsistent close flags"));
                    }
                    if let Some(peer_id) = peer {
                        if *peer_id == id {
                            return Err(format!("socket {id} is its own peer"));
                        }
                        let peer = self.sockets.get(peer_id).ok_or_else(|| {
                            format!("stream socket {id} references missing peer {peer_id}")
                        })?;
                        if peer.kind != SocketKind::Stream
                            || !matches!(
                                peer.state,
                                SocketState::Stream { peer: Some(back), .. } if back == id
                            )
                        {
                            return Err(format!("stream socket {id} has an asymmetric peer link"));
                        }
                    } else if !*peer_closed || !*peer_full_close {
                        return Err(format!(
                            "stream socket {id} has no peer but is not marked fully closed"
                        ));
                    }
                }
                (
                    SocketKind::Seqpacket,
                    SocketState::Seqpacket {
                        peer,
                        recv,
                        peer_closed,
                        peer_full_close,
                        peer_reset,
                    },
                ) => {
                    if recv.len() > SOCKET_PACKET_QUEUE_PACKETS {
                        return Err(format!("socket {id} seqpacket queue is too long"));
                    }
                    let mut total = 0usize;
                    for packet in recv {
                        if packet.data.len() > SOCKET_PACKET_MAX_BYTES {
                            return Err(format!("socket {id} seqpacket exceeds maximum size"));
                        }
                        total = total
                            .checked_add(packet.data.len())
                            .ok_or_else(|| format!("socket {id} seqpacket queue overflow"))?;
                    }
                    if total > SOCKET_PACKET_QUEUE_BYTES {
                        return Err(format!("socket {id} seqpacket queue exceeds byte limit"));
                    }
                    if socket.peer_addr.is_none() {
                        return Err(format!(
                            "connected seqpacket socket {id} lacks peer address"
                        ));
                    }
                    if socket.peer_cred.is_none() {
                        return Err(format!(
                            "connected seqpacket socket {id} lacks peer credentials"
                        ));
                    }
                    if (*peer_full_close || *peer_reset) && !*peer_closed {
                        return Err(format!(
                            "seqpacket socket {id} has inconsistent close flags"
                        ));
                    }
                    if let Some(peer_id) = peer {
                        if *peer_id == id {
                            return Err(format!("socket {id} is its own peer"));
                        }
                        let peer = self.sockets.get(peer_id).ok_or_else(|| {
                            format!("seqpacket socket {id} references missing peer {peer_id}")
                        })?;
                        if peer.kind != SocketKind::Seqpacket
                            || !matches!(
                                peer.state,
                                SocketState::Seqpacket { peer: Some(back), .. } if back == id
                            )
                        {
                            return Err(format!(
                                "seqpacket socket {id} has an asymmetric peer link"
                            ));
                        }
                    } else if !*peer_closed || !*peer_full_close {
                        return Err(format!(
                            "seqpacket socket {id} has no peer but is not marked fully closed"
                        ));
                    }
                }
                _ => {
                    return Err(format!("socket {id} has kind/state mismatch"));
                }
            }
        }

        for (inode, owner) in self.fs.socket_bindings() {
            if let Some(owner_id) = owner {
                let socket = self.sockets.get(&owner_id).ok_or_else(|| {
                    format!("socket node inode {inode} references missing socket {owner_id}")
                })?;
                if socket.bind_inode != Some(inode)
                    || !matches!(socket.local, Some(UnixAddress::Path(_)))
                {
                    return Err(format!(
                        "socket node inode {inode} is not matched by socket {owner_id}"
                    ));
                }
            }
        }
        for (&id, socket) in &self.sockets {
            let expected = expected_refs.get(&id).copied().unwrap_or(0);
            if expected != socket.refs {
                return Err(format!(
                    "socket {id} reference count {} does not match descriptors/queues/waits {expected}",
                    socket.refs
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dinoe_abi::PAGE_SIZE;
    use dinoe_abi::sysno::Sysno;
    use dinoe_cpu::CpuState;
    use dinoe_mem::{GuestMemory, Prot};

    const CODE: u64 = 0x1_0000;
    const DATA: u64 = 0x2_0000;
    const HEAP: u64 = 0x4_0000;

    struct H {
        k: Kernel,
        cpu: CpuState,
        mem: GuestMemory,
    }

    fn setup() -> H {
        let mut fs = crate::vfs::MemFs::with_default_devices();
        fs.add_dir("/run").unwrap();
        fs.set_mode("/run", 0o777, crate::vfs::Timestamp::INITIAL)
            .unwrap();
        let mut mem = GuestMemory::new();
        mem.map(DATA, 16 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
        H {
            k: Kernel::new(fs, Vec::new(), HEAP, crate::Limits::default(), 7),
            cpu: CpuState::new(CODE, DATA + 0xf000),
            mem,
        }
    }

    impl H {
        fn sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
            self.cpu.set_pc(CODE);
            self.cpu.set_reg(8, nr.as_u64());
            for (i, arg) in args.iter().enumerate() {
                self.cpu.set_reg(i, *arg);
            }
            let pages = self.mem.page_count();
            let outcome = self
                .k
                .service_syscall(1, &mut self.cpu, &mut self.mem, pages);
            assert_eq!(outcome, crate::SyscallOutcome::Completed, "{nr:?}");
            self.cpu.reg(0) as i64
        }

        fn socket(&mut self, typ: u32) -> i64 {
            self.sys(
                Sysno::Socket,
                [u64::from(AF_UNIX), u64::from(typ), 0, 0, 0, 0],
            )
        }

        fn pair(&mut self, typ: u32) -> (i64, i64) {
            let sv = DATA + 0x7000;
            assert_eq!(
                self.sys(
                    Sysno::Socketpair,
                    [u64::from(AF_UNIX), u64::from(typ), 0, sv, 0, 0],
                ),
                0
            );
            let raw = self.mem.read(sv, 8).unwrap();
            (
                i64::from(i32::from_le_bytes(raw[0..4].try_into().unwrap())),
                i64::from(i32::from_le_bytes(raw[4..8].try_into().unwrap())),
            )
        }

        fn bind(&mut self, fd: i64, path: &str) -> i64 {
            let mut raw = (AF_UNIX as u16).to_le_bytes().to_vec();
            raw.extend_from_slice(path.as_bytes());
            raw.push(0);
            let addr = DATA + 0x7100;
            self.mem.write(addr, &raw).unwrap();
            self.sys(Sysno::Bind, [fd as u64, addr, raw.len() as u64, 0, 0, 0])
        }

        fn socket_id_for_fd(&self, fd: i64) -> u64 {
            match self.k.active_process().fds.get(&(fd as u32)) {
                Some(FdEntry::Socket { id }) => *id,
                other => panic!("fd {fd} not socket: {other:?}"),
            }
        }
    }

    #[test]
    fn validation_accepts_live_graphs_and_rejects_ref_and_id_corruption() {
        let mut h = setup();
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        let (a, _b) = h.pair(u64::from(SOCK_STREAM) as u32);
        let id = h.socket_id_for_fd(a);
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        // Reference count mismatch.
        let old_refs = h.k.sockets[&id].refs;
        h.k.sockets.get_mut(&id).unwrap().refs = old_refs + 1;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("reference count")
        );
        h.k.sockets.get_mut(&id).unwrap().refs = old_refs;
        // Next id zero or not ahead of live ids.
        h.k.next_socket_id = 0;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("next socket id")
        );
        h.k.next_socket_id = id;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("socket id")
        );
        h.k.next_socket_id = 99;
        // Autobind counter bounds.
        h.k.next_autobind_id = 0;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("autobind")
        );
        h.k.next_autobind_id = 0x10_0000;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("autobind")
        );
        h.k.next_autobind_id = 1;
        // Socket limit.
        h.k.limits.max_sockets = 1;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("socket count")
        );
        h.k.limits.max_sockets = 64;
        assert_eq!(h.k.validate_socket_state(), Ok(()));
    }

    #[test]
    fn validation_rejects_corrupt_stream_fields_and_queues() {
        let mut h = setup();
        let (a, _b) = h.pair(u64::from(SOCK_STREAM) as u32);
        let id = h.socket_id_for_fd(a);
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        // Oversized receive queue.
        if let SocketState::Stream { recv, .. } = &mut h.k.sockets.get_mut(&id).unwrap().state {
            recv.extend(std::iter::repeat_n(b'x', SOCKET_STREAM_BUFFER_BYTES + 1));
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("stream buffer")
        );
        if let SocketState::Stream { recv, .. } = &mut h.k.sockets.get_mut(&id).unwrap().state {
            recv.clear();
        }
        // Invalid local/local=Unnamed and invalid credentials.
        h.k.sockets.get_mut(&id).unwrap().local = Some(UnixAddress::Unnamed);
        assert!(h.k.validate_socket_state().unwrap_err().contains("local"));
        h.k.sockets.get_mut(&id).unwrap().local = None;
        let old_cred = h.k.sockets[&id].self_cred;
        h.k.sockets.get_mut(&id).unwrap().self_cred.pid = 0;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("self credentials")
        );
        h.k.sockets.get_mut(&id).unwrap().self_cred = old_cred;
        let old_peer_cred = h.k.sockets[&id].peer_cred;
        h.k.sockets.get_mut(&id).unwrap().peer_cred = Some(PeerCred {
            pid: 0,
            uid: 0,
            gid: 0,
        });
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("peer credentials")
        );
        h.k.sockets.get_mut(&id).unwrap().peer_cred = old_peer_cred;
        // Missing peer address.
        let old_peer_addr = h.k.sockets[&id].peer_addr.clone();
        h.k.sockets.get_mut(&id).unwrap().peer_addr = None;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("peer address")
        );
        h.k.sockets.get_mut(&id).unwrap().peer_addr = old_peer_addr;
        // Asymmetric peer link and self peer.
        let (peer_id, old_state) = {
            let socket = &h.k.sockets[&id];
            let SocketState::Stream { peer, .. } = &socket.state else {
                unreachable!()
            };
            (peer.unwrap(), socket.state.clone())
        };
        if let SocketState::Stream { peer, .. } = &mut h.k.sockets.get_mut(&id).unwrap().state {
            *peer = Some(id);
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("own peer")
        );
        if let SocketState::Stream { peer, .. } = &mut h.k.sockets.get_mut(&id).unwrap().state {
            *peer = Some(peer_id);
        }
        h.k.sockets.get_mut(&peer_id).unwrap().state = SocketState::Unconnected;
        assert!(h.k.validate_socket_state().is_err());
        h.k.sockets.get_mut(&peer_id).unwrap().state = old_state;
        // None peer requires peer_closed; reset implies closed.
        if let SocketState::Stream {
            peer,
            peer_closed,
            peer_reset,
            ..
        } = &mut h.k.sockets.get_mut(&id).unwrap().state
        {
            *peer = None;
            *peer_closed = false;
            *peer_reset = true;
        }
        // Peer's back-link now points at id while id has no peer; caught first as
        // asymmetric peer from the other side or close flags.
        assert!(h.k.validate_socket_state().is_err());
    }

    #[test]
    fn validation_rejects_corrupt_dgram_seqpacket_and_listener_states() {
        let mut h = setup();
        let (d, d2) = h.pair(u64::from(SOCK_DGRAM) as u32);
        let did = h.socket_id_for_fd(d);
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        let mut bad_datagram = Datagram {
            data: vec![b'x'; SOCKET_PACKET_MAX_BYTES + 1],
            src: None,
        };
        if let SocketState::Dgram { recv, .. } = &mut h.k.sockets.get_mut(&did).unwrap().state {
            recv.push_back(bad_datagram.clone());
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("datagram exceeds")
        );
        if let SocketState::Dgram { recv, .. } = &mut h.k.sockets.get_mut(&did).unwrap().state {
            recv.clear();
            for _ in 0..=SOCKET_PACKET_QUEUE_PACKETS {
                recv.push_back(Datagram {
                    data: vec![1],
                    src: None,
                });
            }
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("datagram queue is too long")
        );
        if let SocketState::Dgram { recv, .. } = &mut h.k.sockets.get_mut(&did).unwrap().state {
            recv.clear();
        }
        bad_datagram.data.clear();
        bad_datagram.src = Some(UnixAddress::Unnamed);
        if let SocketState::Dgram { recv, .. } = &mut h.k.sockets.get_mut(&did).unwrap().state {
            recv.push_back(bad_datagram);
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("datagram source")
        );
        if let SocketState::Dgram { recv, .. } = &mut h.k.sockets.get_mut(&did).unwrap().state {
            recv.clear();
        }
        // Invalid connected target and missing peer address.
        h.k.sockets.get_mut(&did).unwrap().state = SocketState::Dgram {
            recv: VecDeque::new(),
            peer: DgramPeer::Connected(9999),
        };
        h.k.sockets.get_mut(&did).unwrap().peer_addr = Some(UnixAddress::Unnamed);
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("missing peer 9999")
        );
        h.k.sockets.get_mut(&did).unwrap().peer_addr = None;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("lacks a peer address")
        );
        // Close the corrupted pair before constructing the other test states.
        for fd in [d, d2] {
            assert_eq!(h.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
        }
        // Abstract duplicate and invalid pathname local.
        let d3 = h.socket(SOCK_DGRAM);
        let d3id = h.socket_id_for_fd(d3);
        let d4 = h.socket(SOCK_DGRAM);
        let d4id = h.socket_id_for_fd(d4);
        for id in [d3id, d4id] {
            h.k.sockets.get_mut(&id).unwrap().local = Some(UnixAddress::Abstract(b"dup".to_vec()));
            h.k.sockets.get_mut(&id).unwrap().peer_addr = None;
            h.k.sockets.get_mut(&id).unwrap().state = SocketState::Dgram {
                recv: VecDeque::new(),
                peer: DgramPeer::Unconnected,
            };
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("duplicates an abstract")
        );
        h.k.sockets.get_mut(&d4id).unwrap().local =
            Some(UnixAddress::Path("bad\0path".to_string()));
        assert!(h.k.validate_socket_state().is_err());
        h.k.sockets.get_mut(&d4id).unwrap().local = None;
        // Pathname ownership mismatch in both directions.
        let p = h.socket(SOCK_DGRAM);
        let pid = h.socket_id_for_fd(p);
        let path = "/run/v.sock";
        let mut raw = (AF_UNIX as u16).to_le_bytes().to_vec();
        raw.extend_from_slice(path.as_bytes());
        raw.push(0);
        let a = DATA + 0x7200;
        h.mem.write(a, &raw).unwrap();
        assert_eq!(
            h.sys(Sysno::Bind, [p as u64, a, raw.len() as u64, 0, 0, 0]),
            0
        );
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        let inode = h.k.sockets[&pid].bind_inode.unwrap();
        assert!(
            h.k.fs
                .set_socket_owner_by_inode(inode, None, crate::vfs::Timestamp::INITIAL)
        );
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("binding inode")
        );
        h.k.fs
            .set_socket_owner_by_inode(inode, Some(pid), crate::vfs::Timestamp::INITIAL);
        h.k.sockets.get_mut(&pid).unwrap().bind_inode = None;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("binding inode")
        );
        h.k.sockets.get_mut(&pid).unwrap().bind_inode = Some(inode);
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        // Listener queue corruption: duplicate queued child and exposed child.
        let srv = h.socket(SOCK_STREAM);
        let sid = h.socket_id_for_fd(srv);
        assert_eq!(h.bind(srv, "/run/l.sock"), 0);
        assert_eq!(h.sys(Sysno::Listen, [srv as u64, 1, 0, 0, 0, 0]), 0);
        let cl = h.socket(SOCK_STREAM);
        let mut raw = (AF_UNIX as u16).to_le_bytes().to_vec();
        raw.extend_from_slice(b"/run/l.sock");
        raw.push(0);
        let a = DATA + 0x7300;
        h.mem.write(a, &raw).unwrap();
        assert_eq!(
            h.sys(Sysno::Connect, [cl as u64, a, raw.len() as u64, 0, 0, 0]),
            0
        );
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        let child = match &h.k.sockets[&sid].state {
            SocketState::Listening { queue, .. } => queue[0],
            _ => unreachable!(),
        };
        if let SocketState::Listening { queue, .. } = &mut h.k.sockets.get_mut(&sid).unwrap().state
        {
            queue.push_back(child);
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("duplicate")
        );
        if let SocketState::Listening { queue, .. } = &mut h.k.sockets.get_mut(&sid).unwrap().state
        {
            queue.pop_back();
        }
        h.k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(100, FdEntry::Socket { id: child });
        h.k.sockets.get_mut(&child).unwrap().refs += 1;
        assert!(h.k.validate_socket_state().unwrap_err().contains("exposed"));
        h.k.processes.get_mut(&1).unwrap().fds.remove(&100);
        h.k.sockets.get_mut(&child).unwrap().refs -= 1;
        // Invalid blocked socket write reason.
        let old_blocked = h.k.threads.get_mut(&1).unwrap().blocked.take();
        h.k.sockets.get_mut(&sid).unwrap().refs += 1;
        h.k.threads.get_mut(&1).unwrap().blocked = Some(BlockReason::SocketRead { sock: 9999 });
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("missing socket")
        );
        h.k.threads.get_mut(&1).unwrap().blocked = Some(BlockReason::SocketWrite {
            sock: sid,
            peer: None,
            needed: SOCKET_STREAM_BUFFER_BYTES + 1,
        });
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("invalid socket write")
        );
        h.k.sockets.get_mut(&sid).unwrap().refs -= 1;
        h.k.threads.get_mut(&1).unwrap().blocked = old_blocked;
        assert_eq!(h.k.validate_socket_state(), Ok(()));
    }

    #[test]
    fn validation_requires_full_close_flag_when_peer_detached() {
        let mut h = setup();
        let (a, b) = h.pair(u64::from(SOCK_STREAM) as u32);
        let aid = h.socket_id_for_fd(a);
        let bid = h.socket_id_for_fd(b);
        if let SocketState::Stream {
            peer,
            peer_closed,
            peer_full_close,
            peer_reset,
            ..
        } = &mut h.k.sockets.get_mut(&aid).unwrap().state
        {
            *peer = None;
            *peer_closed = true;
            *peer_full_close = false;
            *peer_reset = false;
        }
        let other = h.k.sockets.get_mut(&bid).unwrap();
        other.state = SocketState::Unconnected;
        other.peer_addr = None;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("fully closed")
        );
        if let SocketState::Stream {
            peer_full_close, ..
        } = &mut h.k.sockets.get_mut(&aid).unwrap().state
        {
            *peer_full_close = true;
        }
        assert_eq!(h.k.validate_socket_state(), Ok(()));
    }

    #[test]
    fn validation_allows_unpinned_missing_write_peer_and_rejects_bad_bindings() {
        let mut h = setup();
        let (a, _b) = h.pair(u64::from(SOCK_STREAM) as u32);
        let aid = h.socket_id_for_fd(a);
        let old_blocked = h.k.threads.get_mut(&1).unwrap().blocked.take();
        h.k.sockets.get_mut(&aid).unwrap().refs += 1;
        h.k.threads.get_mut(&1).unwrap().blocked = Some(BlockReason::SocketWrite {
            sock: aid,
            peer: Some(999_999),
            needed: 4,
        });
        assert_eq!(h.k.validate_socket_state(), Ok(()));
        h.k.threads.get_mut(&1).unwrap().blocked = old_blocked;
        h.k.sockets.get_mut(&aid).unwrap().refs -= 1;
        // A pathname local address without a bind inode is invalid for dgram;
        // listener queues are globally unique across all listeners.
        let dg = h.socket(SOCK_DGRAM);
        let dgid = h.socket_id_for_fd(dg);
        assert_eq!(h.bind(dg, "/run/unbind.sock"), 0);
        let dg_inode = h.k.sockets[&dgid].bind_inode.unwrap();
        h.k.sockets.get_mut(&dgid).unwrap().bind_inode = None;
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("lacks a binding inode")
        );
        h.k.sockets.get_mut(&dgid).unwrap().bind_inode = Some(dg_inode);
        let (s1, _c1) = {
            let listener = h.socket(SOCK_STREAM);
            let lid = h.socket_id_for_fd(listener);
            assert_eq!(h.bind(listener, "/run/q1.sock"), 0);
            assert_eq!(h.sys(Sysno::Listen, [listener as u64, 1, 0, 0, 0, 0]), 0);
            let client = h.socket(SOCK_STREAM);
            let mut raw = (AF_UNIX as u16).to_le_bytes().to_vec();
            raw.extend_from_slice(b"/run/q1.sock");
            raw.push(0);
            let addr = DATA + 0x7b00;
            h.mem.write(addr, &raw).unwrap();
            assert_eq!(
                h.sys(
                    Sysno::Connect,
                    [client as u64, addr, raw.len() as u64, 0, 0, 0]
                ),
                0
            );
            let child = match &h.k.sockets[&lid].state {
                SocketState::Listening { queue, .. } => queue[0],
                _ => unreachable!(),
            };
            (lid, child)
        };
        let s2 = h.socket(SOCK_STREAM);
        let s2id = h.socket_id_for_fd(s2);
        assert_eq!(h.bind(s2, "/run/q2.sock"), 0);
        assert_eq!(h.sys(Sysno::Listen, [s2 as u64, 0, 0, 0, 0, 0]), 0);
        if let SocketState::Listening { queue, .. } = &mut h.k.sockets.get_mut(&s2id).unwrap().state
        {
            queue.push_back(_c1);
        }
        assert!(
            h.k.validate_socket_state()
                .unwrap_err()
                .contains("duplicate child")
        );
        let _ = (s1, s2);
    }
}
