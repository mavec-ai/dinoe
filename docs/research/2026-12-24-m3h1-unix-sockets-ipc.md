# M3h1 research: deterministic AF_UNIX sockets and local IPC

**Date:** 2026-12-24
**Scope:** first socket slice of roadmap M3 (`M3 — remaining capabilities` in
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 after M3g): guest-visible
`AF_UNIX` sockets with `socketpair`, pathname and abstract addresses, stream/datagram/
seqpacket queues, acceptance, readiness and deterministic blocking. No host network,
no host filesystem sockets, no host syscall performed on behalf of the guest.
**Environment:** Linux 6.8 aarch64 container (`python:3.11-slim` on Docker Desktop
arm64), Zig 0.17.1-built musl probes, Rust host workspace. Probe scripts and raw
outputs are kept under the git-ignored `target/m3h-probe/` directory
(`plib.py`, `probe_addr.py`, `probe_listen.py`, `probe_stream.py`, `probe_dgram.py`,
`probe_misc.py`, `probe_perm.py`, `probe_block.py`, `probe_closeblock.py`,
`probe_quick.py`, `probe_quick2.py`, `probe_final.py`, `probe_partial.py`).

## 1. Goal and non-goals

Deliver a host-free local IPC slice inside the deterministic user-space kernel:

- `socket(AF_UNIX, SOCK_STREAM|SOCK_DGRAM|SOCK_SEQPACKET, protocol)` and
  `socketpair` (anonymous connected pairs), flags `SOCK_NONBLOCK`/`SOCK_CLOEXEC`.
- Pathname sockets stored as real in-kernel `MemFs` socket nodes (`S_IFSOCK`,
  d_type `DT_SOCK`), abstract namespace names, and Linux's explicit `bind` autobind
  (`addrlen == 2`).
- `bind`, `listen`, `accept` (202) and `accept4` (242), `connect`,
  `getsockname`, `getpeername`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt`,
  `shutdown`, plus generic `read`/`write`/`readv`/`writev` on socket descriptors.
- Descriptor/fd-table integration: `dup`/`dup3`/`fcntl`/`fork`/`CLOEXEC`,
  `O_NONBLOCK` (shared across dup like a file description), `fstat`, `/proc/<pid>/fd`,
  `epoll_ctl_add` and `ppoll`/`epoll` readiness, blocking wakeups, `EINTR` through the
  normal pending-signal path, `EPIPE` + `SIGPIPE` on writes to closed peers.
- Deterministic serialization in kernel snapshots (new snapshot version 11) with
  strict validation of socket tables, peers, bindings, queues, credential data,
  references and limits.

Explicit non-goals for this slice (each documented below and in the spec):
`AF_INET`/`AF_INET6`/`AF_NETLINK` (M3h2), `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`,
SCM_RIGHTS/SCM_CREDENTIALS ancillary data, `SOCK_RAW`, `/proc/net/unix`,
non-UTF-8 pathname bytes, and host networking/filesystem passthrough of any kind.
MCP tools remain network/path-free and guest syscalls have no host network/path path;
the existing host-side policy-gated registry pull (M3g) is unchanged.

## 2. Verified Linux AArch64 facts (probes)

### 2.1 Syscall numbers and constants

AArch64 uses asm-generic numbers: `socket=198`, `socketpair=199`, `bind=200`,
`listen=201`, `accept=202`, `connect=203`, `getsockname=204`, `getpeername=205`,
`sendto=206`, `recvfrom=207`, `setsockopt=208`, `getsockopt=209`, `shutdown=210`,
`accept4=242`. `AF_UNIX=1`. `SOCK_STREAM=1`, `SOCK_DGRAM=2`, `SOCK_SEQPACKET=5`,
`SOCK_NONBLOCK=O_NONBLOCK=04000`, `SOCK_CLOEXEC=O_CLOEXEC=02000000`.
`sockaddr_un` is `sa_family_t` (2 bytes) + `sun_path[108]` = 110 bytes.
`SHUT_RD/WR/RDWR=0/1/2`. `MSG_DONTWAIT=0x40`, `MSG_NOSIGNAL=0x4000`,
`MSG_PEEK=0x2`, `MSG_TRUNC=0x20`, `MSG_WAITALL=0x100`, `MSG_OOB=0x1`.
`SOL_SOCKET=1`: `SO_REUSEADDR=2`, `SO_TYPE=3`, `SO_ERROR=4`, `SO_SNDBUF=7`,
`SO_RCVBUF=8`, `SO_PASSCRED=16`, `SO_PEERCRED=17`, `SO_ACCEPTCONN=30`,
`SO_PROTOCOL=38`, `SO_DOMAIN=39`. `struct ucred` is 12 bytes
(`i32 pid`, `u32 uid`, `u32 gid`). Linux errno values needed: `EPROTO=71`,
`ENOTSOCK=88`, `EDESTADDRREQ=89`, `EMSGSIZE=90`, `EPROTOTYPE=91`, `ENOPROTOOPT=92`,
`EPROTONOSUPPORT=93`, `ESOCKTNOSUPPORT=94`, `EOPNOTSUPP/ENOTSUP=95`,
`EAFNOSUPPORT=97`, `EADDRINUSE=98`, `EADDRNOTAVAIL=99`, `ECONNRESET=104`,
`ENOBUFS=105`, `EISCONN=106`, `ENOTCONN=107`, `ETIMEDOUT=110`,
`ECONNREFUSED=111`, `EALREADY=114`, `EINPROGRESS=115`.

### 2.2 Creation, addresses, bindings

- `socket(AF_UNIX, type, proto)`: `protocol` 0 and 1 succeed and `SO_PROTOCOL` is 0;
  other protocols return `EPROTONOSUPPORT`. `type` supports stream/dgram/seqpacket;
  raw (`3`) is accepted by Linux but excluded in M3h1 (`ESOCKTNOSUPPORT` documented).
  Invalid type flags return `EINVAL`. `socketpair` on non-`AF_UNIX` returns `ENOTSUP`.
  `SOCK_NONBLOCK|SOCK_CLOEXEC` set fd flags; `F_GETFL` reports `O_RDWR|O_NONBLOCK`.
- Unbound `getsockname` writes `sa_family_t` only (length 2). `getpeername` on an
  unconnected socket returns `ENOTCONN`.
- `bind` with `addrlen == 2` generates an abstract autobind name: getsockname shows
  `\0` + 5 lowercase hex-ish chars and out length 8. `bind` with a path starting
  NUL binds an explicit abstract name; an addrlen of 3 binds the empty abstract name
  (`\0`). Abstract names live in the per-type abstract namespace (Linux probe:
  stream/dgram/seqpacket may share the same abstract name; a second socket of the
  **same type** gets `EADDRINUSE`; connect/sendto resolve the matching type, and a
  type with no matching binding gets `ECONNREFUSED` rather than `EPROTOTYPE`, unlike
  pathname targets). No filesystem node is created; names are freed on close.
  Permission checks do not apply to abstract addresses.
- Pathname: maximum 107 bytes (plus terminating NUL) in the standard sockaddr;
  Linux also accepted 108 bytes without NUL and reported length 111, an unsafe quirk
  M3h1 deliberately rejects (`ENAMETOOLONG`, documented). Missing NUL/path >107 and
  addrlen >110 -> error. `bind` resolves intermediate components but does not follow
  a final symlink; existing socket/regular file/symlink at the path -> `EADDRINUSE`.
  Missing parent -> `ENOENT`. Created inode is `S_IFSOCK` mode `0777 & ~umask`
  (e.g. `0750` with umask `027`), owner `fsuid/fsgid`, nlink 1. `bind` twice on the
  same socket -> `EINVAL`. Non-socket operations on the path: `open` -> `ENXIO`,
  `unlink`/`rename`/`link` act on the filesystem node; `link`/`rename` keep the
  socket inode identity and connections continue via the descriptor.
- Closing a bound socket leaves the pathname node; connecting to it returns
  `ECONNREFUSED`; `bind` at that path still returns `EADDRINUSE` until unlinked.
  Unlinking the path while a listener remains open makes new connect return `ENOENT`
  (existing connections and accepted/server operation continue); the bound address
  string returned by `getsockname` stays the original path. Rebinding after unlink
  creates a new listener while the old listener keeps serving its existing queue.
- Connect to a missing path -> `ENOENT`; regular file/directory/stale socket ->
  `ECONNREFUSED`; symlink to a socket is followed and works; empty path -> `EINVAL`;
  wrong address family -> `EINVAL`. Connecting a stream to a dgram socket (or vice
  versa) -> `EPROTOTYPE`. A stream listener requires `listen`; a bound-but-not-listening
  stream returns `ECONNREFUSED` on connect.
- `listen` on an unbound stream returns `EINVAL`; on dgram -> `ENOTSUP`; on a connected
  socket -> `EINVAL`; calling `listen` twice succeeds. Backlog semantics observed:
  `listen(fd, 0)` accepts 1 pending connection, `listen(fd, 1)` accepts 2 (`backlog+1`);
  extra nonblocking connects return `EAGAIN`. A blocking connect on a full backlog
  blocks and completes when `accept` frees a slot; closing the listener wakes it with
  `ECONNREFUSED` (or `ENOENT` if the path was unlinked).
- `connect` on an already-connected stream -> `EISCONN`; on a listener -> `EINVAL`.
  Stream unbound client keeps an empty local address (`getsockname` length 2); client
  `getpeername` and accepted `getpeername` report the bound peer path/abstract bytes;
  accepted `getsockname` reports the listener address. Both sides of a socketpair
  report length-2 empty addresses.
- Address output truncation: `getsockname` writes at most the user buffer length but
  always stores the real address length; with initial length 0/2 it writes that many
  bytes and reports the full length. NULL addr or NULL addrlen pointer -> `EFAULT`.
- Pathname connect checks `MAY_WRITE` on the socket inode using effective/fs
  credentials (probe: root-owned socket only connectable by uid 65534 when other-write
  was set; `0002/0006/0007` allowed). Directory traversal/search errors apply; bind
  requires write+execute on the parent directory (`EACCES` for 0755/0700 root dir by
  nobody, success in 0777 with mode `0755`, owner uid/gid 65534 under umask 022).

### 2.3 Stream/seqpacket data, close, shutdown, readiness, blocking

- Stream send/recv is byte-oriented; seqpacket preserves message boundaries with
  stream-like connect/accept/EOF; dgram preserves independent messages. Zero-length
  stream send returns 0 and adds nothing; zero-length dgram/seqpacket send creates a
  zero-length packet; dgram/seqpacket recv returns 0 for that packet (stream EOF also
  returns 0).
- `MSG_PEEK` leaves data; `MSG_TRUNC` on dgram/seqpacket returns the full packet length
  while copying the truncated prefix; stream ignores `MSG_TRUNC`. `MSG_OOB` receive
  returns `EINVAL`. Unknown/irrelevant send/recv flags were ignored by Linux AF_UNIX
  in probes (`MSG_WAITALL`, unknown bit); M3h1 accepts the known subset and ignores
  other bits except `MSG_OOB` on receive (documented).
- `sendto` on a connected stream with any destination -> `EISCONN` (even if the
  destination path is missing); on an unconnected stream with destination ->
  `ENOTSUP`; `MSG_DONTWAIT` is honored on blocking sockets (`EAGAIN`).
- Unconnected stream: send -> `ENOTCONN`, recv -> `EINVAL` (nonblocking empty),
  poll -> `POLLOUT|POLLHUP` (0x14). `shutdown` on an unconnected stream or dgram
  succeeds (0) and sets shutdown state; a later stream connect still succeeds but
  writes return `EPIPE`. Dgram `shutdown(SHUT_WR)` blocks later sends (even `sendto`
  explicit destinations) with `EPIPE`.
- Shutdown stream:
  - Local `SHUT_WR`: subsequent local send -> `EPIPE` (+SIGPIPE without
    `MSG_NOSIGNAL`); peer reads buffered data then EOF 0; peer send to us still works;
    local recv keeps working; repeated shutdown is idempotent.
  - Local `SHUT_RD`: already buffered data remains readable (probe returned it);
    peer send gets `EPIPE`; local reads after buffer drain return 0; poll of peer
    does not gain HUP from this alone.
  - `SHUT_RDWR` behaves like both; peer sees HUP/RDHUP.
  - Peer full close (`close`): buffered data remains readable, then EOF 0; writes
    -> `EPIPE` (+SIGPIPE); poll gains `POLLHUP` and `POLLRDHUP`; getpeername still
    returns the stored peer address.
  - `shutdown` with bad `how` -> `EINVAL`. Poll masks observed (requesting
    `IN|OUT|HUP|RDHUP`): fresh connected stream `POLLOUT`; data -> `POLLIN|POLLOUT`;
    peer `SHUT_WR`/EOF -> `POLLIN|POLLOUT|POLLRDHUP` (0x2005); peer full close ->
    `POLLIN|POLLOUT|POLLHUP|POLLRDHUP` (0x2015); full local buffer with peer open ->
    `0`. Listener queue empty -> 0; pending connection -> `POLLIN`; accepted drains
    back to 0.
- Close of a listener with a queued unaccepted connection resets the client:
  client poll = `POLLIN|POLLOUT|POLLERR|POLLHUP|POLLRDHUP` (0x201d), send -> `EPIPE`,
  recv -> `ECONNRESET`. Closing the last peer descriptor with unread data keeps
  buffered data readable first (normal close, not reset).
- Blocking writes: a blocking write larger than free space (small write, e.g. 10 bytes
  with 3 free) waits for the full write to fit; nonblocking writes return partial
  bytes while space remains then `EAGAIN`. FIFO order; peer buffer default in Linux
  was ~233 KiB for stream (SO_SNDBUF/RCVBUF 212992); M3h1 uses a deterministic 64 KiB
  bound (documented deviation).
- Closing an fd while another thread blocks in `recv`/`accept` keeps the underlying
  kernel object alive (Linux file reference). In M3h1 blocked waits pin the kernel
  socket object, and retries by descriptor number like existing pipes/eventfds
  (closing the fd makes the retried syscall return `EBADF`; deterministic model
  consistent with the existing `close_blocked` contract).
- Socket buffer sizes: `SO_SNDBUF=SO_RCVBUF=212992` default in Linux stream probe;
  dgram queue accepted 278x100-byte packets before `EAGAIN` and rejected payload >=
  212992 bytes with `EMSGSIZE` (212000 succeeded), while pathname dgram queue stopped
  after 11 packets (`max_dgram_qlen` 10 + 1). M3h1 replaces platform-dependent queue
  limits with explicit constants (below) and documents them.

### 2.4 Datagram details

- Dgram `send` without destination on unconnected socket -> `ENOTCONN`; `sendto`
  requires an existing destination (`ENOENT` if path missing; `ECONNREFUSED` for
  regular file/stale socket; `EPROTOTYPE` for stream/seqpacket target). Empty
  sockaddr for dgram destination -> `EINVAL`.
- Unbound dgram sendto does **not** autobind and its packet source address is empty
  (recvfrom source length 0). Bound pathname/abstract senders deliver their raw
  bound address as packet source. `sendto` to self works; `connect` dgram sets the
  default destination (can be changed by another connect; `getpeername` returns it;
  `send` uses it; tree/order not required). Connected dgram `sendto` with another
  existing destination was allowed in probes (except one self/connected oddity);
  M3h1 resolves explicit destination per packet and leaves the connection target
  unchanged.
- When the connected dgram peer closes: first send -> `ECONNREFUSED`, clears the
  connection; next send -> `ENOTCONN`; `getpeername` after the failure -> `ENOTCONN`;
  empty-queue recv still blocks / nonblocking `EAGAIN` (no EOF for datagrams).
- `listen`/`accept` on dgram -> `ENOTSUP`. Dgram socketpair peers are connected and
  report empty addresses. `shutdown(SHUT_WR)` on connected dgram -> subsequent send
  `EPIPE`; `SHUT_RD` leaves queued packets readable.

- `shutdown(SHUT_WR)` on connected dgram blocks later sends with `EPIPE`. `SHUT_RD`
  keeps queued datagrams readable, is rejected only for peer sends (`EPIPE`), and after
  the queue drains a nonblocking recv returns `EAGAIN` (blocking recv remains blocked)
  while `poll` reports `POLLIN|POLLOUT|POLLRDHUP` (0x2005) — Linux 6.8's poll mask does
  not imply recv progress for dgram read-shutdown; M3h1 matches this probe.

### 2.5 Socket options and credentials

- `getsockopt` succeeds with any optlen; copies `min(optlen, actual_len)` and writes
  back the copied length (no `ERANGE`). Unsupported SOL_SOCKET opt ->
  `ENOPROTOOPT`; unsupported level -> `ENOTSUP` (`EOPNOTSUPP`); NULL optval with
  optlen>0 -> `EFAULT`; NULL optlen pointer -> `EFAULT`. `setsockopt` requires
  optlen >= 4 and non-NULL optval (`EINVAL` for short len, `EFAULT` for NULL);
  unsupported option -> `ENOPROTOOPT`, unsupported level -> `ENOTSUP`; `SO_TYPE`,
  `SO_ERROR`, `SO_PEERCRED` are read-only (`ENOPROTOOPT` on set).
  `SO_REUSEADDR` and `SO_PASSCRED` are settable booleans (Linux accepts them; bind
  duplicate still `EADDRINUSE`); `SO_SNDBUF`/`SO_RCVBUF` accept an int (M3h1 keeps
  the fixed 64 KiB bound, documented) and get returns 65536. `SO_TYPE` 1/2/5,
  `SO_DOMAIN` 1, `SO_PROTOCOL` 0, `SO_ACCEPTCONN` 0/1, `SO_ERROR` 0.
- `SO_PEERCRED` returns `struct ucred` with effective uid/gid and pid (tgid) captured
  as follows: unset initially returns `(0, -1, -1)`; `socketpair` initializes both
  ends and `listen()` initializes the listener with the creator's captured
  credentials; stream connect initializes client peercred to listener credentials and
  accepted child peercred to client's credentials; dgram connect leaves peercred
  unset. Probe with real != effective IDs showed `(pid, euid, egid)` (e.g. 1001/2001).
- `fstat` on a socket fd returns `S_IFSOCK|0777`, nlink 1, size 0; fd inode is
  separate from pathname inode metadata (chmod path does not change fd fstat).

## 3. Architectural comparison

| Option | Description | Verdict |
|---|---|---|
| A. Host passthrough (real sockets / Redox-style host syscalls) | Guest syscalls call host socket APIs or use host Unix paths | **Rejected.** Non-deterministic scheduling/queues, host filesystem/network escape, snapshot impossible, violates no-host-syscall/no-host-path invariant and MCP isolation. |
| B. Per-connection pair object holding both directions and fds only index endpoints | One `SocketPair` table with connected endpoints, separate from listener queue | Workable but awkward for unconnected/bound/dgram and listener children; snapshot ownership and close/shutdown half-state harder to validate. |
| C. In-kernel endpoint objects + VFS socket inodes + bounded queues + existing fd/epoll/block-ref machinery (**chosen**) | `Kernel.sockets: BTreeMap<SocketId, Socket>`; `FdEntry::Socket{id}`; `Node::Socket(owner)` in MemFs; abstract lookup scans the bounded table; peers are ids; queues per endpoint; snapshots serialize `Socket` objects | Integrates directly with pipes/eventfds/epoll/ppoll/signal blocking, gives deterministic resource accounting and strict snapshot validation; reuses one importer-free kernel core for native + WASM. |
| D. Model IPC as regular files/pipes | Map sockets to pipes + side tables | **Rejected.** Cannot model dgram boundaries, seqpacket, addresses, accept queue, peer credentials, shutdown/ECONNRESET, listener lifecycle or S_IFSOCK nodes without leaking ad-hoc side state. |

Chosen structure:

- `crates/dinoe-kernel/src/socket.rs` owns constants, address parser/writer, `Socket`
  state machine, blocking helpers, syscall handlers and snapshot validation helpers.
- `FdEntry::Socket { id }` participates in every existing fd path (`dup`, `fork`,
  `fcntl`, `close`, `epoll`, `ppoll`, `fstat`, `/proc/pid/fd`).
- `MemFs` gains `Node::Socket(Option<SocketId>)`, `FileKind::Socket`,
  `create_socket_at`/`set_socket_owner_by_inode`; `NodeInfo` gains no extra payload
  (owner looked up by inode when connecting). DINOEFS export rejects socket nodes
  (runtime-only; filesystem images remain v3).
- Blocking uses `BlockReason::{SocketRead,SocketAccept,SocketWrite,SocketConnect}`;
  read/accept/self-write pin the socket object through `acquire_block_ref`, connect
  does not pin the listener so closing it wakes via the normal `poll_wakeups` loop.
- Snapshot version bumps v10 -> v11; `MachineState.kernel` serializes sockets and
  `next_socket_id`/`next_autobind_id`. `validate_machine` checks invariants and exact
  reference counts; old v10 snapshots are rejected by design.

## 4. Design details (M3h1)

### 4.1 Bounds and constants

- `Limits.max_sockets = 64` (default; add field, docs/snapshot check).
- `SOCKET_STREAM_BUFFER_BYTES = 64 * 1024` per receive direction.
- `SOCKET_PACKET_MAX_BYTES = 32 * 1024` (single dgram/seqpacket payload; larger
  `sendto`/`writev` -> `EMSGSIZE`).
- `SOCKET_PACKET_QUEUE_PACKETS = 32`, `SOCKET_PACKET_QUEUE_BYTES = 64 * 1024`
  per endpoint (counted payload bytes; a 32 KiB max packet fits twice).
- `SOCKET_MAX_BACKLOG = 127`; effective queue capacity = `min(backlog,127) + 1`
  (Linux backlog+1 probe); `backlog` int clamped to >=0.
- `SUN_PATH_MAX = 108`, pathname string max 107 UTF-8 bytes + NUL (require NUL within
  108; reject unterminated 108 and non-UTF-8), abstract name max 107 bytes after the
  leading NUL; abstract names may contain embedded NULs; explicit empty abstract name
  (`addrlen=3`, name len 0) distinct from autobind (`addrlen=2`).
- Autobind names are deterministic `\0` + 5 lowercase hex digits from a kernel
  counter (`next_autobind_id`, starting at 1), skipping collisions within the same
  socket type; Linux's random pattern is intentionally replaced by this deterministic
  counter.
- `SO_SNDBUF`/`SO_RCVBUF` report the fixed 64 KiB buffer (sets validated as int and
  stored as no-op); documented deviation from Linux 212992 dynamic accounting.
- Queue bytes/backlog/refcounts validated before snapshot serialize/restore.

### 4.2 Socket object

`Socket` (Serialize/Deserialize, Clone/Eq):
- `refs: u32` (fds + epoll clone interests + listener queue children + blocked pins)
- `kind: SocketKind { Stream, Dgram, Seqpacket }`
- `nonblock: bool` (file status flag; shared across dup)
- `self_cred: PeerCred` captured at `socket(2)`/`socketpair(2)` (tgid + euid/egid)
- `peer_cred: Option<PeerCred>` for `SO_PEERCRED`
- `local: Option<UnixAddress>` (bound raw address: Path(name) or Abstract(bytes))
- `peer_addr: Option<UnixAddress>` (None unconnected; `Unnamed` = connected empty
  address; Path/Abstract stored raw)
- `bind_inode: Option<InodeId>` (pathname binding inode for owner clearing)
- `read_shutdown: bool`, `write_shutdown: bool`, `reuseaddr: bool`, `passcred: bool`
- `state: SocketState`:
  - `Unconnected`
  - `Listening { backlog: u32, queue: VecDeque<SocketId> }`
  - `Stream { peer: Option<u64>, recv: VecDeque<u8>, peer_closed: bool, peer_full_close: bool, peer_reset: bool }`
  - `Seqpacket { peer: Option<u64>, recv: VecDeque<Packet>, peer_closed, peer_full_close, peer_reset }`
  - `Dgram { recv: VecDeque<Datagram>, peer: DgramPeer }` with
    `DgramPeer::{Unconnected, Connected(u64), Closed}`.
- `Packet { data: Vec<u8> }`, `Datagram { data: Vec<u8>, src: Option<UnixAddress> }`.
- `UnixAddress::{Path(String), Abstract(Vec<u8>), Unnamed}`; `Unnamed` only for
  `peer_addr`; pathname raw bytes (not normalized) are stored for sockaddr output,
  while fs resolve uses cwd/current path semantics at bind/connect time.

Descriptor/table:
- `Kernel.sockets`, `next_socket_id` (skips in-use ids, wrapping min 1),
  `next_autobind_id`.
- `FdEntry::Socket { id }`: `release_fd_entry` decrements refs and frees at 0;
  `clone_fd_entry` increments; `fcntl F_GETFL` returns `O_RDWR | O_NONBLOCK?`;
  `F_SETFL` updates `socket.nonblock`; `O_NONBLOCK` is shared across dups (more
  Linux-accurate than existing per-fd pipe flags; pipes unchanged).
- `read`/`write`/`readv`/`writev` dispatch socket descriptors to socket helpers;
  `readv`/`writev` preserve datagram/seqpacket message boundaries (gather/scatter),
  stream readv uses the normal iovec loop, stream writev loops sends.
- `epoll_ctl ADD` accepts `FdEntry::Socket`, `same_epoll_target` compares ids,
  `poll_revents_entry` returns socket readiness; `clone/release` reference counts.
- `fstat` synthetic `S_IFSOCK|0777` nlink 1 size 0; `/proc/pid/fd` target
  `socket:[id]`; `/proc/pid/fdinfo` flags from fd_status_flags.

### 4.3 Filesystem node and binding lifecycle

- `Node::Socket(Option<SocketId>)`: owner is `Some(id)` while the bound socket object
  is live and still holds that inode; becomes `None` (stale) on socket close or a
  replaced/unregistered node. Unlink/rename/hardlink use existing VFS logic.
- `bind` pathname: resolve relative to cwd with final symlink not followed; fail
  `EADDRINUSE` if any node exists; check parent modify permission, max_files; create
  inode via `create_socket_at` with mode `0777 & ~umask` + parent setgid/uid rules
  from `new_child_meta`; set `socket.local=Path(raw)`, `bind_inode=Some(ino)`.
- On socket final release: if `bind_inode` still exists with
  `Node::Socket(Some(self_id))` clear owner to `None`; free abstract name by table
  removal; detach/release all peer/listener queue relationships as in §4.4.
- Abstract binding uniqueness is checked per socket kind by scanning sockets (bounded by
  `max_sockets`); no extra map/state to desynchronize. Connect/sendto resolves abstract
  names by `(name, kind)` -> absent matching kind `ECONNREFUSED`. Connect to pathname reads
  the node's owner id; if absent/non-socket -> `ECONNREFUSED`; pathname mismatched type ->
  `EPROTOTYPE`. Connect pathname checks `MAY_WRITE` on the node inode. Connect through a
  symlink follows it; bind final symlink does not.

### 4.4 State transitions and errors

- Listen: Stream/Seqpacket only; bound required; if Unconnected -> Listening with
  `backlog = clamp(0,127)`, empty queue, `peer_cred = Some(self_cred)` if unset;
  if already Listening update backlog; connected -> `EINVAL`; dgram -> `ENOTSUP`.
- Stream/Seqpacket connect to Listening target: kind must match (`EPROTOTYPE` for
  stream<->dgram/seqpacket mismatch); if queue length >= effective capacity:
  nonblock `EAGAIN`, else block `SocketConnect { listener }` (no pin). On success:
  allocate child socket (refs=1 queue ref) with local=listener.local,
  peer_addr=client.local or Unnamed, peer_cred=Some(client.self_cred), state peer
  =client, nonblock=false; client state peer=child, peer_addr=listener.local or
  Unnamed, peer_cred=Some(listener.peer_cred.unwrap_or(listener.self_cred)); push
  child id into listener accept queue. Return 0.
- Dgram connect: target must be Dgram (`EPROTOTYPE`); set state Dgram
  peer=Connected(target), peer_addr=Some(parsed destination raw address); reconnect
  replaces; no peer_cred update; no child/queue. Sendto explicit destination resolves
  and sends without changing connection; send/sendto without destination requires
  Connected; if target missing / state Closed -> `ECONNREFUSED` and clear to
  Unconnected/peer_addr=None; if state Unconnected -> `ENOTCONN`.
- Accept/accept4: validates flags (`SOCK_NONBLOCK|SOCK_CLOEXEC` only), state
  Listening; empty queue -> nonblock `EAGAIN` or block `SocketAccept { sock }` (pins
  listener). Pop child, set `child.nonblock` from flags, transfer queue ref to fd
  (no extra ref), output child.peer_addr raw sockaddr into addr/addrlen if addr
  nonnull (if memory write fails, push child back and return EFAULT). Return fd.
- Final socket release:
  - Listening: drain queue; for each child mark its peer reset/full-close, release
    child queue ref (frees child, which detaches its client peer), clear owner;
  - Connected Stream/Seqpacket: set peer.peer_closed=true,
    peer.peer_full_close=true, peer.peer=None; peer remains readable with prior data
    then EOF; peer_addr remains.
  - Dgram target references: scan sockets; any DgramPeer::Connected(id) -> Closed
    (peer_addr retained for getpeername until first failed send).
  - Path owner inode cleared if still present; abstract name vanishes via removal.
- Shutdown: validate socket/how; `SHUT_RD` sets local read_shutdown and peer send
  checks => EPIPE; `SHUT_WR` sets local write_shutdown and peer peer_closed=true;
  `SHUT_RDWR` also sets peer_full_close=true (HUP); stream/seqpacket peer updates
  when peer exists; dgram local flags only (write_shutdown causes EPIPE on later send;
  read_shutdown keeps queued packets readable, then empty dgram recv is EAGAIN/blocked
  while poll still reports `POLLIN|POLLRDHUP` as observed on Linux 6.8, and peer sends
  fail EPIPE); unconnected sets flags and succeeds (so later connect writes EPIPE, matching
  probe).
- Close/peer close: writes to dangling/unconnected/closed/shutdown targets:
  stream/seqpacket peer closed -> `EPIPE` (+SIGPIPE unless MSG_NOSIGNAL);
  unconnected stream -> `ENOTCONN`; listening stream send -> `ENOTCONN`/EPIPE?
  (use ENOTCONN); peer read_shutdown/write_shutdown -> EPIPE; dgram closed target ->
  ECONNREFUSED first then ENOTCONN.
- Sending/receiving:
  - Stream: send data bounded by peer's 64 KiB recv queue. Nonblocking sends partial
    (`min(free,len)`, `EAGAIN` if zero free and len>0). Blocking sends with
    `len <= 64 KiB` are atomic: if free < len block with `SocketWrite{needed:len}`
    until all fits; `len > 64 KiB` writes available partial or blocks when free=0
    (`needed=1`). `MSG_DONTWAIT` forces nonblock. Recv: if data present copy/drain
    (respect MSG_PEEK); count 0 with ready data returns 0 without draining; empty ->
    EAGAIN/block; peer_reset -> `ECONNRESET` (clear reset; subsequent EOF), peer_closed
    / read_shutdown -> 0; else block `SocketRead`.
  - Seqpacket: atomic packet enqueue bounded by MAX_BYTES/queue packets/bytes; too big
    `EMSGSIZE`; no room -> EAGAIN or block `SocketWrite{needed:len}`; zero-length
    packets allowed. Recv dequeues/PEECK first packet; truncation + MSG_TRUNC returns
    full length; empty follows EOF/closed/reset/read_shutdown/block like stream.
  - Dgram: payload >32 KiB `EMSGSIZE`; target queue full -> EAGAIN or block
    `SocketWrite{peer, needed:len}`; enqueue `Datagram{data, src:self.local.clone()}`
    to target; zero-length allowed. Recv empty always blocks/EAGAIN (even if peer
    closed); peek/trunc same as seqpacket; source address returned (none => addrlen 0).
  - `recvfrom`/accept/getname/getpeer/get/getsockopt address copy: write helper
    writes min(userlen, actual) bytes, always writes actual length; getpeer/getname
    with NULL addr/addrlen -> EFAULT; recvfrom with NULL src addr ignores addrlen and
    leaves it untouched; recvfrom with src addr nonnull writes 0-length for unnamed
    packet/peer. Stream/seqpacket recvfrom source = peer_addr if Path/Abstract else
    length 0; getpeername connected Unnamed returns family-only length 2.
- `sendto` destination rules: stream/seqpacket with nonnull dest: connected ->
  `EISCONN`, unconnected/listening -> `ENOTSUP` (do not parse dest first, matching
  probe); dgram dest parsed/resolved with same rules as connect (path missing ENOENT,
  stale/regular ECONNREFUSED, wrong kind EPROTOTYPE, permission EACCES).
- Socket options per §2.5: layout `int` little-endian; `SO_PEERCRED` 12-byte ucred.
  Supported gets: TYPE, DOMAIN, PROTOCOL, ACCEPTCONN, ERROR, PEERCRED, SNDBUF,
  RCVBUF, REUSEADDR, PASSCRED. Supported sets: REUSEADDR, PASSCRED, SNDBUF, RCVBUF.
  All other SOL_SOCKET/level errors as probed; M3h1 explicitly rejects unsupported
  options with ENOPROTOOPT/ENOTSUP and documents `SO_RCVTIMEO/SNDTIMEO`, linger,
  credentials ancillary as not implemented.

### 4.5 Readiness and blocking

`poll_revents_entry` for sockets:
- Listening: if `events & POLLIN` and accept queue nonempty -> POLLIN; else 0.
- Unconnected stream/seqpacket: if `POLLOUT` requested -> POLLOUT; always POLLHUP
  (matches 0x14 fresh). Dgram unconnected/bound: `POLLOUT` requested -> POLLOUT;
  POLLIN only if recv queue nonempty.
- Stream/seqpacket connected:
  - `readable = data/packet nonempty || peer_closed || peer_reset || (empty && read_shutdown)`
    (for finite poll, read_shutdown with empty treated readable);
  - `writable`: peer closed/reset/none -> `POLLOUT` (observed 0x2015/0x201d); otherwise
    `POLLOUT` when the peer receive queue has space for a minimal stream byte; a local
    `write_shutdown` does not clear `POLLOUT` (probe: stream poll returns 4 after
    `SHUT_WR` while `send` returns EPIPE), and full queues clear `POLLOUT`. Reset adds
    `POLLERR`, full close adds `POLLHUP`, half/read close adds requested `POLLRDHUP`.
  - Request gating: only set IN/OUT/RDHUP when requested; ERR/HUP always returned.
  - read_shutdown contributes `POLLIN` and (when requested) `POLLRDHUP` to local poll
    (probe 8197), and peer sees its own HUP only on full close.
- Dgram: readable if queue nonempty or local `read_shutdown`; `POLLRDHUP` when requested
  and `read_shutdown`; writable if unconnected or connected target exists and target
  queue can accept a minimal 1-byte/1-packet send (local `write_shutdown` does not clear
  POLLOUT, matching dgram probe); Closed target -> no POLLOUT; errors direct to send
  rather than poll ERR/HUP; queued data POLLIN. Empty dgram recv after read-shutdown is
  still EAGAIN/blocked (Linux probe), so the 0x2005 mask is an intentional Linux-parity
  quirk rather than a wake promise.
- `BlockReason` wake conditions in `poll_wakeups`:
  - `SocketRead { sock }`: socket missing or reader has data/EOF/reset/shutdown-ready.
  - `SocketAccept { sock }`: queue nonempty.
  - `SocketWrite { sock, peer, needed }`: self missing, self error condition
    (write_shutdown), peer missing/closed/reset/read_shutdown, or capacity ready
    (stream free >= needed; seqpacket/dgram room for packet of payload `needed`).
  - `SocketConnect { listener }`: listener missing/not listening or queue has space.
- Pins: SocketRead/Accept/Write pin `sock` (+1 ref); SocketConnect pins nothing.
  `release_block_ref` releases the socket refs. Signals interrupt blocked socket
  syscalls through the standard `-EINTR` path; retry after wakeup re-executes the
  syscall by descriptor (consistent with existing pipe/eventfd failed-fd behavior).
- Epoll readiness uses the same poll mask; `epoll_events_from_poll` maps POLLERR,
  POLLHUP, POLLRDHUP and requested IN/OUT; socket interests are allowed.

### 4.6 Snapshot/validation (v11)

`SNAPSHOT_VERSION` becomes 11. `validate_machine` additionally:
- `sockets.len() <= limits.max_sockets`, each socket `refs > 0`, kind/queue limits,
  stream recv <=64 KiB, packet queue <=32/64 KiB/each <=32 KiB, backlog <=127,
  `next_socket_id != 0` ahead of live ids, `next_autobind_id != 0` (wrapping rule).
- every socket fd, epoll socket interest, accept-queue child, and blocked socket
  reason reference an existing socket; exact reference accounting matches
  `Socket.refs`; no queued child is exposed through an fd/epoll.
- stream/seqpacket peer links are symmetric (`peer Some` <-> other states points back
  to self; peer None => peer_closed/peer_full_close true); listening queue children
  are not listening and their client peer points to them; local/peer address validity
  (Path <=107 nonempty UTF-8 no NUL, Abstract <=107, Unnamed only for peer); local
  authority/inode invariants: `Node::Socket(Some(id))` requires `sockets[id]` with
  `local Path` and `bind_inode == Some(inode)`; a socket with `bind_inode Some` points
  to either missing inode (unlinked) or `Node::Socket(Some(id))`; abstract names
  unique per kind; DgramPeer::Connected target exists Dgram; peer_addr presence matches
  connection/closed state; `self_cred.pid != 0`; peer_cred valid structure (u32).
- Restore rejects v10 blobs and malformed socket state; deterministic snapshot
  roundtrip tested.

### 4.7 Compatibility/version matrix

- Workspace/SDK version target **0.13.0**.
- Implemented ABI grows from 114 to **128 syscalls** (the 14 socket calls listed).
- Snapshot version **v11** (intentionally incompatible with v10; old snapshots
  rejected).
- WASM ABI stays **5** (no new WASM imports/exports; sockets work in both native and
  WASM engines; WASM size changes), `DINOEFS` stays **v3**, manifest format **2**,
  `MAX_ENCODED_FILESYSTEM_BYTES`/machine limits unchanged. Filesystem image export
  rejects `S_IFSOCK` runtime nodes (not encodable; store images remain socket-free).
- Guest fixture `guest/programs/socket.c` (compiled to `guest/fixtures/socket.elf`
  with zig) exercises stream/dgram/seqpacket, pathname/abstract, nonblocking/poll/epoll
  readiness, partial writes/full queues, shutdown, peercred, options and dup/CLOEXEC;
  blocking waits, signal EINTR, fork refcounts, `/proc` fd links and snapshot split are
  covered by kernel/core Rust contract tests (and run identically on real Alpine Linux).

### 4.8 Explicit deviations and bounds summary

1. No host networking/guest network stack; only `AF_UNIX`. `AF_INET*`/`AF_NETLINK`
   -> `EAFNOSUPPORT`; M3h2 later adds host-mediated network transports.
2. No `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`, ancillary data, `SCM_RIGHTS`,
   `SCM_CREDENTIALS`, `SO_PASSCRED` delivery; no `SOCK_RAW`; no `poll` on `/proc/net/unix`.
3. Fixed deterministic buffers: 64 KiB per stream direction; 32 KiB max packet;
   32 packets / 64 KiB packet queue; backlog cap 127 + 1; `max_sockets=64`.
   `SO_SNDBUF`/`SO_RCVBUF` fixed 65536 and sets are no-ops.
4. Pathname max 107 UTF-8 bytes + NUL (108-byte unterminated Linux quirk rejected
   with ENAMETOOLONG); non-UTF-8 pathname bytes rejected EINVAL; abstract bytes raw
   <=107; autobind is deterministic `\0` + 5 hex counter instead of random.
5. Blocking stream send ≤64 KiB is atomic (may wait longer than Linux partial
   chunking); `MSG_WAITALL` not implemented (ignored like Linux AF_UNIX probes);
   socket timeouts (`SO_RCVTIMEO`/`SO_SNDTIMEO`) not implemented.
6. `connect` dgram supports normal connect/reconnect; ABI `AF_UNSPEC` disconnect and
   stream nonblocking in-progress states are not needed (AF_UNIX connect completes
   immediately) and are unsupported (`EINVAL`/`EAFNOSUPPORT` as documented).
7. `SO_PEERCRED` captures effective uid/gid + tgid at socket creation/listen/accept
   as probed; dgram connect leaves it unset (matches probes); no dynamic process
   credential changes after capture.
8. Blocked fd-close retry semantics follow existing Dinoe descriptor-number model
   (EBADF after another thread closes/reuses the fd), unlike Linux's hidden file ref
   completion for `accept`; this is the established kernel contract and every
   intermediate state remains snapshottable.
9. No `/proc/net/unix` synthetic entry in M3h1; `/proc/<pid>/fd` shows `socket:[id]`.
10. No socket nodes in DINOEFS filesystem images (error on export); runtime snapshots
    v11 serialize them.

## 5. Verification plan

- `dinoe-abi`: pinned syscall numbers/names/count 128, errno names/return decoding,
  socket constants.
- `dinoe-kernel/tests/socket_contract.rs`: creation/flags/protocol; pathname/abstract/
  autobind/address lengths and truncation; DAC/bind errors; listen/backlog/accept4/
  flags/fd inheritance/dup/fcntl/close; connect/type/dgram state/peercred; stream,
  seqpacket, dgram send/recv/peek/trunc/flags/zero-length/EMSGSIZE/queue limits/
  partial/blocking/poll masks; shutdown/EPIPE/SIGPIPE/ECONNRESET; getsockopt/
  setsockopt optlen/null/levels; epoll readiness; blocking connect/accept/read/write
  wakeups; close-blocked pin validation; snapshot v11 validate/roundtrip/reject v10
  and corrupt socket graphs; limits `max_sockets`, queue caps, hostile payloads.
- `dinoe-core`: snapshot version v11 tests/fixtures, socket guest fixture deterministic
  output and snapshot split; WASM engine runs fixture; CLI `run` fixture; SDK Bun test
  over real WASM fixture (if added) and full 40+ Bun tests; DINOEFS export with socket
  node rejected.
- Real Alpine 3.22 arm64 smoke with static socket fixture (or guest fixture under
  native CLI/real WASM) and existing Alpine smoke regression; full fmt/clippy native
  and wasm32 -D warnings; release CLI/WASM build, size/imports/ABI 5; independent
  review (Rust/security + integration/version/docs) with all findings fixed and
  regression tests.


## 6. Implementation verification (recorded 2026-12-24)

- **Versions/matrix:** workspace/SDK **0.13.0**; ABI **128** asm-generic syscalls; snapshot
  **v11** (rejects v10/earlier); WASM ABI **5** (0 imports, 63 exports); `DINOEFS` **v3**;
  manifest format **2**; release CLI `dinoe 0.13.0`.
- **Rust gates:** `cargo fmt --all --check`; workspace native clippy and wasm32 `dinoe-wasm`
  clippy with `-D warnings` clean; `cargo test --workspace` **370 tests pass**: 5 ABI,
  12 memory, 12 ELF, 28 CPU, 152 kernel (27 unit incl. 5 socket validation tests, 24 timer,
  13 thread/event, 18 process, 25 kernel contract, 17 socket contract, 12 proc/device,
  11 credential, 5 shared mapping), 83 core (19 unit incl. snapshot validation, 18
  core/M0-M1, 7 timer, 7 credential, 8 filesystem-image, 6 proc/device, 6 process, 6
  thread/event, 2 shared, 2 socket fixture, 2 structural image), 27 CLI, 11 control-plane,
  11 MCP, 28 `dinoe-oci` (11 layer, 4 layout, 2 reference, 8 registry, 2 ureq, 1 unit),
  1 WASM unit.
- **TypeScript/WASM gates:** `bun run typecheck` clean; `bun test` **42 tests pass** across
  3 files (24 engine incl. `socket.elf` + limits, 11 `LocalSandboxStore`, 7 registry); release WASM
  **1,362,194 bytes**, **0 imports**, ABI **5**.
- **Guest fixture differential smoke:** `guest/fixtures/socket.elf` built by `guest/build.sh`
  prints `stream_pair=1`, `stream_shutdown=1`, `pathname_stream=1`,
  `abstract_autobind=1`, `dgram=1`, `seqpacket=1`, `epoll_options_fd=1`, `done=1` with zero
  unsupported syscalls under native core (default + snapshot at step 100 restored/forked
  identical), release CLI (`dinoe run`), WASM engine, and real Linux 6.8 arm64 Alpine 3.22
  (root and `--user 65534:65534`) with identical output. (A fixture short-circuit bug was
  caught on real Linux when mixed abstract types shared a name; Linux probe confirmed
  abstract names are per socket type, and the kernel/validation/tests/docs were corrected
  to match before final verification.)
- **Fresh snapshot tests:** v11 roundtrip/fork of stream queue, listener with queued client,
  dgram zero-length packet, blocked accept pin, plus v10 rejection; kernel validation unit
  tests reject corrupt refs/ids/autobind/limits, stream/dgram/seqpacket queue bounds,
  addresses/credentials/peer links, listener queues/exposed children, pathname inode
  ownership and invalid blocked-write states; DINOEFS export rejects socket nodes.
- **Independent review:** two fresh reviewers (Rust kernel/security/snapshot and
  integration/QA/documentation) reported 12 + 7 findings; all were fixed with regression
  tests (dgram read-shutdown poll/recv contract, poll 1-byte writable threshold, full-close
  validation, writev partial progress, unpinned write-peer snapshot validation, lowered
  listen backlog, local RDWR HUP, EPOLLRDHUP pipe HUP, global queued-child uniqueness,
  pathname binding checks, trailing-slash bind, `write_inode_existing_at`, SDK
  `DEFAULT_LIMITS`, docs/links/counts) and re-verified through full gates above; final CI
  run after push.
