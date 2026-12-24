# M3h2c research: host-mediated TCP server/listener sockets and inbound policy

**Date:** 2026-12-25
**Scope:** guest-visible `AF_INET`/`AF_INET6` `SOCK_STREAM` TCP server/listener sockets on the
M3h2a/M3h2b host-mediated seam: `bind`, `listen`, `accept`/`accept4`, an explicit
default-deny **inbound** policy model, bounded deterministic accept queues, host protocol
and transport support, CLI/SDK/WASM configuration, snapshot/fork rejection of live
listener/accepted state, and real Linux arm64 differential verification.
**Status:** implemented and verified in 0.16.0 (snapshot v14, WASM ABI 8); final gate
evidence is recorded in §6 and independent review results in §7.
**Environment:** macOS arm64 workspace (Rust 1.96 toolchain, Bun 1.3.14), Docker Desktop
arm64 container. Linux kernel:
`6.8.0-117-generic #117-Ubuntu SMP PREEMPT_DYNAMIC Thu May 7 17:26:37 UTC 2026 aarch64`.
Probe rootfs: `python:3.11-alpine3.22` = Alpine 3.22.4, Python 3.11.15.
**Probe artifacts:** git-ignored `target/m3h2c-probe/` (`tcplib.py`, `probe_tcp_bind.py`,
`probe_tcp_malformed.py`, `probe_tcp_accept.py`, `probe_tcp_queue.py`,
`probe_tcp_options2.py`, `probe_tcp_extra.py`, `probe_tcp_rlimit.py`,
`probe_bun_net_server.ts`, `probe_bun_backlog.ts`, `probe_bun_server_restart.ts`, and
`out_*.txt`). All Linux probes used `--security-opt apparmor=unconfined`.

> **Probe environment note:** the Docker default AppArmor profile killed processes that
> called `bind` with a zero family (`AF_UNSPEC`) using SIGSEGV (rc 139); with
> `apparmor=unconfined` the kernel returned normal errno values. This is a container
> profile artifact, not Linux TCP behavior. Also, an early probe loop reused one already
> bound socket for a length matrix, which made longer lengths look like `EINVAL`; the
> fresh-socket probe (`probe_tcp_malformed.py`, `out_tcp_malformed.txt`) is authoritative
> and showed lengths 16..=128 are accepted for AF_INET bind (with full declared-length
> copy). Both corrections are recorded here so the facts below are not confused with the
> discarded observations.

## 1. Goal and non-goals

Deliver the first inbound/server networking slice after M3h2a/M3h2b:

- `socket(AF_INET|AF_INET6, SOCK_STREAM, 0|IPPROTO_TCP)`, guest `bind`, `listen`,
  `accept`, `accept4`, with `getsockname`/`getpeername`, `send`/`recv`/`read`/`write`/
  `readv`/`writev`, `shutdown`, socket options, `fcntl`/`dup`/`fork(2)`, `fstat`,
  `/proc/<pid>/fd`, `ppoll`/`epoll`, blocking/wakeup/`EINTR`/`SIGPIPE` on the listener and
  on accepted sockets.
- Explicit default-deny **inbound policy** for TCP listeners: exact canonical literal
  local `IP:PORT` rules (combined with existing TCP/UDP outbound rules under the existing
  64-rule cap); no DNS, hostnames, wildcards, CIDR, port ranges, proxy or environment
  inputs. Kernel and host transports independently enforce the same policy.
- Deterministic bounded kernel listener state and accept queue on the existing
  `NetSocket` table, standing host `Accept` requests with pre-allocated accepted socket
  ids, bounded queue capacity derived from the Linux backlog clamp, request-budget and
  socket-slot reservations, cleanup of canceled pending accepts/queued children, and
  deterministic error/poll/option semantics.
- Additive host protocol operations `TcpListen` and `TcpAccept` on the existing
  request/completion codec, with exact literal endpoints, backlog/options, accepted
  child id, and explicit done/error completions; `NetError::AddrInUse` (code 13).
- Native `TcpTransport` listener support inside `HostTransport`, CLI
  `--net-allow-tcp-inbound`, WASM ABI 8 builder export, TypeScript
  `allowTcpInbound`/`TcpTransport` `listen`/`accept` pump methods and codec.
- Snapshot v14: inbound policy roundtrips; every live listener/listen-pending/queued/
  accepted/host-attached state is rejected on snapshot/fork/restore; v13 and earlier are
  rejected.
- Guest fixtures and real Linux 6.8 arm64 / Alpine 3.22.4 root+uid65534 differential
  verification over loopback (IPv4 and IPv6), default-deny coverage, two independent
  read-only reviews, and all repository gates green before push/CI.

Explicit non-goals for M3h2c (documented deviations):

- UDP `bind`/server/listener semantics; deferred to a later M3h2d slice. UDP `bind`,
  `listen`, `accept`, `accept4` remain `EOPNOTSUPP`.
- Wildcard (`0.0.0.0`/`::`), IPv4-mapped IPv6, link-local-scoped, or port-0 listener
  binds; Linux dual-stack multi-address listeners; `SO_REUSEPORT`; two guest listeners
  sharing one endpoint via `SO_REUSEADDR`; host auto-bind on `listen`; binding a TCP
  socket and then using it for outbound `connect` (client local-source bind).
- Peer-address/subnet inbound allowlists, CIDR, proxy protocols, DNS/hostnames,
  multicast/broadcast, raw/ICMP, `sendmsg`/`recvmsg`/ancillary, TCP options not already
  stored by M3h2a, live network migration, named-store/MCP network policy.
- Host kernel/engine/WASM imports: no host socket/path/process/DNS call in the kernel;
  WASM stays 0-import; MCP/named-store stay network-free/default-deny.

## 2. Verified Linux AArch64 facts (probes)

### 2.1 ABI and syscall surface

The existing ABI already declares AArch64 syscall numbers for `bind`/`listen`/`accept`/
`accept4` (128-syscall surface unchanged) and all needed errno values (`EADDRINUSE=98`,
`EADDRNOTAVAIL=99`, `EAFNOSUPPORT=97`, `EOPNOTSUPP=95`, `EISCONN=106`, `ENOTCONN=107`,
`EPIPE=32`, `EFAULT=14`, `EINVAL=22`, `EAGAIN=11`, `EMFILE=24`, `ENOBUFS=105`,
`EACCES=13`). `IPPROTO_TCP=6`, `SOL_SOCKET=1`, `SO_ACCEPTCONN=30`, `SO_REUSEADDR=2`,
`SO_KEEPALIVE=9`, `TCP_NODELAY=1`, `IPV6_V6ONLY=26`, `SOCK_NONBLOCK=0o4000`,
`SOCK_CLOEXEC=0o2000000` are already pinned. No new syscall number is introduced.

### 2.2 Bind address parsing, lengths, families, and conflicts

- Fresh TCP sockets (`AF_INET`/`AF_INET6`) report `getsockname` wildcard `0.0.0.0:0` /
  `:::0`, `getpeername` `ENOTCONN`, `SO_ACCEPTCONN=0`, poll `POLLOUT|POLLHUP` (0x14) for
  normal event masks, epoll `[POLLOUT|POLLHUP]`; `accept` on a fresh socket returns
  `EINVAL`.
- Fresh-socket bind length matrix (`out_tcp_malformed.txt`):
  - `NULL, len=0` -> `EINVAL`; `NULL, len=2/16` -> `EFAULT`; `NULL, len=129` -> `EINVAL`.
  - non-NULL `len=0/1/2/15` -> `EINVAL`; `len=16..=128` with AF_INET sockaddr -> success
    (assigned port when port 0), and **all declared bytes are copied**: a valid sockaddr
    ending at a page boundary with PROT_NONE next page succeeds at declared len 16/28 but
    fails `EFAULT` at declared len 17/29/32/64/128.
  - non-NULL `len=129`/`0xffffffff`/`0xffffffffffffffff` -> `EINVAL`.
  - With a v4 socket, wrong-family sockaddr (AF_INET6/AF_UNIX/AF_INET6 with length 16)
    returns `EAFNOSUPPORT`. With a v6 socket, lengths <24 return `EINVAL` before family
    handling; length >=24 with AF_INET returns `EAFNOSUPPORT`; AF_INET6 lengths 24..=128
    succeed.
  - `AF_UNSPEC` quirk on v4: family 0 with all-zero address bytes and len 16/24/28 binds
    wildcard ephemeral; family 0 with nonzero `127.0.0.1` bytes returns `EAFNOSUPPORT`;
    on a v6 socket family 0 returns `EAFNOSUPPORT`. Dinoe rejects all AF_UNSPEC binds
    with `EAFNOSUPPORT` (documented deviation; no wildcard bind policy exists).
- Bind addresses: nonlocal `192.0.2.1` -> `EADDRNOTAVAIL`; v4 wildcard/broadcast/
  multicast and v6 wildcard/mapped addresses succeed on Linux when local/routable.
  Dinoe allows only policy-approved concrete native-family unicast local endpoints and
  returns `EACCES` for wildcard/mapped/port-0/otherwise unapproved binds.
- `bind` state errors: second bind on a bound socket `EINVAL`; bind after `listen`
  `EINVAL`; bind after connected TCP client `EINVAL`; bind on accepted socket after
  connection `EINVAL`; accepted socket `listen` `EINVAL`; accepted socket `connect`
  `EISCONN`.
- Bind conflict/reuse matrix (`out_tcp_bind.txt`):
  - plain loop-loop, wild-wild, loop-wild, wild-loop -> second bind `EADDRINUSE`;
  - `SO_REUSEADDR` on **both** sockets allows all four combinations; on only the second
    socket still `EADDRINUSE`;
  - `SO_REUSEPORT` on both allows all; on only the second still `EADDRINUSE`;
  - both options on both allows all. Rebinding after close succeeded with and without
    `SO_REUSEADDR` for the unaccepted/idle probe case.
  - Dinoe's deterministic kernel rejects two live guest bound/listening endpoints with
    `EADDRINUSE` regardless of `SO_REUSEADDR`; `SO_REUSEADDR` is stored and passed to the
    host listener for TIME_WAIT/rebind behavior; `SO_REUSEPORT` remains unsupported
    (`ENOPROTOOPT`).
- IPv6 `IPV6_V6ONLY` normalization (`out_tcp_extra.txt`):
  - fresh v6 socket `setsockopt(V6ONLY,0)` -> get 0; after `bind(::1)` get becomes **1**
    (forced at bind), and `setsockopt(V6ONLY,0/1)` after bind or after listen returns
    `EINVAL` while the stored value stays 1;
  - on wildcard `::`, V6ONLY=0 stays 0 (dual-stack; v4 client accepted and becomes
    `::ffff:127.0.0.1` with accepted `V6ONLY=0`); V6ONLY=1 stays 1;
  - `::1` with V6ONLY=0 forced to 1 after bind never accepts v4 (`ECONNREFUSED`), accepts
    v6 with accepted `V6ONLY=1`;
  - Dinoe rejects wildcard/mapped binds, forces `v6only=true` at concrete IPv6 bind, and
    rejects `setsockopt(IPV6_V6ONLY)` once bound/listening with `EINVAL`.

### 2.3 Listen, backlog, and queue capacity

- `listen` on an unbound TCP socket auto-binds wildcard ephemeral (`0.0.0.0:port`/`:::port`)
  and returns 0 (`out_tcp_bind.txt`). Dinoe rejects listen on unbound sockets with `EINVAL`
  because explicit bounded inbound policy requires an exact bound endpoint.
- Bound socket `listen` returns 0, sets `SO_ACCEPTCONN=1`, leaves poll/epoll empty (`0`/`[]`);
  repeat `listen` returns 0 and updates the kernel backlog clamp (`[0]` capacity 1,
  `[0,3]` capacity 4, `[3,0]` capacity 1, `[-1]`/`[-100]` clamp high). Backlog capacity
  probes (`out_tcp_queue.txt`):
  - backlog `0` accepted 1 client, backlog `1` accepted 2, backlog `2` accepted 3,
    backlog `3` accepted 4, backlog `8` accepted 9 (Linux `sk_acceptq_is_full` uses `>`
    `max_ack_backlog`, i.e. effective capacity `backlog + 1`); attempts beyond capacity
    timed out on nonblocking connect in the probe.
  - negative backlog (`-1`, `-100`) behaved as a large unsigned value clamped high
    (`somaxconn` file 4096 in container; all 11/8 probe clients accepted). Dinoe clamps
    `backlog = args[1] as u32` to `NET_LISTEN_MAX_BACKLOG = 127` (consistent with
    `SOCKET_MAX_BACKLOG`) and uses effective capacity `backlog + 1` with a hard queue bound
    128.
  - Linux `somaxconn=4096`; Dinoe's deterministic cap 127 is a documented deviation.
- `listen` on a connected TCP socket `EINVAL`; `listen` on `SOCK_DGRAM` `ENOTSUP`
  (`EOPNOTSUPP`). `bind` after `listen` `EINVAL`. `accept` on fresh/bound-not-listening
  TCP `EINVAL`.
- Poll/epoll readiness (`out_tcp_queue.txt`): fresh/bound socket same as fresh
  (`POLLOUT|POLLHUP` when requested, `POLLHUP` for IN-only, epoll `[20]`); listening empty
  returns 0/`[]`; listening with queued connections returns `POLLIN` when requested
  (IN-only 1, OUT-only 0, all-events 1, epoll `[1]`); after accepting all, empty again 0.

### 2.4 Accept, output buffers, flags, queue behavior

- `accept4` flags validation: only `SOCK_NONBLOCK` (octal `0o4000`) and `SOCK_CLOEXEC`
  (octal `0o2000000`) are accepted; any other bit (probe tested hex values
  `0x1,0x2,0x4,0x8,0x10,0x4000,0x8000,0x10000,0x200000,0x400000,0x80000000,0xffffffff`,
  where hex `0x4000` is deliberately not octal `0o4000`) returns `EINVAL` without
  consuming a queued connection. Error precedence
  (`out_tcp_accept.txt`): closed fd -> `EBADF`; invalid flags -> `EINVAL` even for a
  datagram or fresh socket; valid flags on `SOCK_DGRAM` -> `EOPNOTSUPP`; fresh/bound
  non-listening TCP -> `EINVAL`; empty nonblocking listener -> `EAGAIN`.
- Accepted socket descriptor state is independent of the listener: the child is blocking
  (`F_GETFL=O_RDWR` = 2) and no CLOEXEC (`F_GETFD=0`) even from a nonblocking listener or
  when the listener had `SO_NONBLOCK`; `accept4(NB|CLOEXEC)` yields `F_GETFL=0o4002` and
  `F_GETFD=1`; `accept4(NB)`/`accept4(CLOEXEC)` each apply their own bit. Listener fd flags
  are unchanged. Accepted child `SO_ACCEPTCONN=0`, `SO_TYPE=1`, `SO_DOMAIN=2/10`,
  `SO_PROTOCOL=6`, `SO_ERROR=0`.
- Queue/order/teardown: queued connections accepted FIFO (`one`,`two`,`three` data
  markers); client closed before accept yields a readable child with immediate EOF; client
  reset before accept yields an accepted child whose all-events poll is `0x201d`
  (`POLLIN|POLLOUT|POLLERR|POLLHUP|POLLRDHUP`, probe 8221) and recv `ECONNRESET`/next
  EOF/send `EPIPE`. Closing a listener with queued
  unaccepted connections resets those clients (`ECONNRESET`, send `EPIPE`); an already
  accepted active child remains usable after listener close (`out_tcp_extra.txt`).
  Closing a listener while another thread blocks in accept left that accept thread alive
  after 300 ms (Linux close does not wake it); `dup` listener shares the queue and accepts
  two queued connections sequentially.
- Accept address buffer rules (`out_tcp_accept.txt`, `out_tcp_extra.txt`):
  - both addr and lenptr non-NULL success: writes `min(cap, 16/28)` raw sockaddr bytes to
    addr (leaving bytes at/after cap untouched; cap 0 leaves all bytes untouched), writes
    full 16/28 to lenptr, returns fd;
  - addr NULL, lenptr any (even bad pointer) -> success, leaves lenptr untouched, writes
    no address;
  - addr non-NULL, lenptr NULL or bad pointer -> `EFAULT`; addr bad pointer with valid
    lenptr -> `EFAULT`;
  - **Linux consumes and drops the queued connection on address copy faults**: after
    `EFAULT`, the next nonblocking accept returns `EAGAIN` and the client observes EOF
    (`client_recv=0`) (both `accept` and `accept4`, both blocking/nonblocking listeners in
    probe); Dinoe matches this ordering by popping the child/queue ref and releasing it on
    copy fault.
  - `EMFILE` (`out_tcp_rlimit.txt`, soft RLIMIT_NOFILE=64): accept returned `EMFILE`;
    after closing one filler fd the queued connection was still accepted successfully.
    Dinoe allocates the destination fd before popping/consuming a child.
- Accept timeout: listener `SO_RCVTIMEO=60ms`/`100ms` blocking accept returns `EAGAIN`
  after the timeout (`out_tcp_extra.txt` ~66 ms; `out_tcp_accept.txt` ~104 ms). Dinoe uses a
  deterministic virtual deadline (`BlockReason::NetAccept { sock, deadline }`).
- Accepted names: IPv4 listener bound wildcard with loopback client -> accepted sockaddr
  peer `127.0.0.1:client_port`; child `getsockname` is concrete local `127.0.0.1:port`
  even when listener was wildcard; fixed client source port is reflected in accepted peer;
  v6 `::1` -> `::1`; dual-stack `::` v6only=0 accepts v4 client as `::ffff:127.0.0.1`
  (local and peer mapped, `SO_DOMAIN=10`, accepted `V6ONLY=0`). Dinoe's concrete
  single-stack listeners only produce native-family names.
- Listener operations (`out_tcp_bind.txt`, `out_tcp_extra.txt`): listener `connect` ->
  `EISCONN`; listener `send(MSG_NOSIGNAL)` -> `EPIPE`; fresh listener `recv` ->
  `ENOTCONN`; listener `shutdown(SHUT_RD)` -> 0 (Linux mutates internal poll bits on
  failed WR/RDWR and later recv; probe showed `ENOTCONN` for WR/RDWR/other states and poll
  mutation), `getpeername` -> `ENOTCONN`; `SO_ACCEPTCONN` 1. Dinoe matches the success/
  `ENOTCONN`/`EISCONN`/`EPIPE` errors but keeps failed listener shutdown side-effect-free
  (documented deviation, like M3h2a/M3h2b).
- `accept4` address buffer handling does not write family/length on error; `accept` on a
  child accepted from a nonblocking listener still returns blocking child as above.
- Listener options/inheritance (`out_tcp_bind.txt`, `out_tcp_options2.txt`,
  `out_tcp_extra.txt`): listener `SO_TYPE=1, SO_DOMAIN=2/10, SO_PROTOCOL=6,
  SO_ACCEPTCONN=1, SO_ERROR=0`; Linux `SO_SNDBUF/RCVBUF` dynamic (~16384/131072) vs Dinoe
  fixed 65536 (existing M3h2a deviation); setting `SO_REUSEADDR`, `SO_KEEPALIVE`,
  `TCP_NODELAY`, timeouts on the listener succeeds and accepted children inherit them,
  including when set after `listen` before the connection is accepted; accepted child
  `SO_ACCEPTCONN=0`; v6 exact `::1` accepted `IPV6_V6ONLY=1`. Dinoe stores options on the
  listener, passes nodelay/keepalive/reuseaddr to host accept setup, and copies current
  listener options to each child when the host accept completion creates it (child
  `v6only=true` for IPv6, timeouts copied). Buffers remain fixed 65536.

### 2.5 Host runtime probes

- **Native (`socket2 0.6.7` source inspection):** `Socket::new(domain, Type::STREAM,
  Some(Protocol::TCP))` safe; `set_nonblocking(true)`, `set_reuse_address(true)`,
  `set_only_v6(true)`, `bind(&SockAddr)`, `listen(backlog: i32)`, `accept()` are safe APIs.
  `Socket::accept()` on Linux uses `accept4(SOCK_CLOEXEC)` (no NONBLOCK flag) and returns a
  safe `(Socket, SockAddr)`; the transport must call `set_nonblocking(true)` on the
  accepted socket. `Socket` closes on drop. `set_tcp_nodelay`/`set_keepalive` should be
  applied to accepted streams (avoid applying TCP options to the listening socket where
  platform support may differ); `set_reuse_address` before `bind`; `set_only_v6(true)`
  before `bind` for IPv6 listeners. `listen` backlog is a `c_int` clamped 0..=127.
- **Bun 1.3.14 `node:net` server probes:** `createServer().listen({host, port, backlog,
  ipv6Only})` works on `127.0.0.1`, `0.0.0.0`, `::1`, `::` (dual-stack maps v4 client to
  `::ffff:127.0.0.1`), and `::` + `ipv6Only:true` refuses v4. `server.address()` reports
  concrete `{family,address,port}`, `server.address()` before listen is `null`, after
  close `null`. Accepted socket fields `remoteAddress/remoteFamily/remotePort/
  localAddress/localFamily/localPort` are populated as expected. Bun's server accepts all
  incoming connections and emits `connection` regardless of a small `backlog` option (6/6
  and 4/4 connections with backlog 0/1/4), so the TS transport must maintain its own
  bounded per-listener accepted-socket queue rather than relying on the OS backlog alone.
  `maxConnections=1` accepts the first connection and destroys the second. `server.close()`
  stops accepting new connections immediately (new connect gets `ECONNREFUSED`) and
  releases the port so an immediate same-port rebind on a new server succeeded with an
  active connection still open; its close callback waits for active connections to close.
  Creating the server with `allowHalfOpen: true` is intended, but Bun's M3h2a-observed
  half-open caveat (Bun not honoring half-open after `end()`) means differential fixtures
  should keep the same read-before-shutdown ordering documented for M3h2a unless a
  runtime-independent custom transport is used.
- **Node/Bun transport shape:** a per-socket-id `#sockets` map already serves outbound
  streams; accepted sockets can be inserted into the same map so existing `send`/`recv`/
  `shutdownWrite`/`close` methods work unchanged. The listener needs a separate
  `#listeners` map with the Node server, pending accept, and bounded accepted queue.

## 3. Architecture comparison and decisions

| Decision | Alternatives considered | Trade-off / reason | Chosen |
|---|---|---|---|
| Inbound policy rule shape | paired exact `(local endpoint, peer endpoint)`; optional peer-IP filter; wildcard/port-range; local-only exact endpoint | peer TCP source ports are ephemeral, so exact peer endpoint is unusable for normal clients; a peer-IP-without-port rule needs new grammar/CLI/WASM and weakens the "exact literal endpoints" rule; local-only rule grants a specific concrete listener capability, and forbidding wildcard binds prevents ambient exposure. Host firewall/reachability still governs actual peers. | **Exact concrete local literal `IP:PORT` + protocol TCP, direction Inbound**; `allow_tcp_inbound`; accepted peer validated as canonical valid remote of the listener family, no peer allowlist in M3h2c |
| Host bind/listen protocol | separate blocking `TcpBind` + `TcpListen`; kernel-only bind + **combined blocking `TcpListen`**; fully async listen; kernel host call | kernel-only bind makes all deterministic checks (`EACCES`/`EADDRINUSE` among guest sockets/length/family) synchronous; host OS bind+listen failures still surface synchronously at `listen` (which servers must check anyway). Separate host bind adds a second roundtrip/state/error path; fully async listen would make `listen` return 0 before host failure and require extra error delivery; kernel host call violates the seam. Host external port conflicts/nonlocal errors are discovered at `listen`, documented. | **Kernel-reservation `bind` + blocking combined `TcpListen`** (creates/binds/listens exact endpoint with options/backlog); `listen` blocks on `ListenPending` until host resolve; state encodes pending/failed so signal `EINTR` cannot corrupt state |
| Listener/accepted kernel storage | separate listener table; reuse `NetSocket`/fd/procfs/epoll/refcount table | separate table duplicates descriptor/refcount/epoll/procfs/snapshot integration and packet path; reuse keeps accepted sockets on the existing Connected data plane | **Reuse `NetSocket` table** with new states `Bound`, `ListenPending`, `Listening`, `ListenFailed`, `AcceptedPending` and bounded listener fields |
| Accept model | on-demand host Acccept only + host-notified readiness; standing host Accept into kernel queue; host-side unbounded queue | poll/epoll readiness requires proactive arrival notice; standing Accept with kernel queue gives deterministic readiness, backpressure, bounded memory; host-side unbounded queue would violate bounds. | **Standing `TcpAccept` request when listener active and queue has room**, pre-allocated child socket id included in request; kernel queue bounded by `backlog+1` and `max_sockets` reservation |
| Accepted connection identity | host returns opaque connection id requiring new id on all stream ops; pre-allocated kernel child id reused by existing Send/Recv/ShutdownWrite/Close | reusing existing stream wire ops keeps data plane/codec small and host maps child stream into the existing socket map; pre-allocated id is deterministic and cancellation sends a preemptive Close(child) | **Kernel pre-allocates `accepted_socket_id`**; host keys accepted stream under it; Close(listener) cancels pending accept; Close(child) removes any stream/queued child |
| Host transport interfaces | new separate listener trait/transport; extend existing TCP transport | accepted child data path must share the same host connection map as Send/Recv/ShutdownWrite/Close; separate transport would need coordination. Rust trait `submit/poll` stays unchanged; TS adds optional methods for compatibility. | **Native `TcpTransport` gains listener state/map + `HostTransport` routes new variants; TS `NetworkTransport` gains optional `listen`/`accept` implemented by built-in `TcpTransport`**; missing methods fail with a clear config error |
| Versioning/ABI | reuse ABI 7/snapshot v13 with optional tags; bump | new request/completion tags, error code, WASM builder export, and policy direction/snapshot fields are incompatible changes with existing strict decoders; previous slices always bump on protocol/state expansion | **Snapshot v14, WASM ABI 8, workspace/SDK 0.16.0**, 128 syscalls and `DINOEFS` v3/manifest 2 unchanged |

### 3.1 Inbound policy decision details

`NetworkPolicy` keeps a single sorted/validated rule set with max 64 combined rules:

- `NetworkRule { endpoint, protocol, direction }` where `direction` is `Outbound` or
  `Inbound`. Existing `allow_tcp`/`allow_udp` create outbound rules; new
  `allow_tcp_inbound(ip, port)` creates inbound TCP rules. Inbound endpoints must be
  canonical concrete unicast endpoints with nonzero port (reuse remote endpoint validation;
  this rejects `0.0.0.0`, `::`, multicast, broadcast, IPv6 link-local, port 0; IPv4-mapped
  IPv6 input canonicalizes to IPv4 as existing rules do).
- `validate()` rejects non-canonical/invalid endpoints, inbound rules for protocols other
  than TCP (crafted deserialization), and >64 rules. `allows(endpoint, protocol)` only
  matches outbound rules; `allows_tcp_inbound(endpoint)` only matches inbound TCP rules, so
  an outbound rule can never authorize a listener and an inbound rule can never authorize
  an outbound destination.
- Kernel `bind` checks `allows_tcp_inbound(local)` and returns `EACCES` on denial before
  any host request. Native/TS `TcpTransport` independently re-check `policy.validate()`,
  endpoint concreteness/canonicality and `allows_tcp_inbound(endpoint)` on `TcpListen`,
  failing `Err(Denied)`/`EACCES` without creating a host listener. Host transport never
  binds wildcard; IPv6 listeners set `IPV6_V6ONLY=1`.
- Accepted peer validation: kernel requires host-completed local endpoint exactly equal to
  listener `local` and peer endpoint canonical valid remote with the listener's family
  (`IPv4`/`IPv6`), and codec validates both concrete canonical endpoints of the same
  family. No exact peer-port policy is offered because ephemeral client ports make it
  unusable; peer-IP/subnet filtering is explicitly out of scope (no CIDR/wildcards).

### 3.2 Kernel state and lifecycle details

Add to `NetSocket`:

- states `Bound`, `ListenPending { request_id }`, `Listening`, `ListenFailed { error }`,
  `AcceptedPending` (alongside existing `Unconnected`, `Connecting`, `Connected`,
  `Failed`, `Datagram`);
- fields `listen_backlog: u16`, `accept_queue: VecDeque<u64>`,
  `pending_accept: Option<PendingAccept { request_id, child_socket_id }>`,
  `listener_error: Option<NetError>`;
- `NET_LISTEN_MAX_BACKLOG = 127`; backlog clamp is `args[1] as u32` min 127; effective
  capacity = `listen_backlog + 1`; hard queue bound 128. Queue length may exceed a later
  shrunk capacity after repeat `listen` (Linux keeps queued entries), but never exceeds
  128 or `max_sockets`; new Accept requests are armed only while
  `accept_queue.len() < capacity` and no pending/error.
- Bind is synchronous kernel-only: fresh Unconnected TCP stream only; Linux-like sockaddr
  length/full-copy/family parsing (length as signed 32-bit 0..=128, len 0 `EINVAL`, bad
  pointer `EFAULT`, v4 family mismatch `EAFNOSUPPORT`, v4 len<16 `EINVAL`, v6 len<24
  `EINVAL` then family mismatch `EAFNOSUPPORT`, AF_UNSPEC rejected); concrete native-family
  endpoint required; inbound policy `EACCES`; conflict with any live Bound/
  ListenPending/ListenFailed/Listening endpoint `EADDRINUSE`; success sets `Bound`,
  `local=Some(endpoint)`, forces `v6only=true` for IPv6, no host attachment.
- Listen on Bound: clamp backlog; require host-socket attachment + request budget
  (`ENOBUFS` if unavailable); emit `TcpListen` with endpoint/backlog/nodelay/keepalive/
  reuseaddr; state `ListenPending { request_id }`, `host_attached=true`, then block on
  `BlockReason::NetListen { sock }`. If already `ListenPending`, block waiting the same
  request (ignore repeat backlog while pending). If `Listening`, update `listen_backlog`
  and return 0 synchronously (no host update; documented host-backlog snapshot at first
  listen). If `ListenFailed { error }`, transition to `Bound` and return the error once
  (so a woken blocked retry gets the failure). Completion success -> `Listening`, arm
  Accept; completion error -> `ListenFailed { error }`, `host_attached=false` (host drops
  partial listener); both wake NetListen waiters. Other states: Datagram `EOPNOTSUPP`,
  Unconnected/Connected/etc `EINVAL`.
- `listen` ignores `O_NONBLOCK` for the host wait; `EINTR` delivered by signal path clears
  the blocked wait and returns `EINTR`, leaving `ListenPending` coherent; a later `listen`
  blocks/reuses or consumes completion state.
- Accept: validate fd (`EBADF`), then accept4 flags (`EINVAL` for bits outside
  `SOCK_NONBLOCK|SOCK_CLOEXEC`), then kind (`Datagram` `EOPNOTSUPP`), then state:
  `Listening` first consumes `listener_error` (returns errno and re-arms Accept once),
  else empty queue -> `EAGAIN` if nonblock or if retry timeout expired, otherwise block on
  `BlockReason::NetAccept { sock, deadline: net_deadline(recv_timeout_ns) }`;
  `ListenPending` -> nonblock `EAGAIN`, blocking waits for state change; `ListenFailed`
  consumes error once to `Bound` and returns it; `Bound`/Unconnected/Connecting/Connected/
  Failed -> `EINVAL` (except listener-error handling). On selected child: allocate fd
  without popping first (`EMFILE` leaves queue intact); pop queue front; write peer
  sockaddr matching Linux rules (NULL addr ignores lenptr; non-NULL addr/lenptr writes
  min(cap,16/28) prefix and full len; any addr/lenptr fault releases child queue ref ->
  Close(child), returns `EFAULT` after consuming/dropping child); on success set child
  nonblock = `SOCK_NONBLOCK`, cloexec flag on new fd, transition child `AcceptedPending`
  -> `Connected`, install fd with queue ref transferred, arm child Recv and next Accept.
  Listener nonblock flag does not propagate; accepted child defaults blocking/cloexec-off.
- Accept completion: validate request matches listener `Listening` + `pending_accept` and
  child id not live; validate concrete local == listener local and peer canonical valid
  remote of listener family; create child `NetSocket` with `refs=1`, `AcceptedPending`,
  `local/peer`, `host_attached=true`, copied listener options (keepalive, nodelay,
  reuseaddr, recv/send timeouts, `v6only=true` for IPv6; buffers fixed); push child id to
  accept queue, clear pending, arm next Accept if room. Child sits in queue with one queue
  ref and is not armed for Recv until guest accepts. Accept completion error clears pending
  and sets `listener_error` (stops arming Accept until consumed).
- Refcounts/cleanup: expected refs include listener queue refs; queued `AcceptedPending`
  children must have `refs==1`, must not be exposed via fd/epoll/blocked waits, and must be
  referenced by exactly one accept queue. Closing/removing a listener cancels pending
  `TcpListen`/`TcpAccept` requests, queues `Close(listener)`, queues a preemptive
  `Close(pending child id)` if a pending accept exists (ordered after Close(listener)),
  then releases every queued child (queues `Close(child)` for each). Closing an active
  accepted child only closes that stream; listener remains. Close request validation
  continues to require the referenced id absent from `net_sockets`, so preemptive child
  Close ids are valid.
- Reservations: `total_socket_count = sockets.len() + net_sockets.len() +
  count(pending_accept)`; every socket allocation check uses it so a pending accepted
  child always has a reserved slot. Request budget keeps existing 3-per-host-attached
  socket reservation and adds `net_can_attach_host_socket()` (`capacity_used(1)+1 <=
  4096`) gating both first `TcpListen` attachment and each `TcpAccept` (covering the
  prospective child host attachment + Accept request; Close(child) cleanup fits the
  listener's reservation). `next_net_socket_id` allocation skips live sockets and pending
  accept child ids; validation rejects duplicate/too-large pending ids.
- Blocking/readiness: new `BlockReason::NetListen { sock }` and `NetAccept { sock,
  deadline }`; acquire/release pin a net socket ref, `has_network_waiter` includes them,
  `poll_wakeups` wakes on state change/queue/error or accept deadline (`retry_timed_out`),
  and `next_wake_deadline_ns` includes NetAccept deadlines. Listener poll: Unconnected/
  Bound/ListenPending -> existing fresh masks (`POLLOUT|POLLHUP` when requested; `POLLHUP`
  for IN-only); `Listening` -> 0 when empty/no error, `POLLERR` if listener error, `POLLIN`
  only when requested and queue nonempty; `ListenFailed` -> `POLLERR`; `AcceptedPending`
  not exposed. Listener operations: `connect` `EISCONN` when Listening (others EINVAL),
  `send` `EPIPE`/SIGPIPE, `recv` `ENOTCONN`, `shutdown(SHUT_RD)` listener 0
  side-effect-free, `shutdown(SHUT_WR|RDWR)`/bound etc `ENOTCONN` side-effect-free,
  `getsockname` local, `getpeername` `ENOTCONN`, `SO_ACCEPTCONN = state == Listening`.
  Options: existing get/set table with `IPV6_V6ONLY` settable only before bound/listening
  (`EINVAL` after), `SO_ERROR` consuming listener errors, `SO_RCVTIMEO`/`SNDTIMEO` stored
  and copied, buffers fixed 65536.
- Snapshot validation rejects all live listener states/queues/pending accepts/listener
  errors/host attachments/requests/blocked waits; only fresh Unconnected sockets and
  inbound policy rules roundtrip in v14.

### 3.3 Protocol/wire decision details

- Requests (append after UDP ops):
  - op 10 `TcpListen { request_id, socket_id, endpoint, backlog: u16, nodelay, keepalive,
    reuseaddr }`: endpoint wire format family byte + address bytes + u16 port; u16
    backlog; u8 flags bit0 nodelay, bit1 keepalive, bit2 reuseaddr (other bits invalid).
    Decode requires canonical native-family concrete endpoint (`validate_remote`; mapped
    rejected), backlog <=127, no trailing bytes.
  - op 11 `TcpAccept { request_id, socket_id, accepted_socket_id }`: body u64
    `accepted_socket_id`; both ids nonzero and distinct (`socket_id` is listener id).
    `NetworkRequest::socket_id()` for TcpAccept returns listener id so listener close
    cancels it.
- Completions: tags 17 `TcpListenDone` (`u8 0`), 18 `TcpListenError` (error code bytes),
  19 `TcpAcceptDone` (local endpoint + peer endpoint), 20 `TcpAcceptError`. Tag 19 decode
  requires both endpoints canonical concrete remote-valid endpoints of the same family,
  not mapped; kernel additionally checks local equals listener local. Error codes extend to
  `AddrInUse=13`; `NetError::from_code`/codec reject 0/14+. `Close` ack tag 10 is reused
  for listener/child close as for all sockets.
- `NetworkCompletion::{TcpListen { request_id, result: Result<(), NetError> },
  TcpAccept { request_id, result: Result<AcceptedConnection, NetError> }}` with
  `AcceptedConnection { local, peer }`. Rust/TS codecs and WASM pending/completion exports
  share the same strict validation; worst-case request batch bound remains the IPv6
  `UdpSend` formula, worst-case completion is far below the existing 64 KiB data bound.

### 3.4 Host/CLI/SDK decisions

- Native `TcpTransport`: add listener map; `submit(TcpListen)` policy/endpoint/backlog
  re-check, create nonblocking stream socket, `set_only_v6(true)` for IPv6,
  `set_reuse_address(reuseaddr)`, bind exact endpoint, `listen(backlog)`, remember
  nodelay/keepalive for accepted streams, complete `TcpListen`; errors map
  `EADDRINUSE` -> `AddrInUse`, `EACCES`/`EPERM` -> `Denied`, `EADDRNOTAVAIL` ->
  `AddrNotAvail`, etc., dropping partial socket. `submit(TcpAccept)` registers pending
  accept for listener and attempts nonblocking OS accept immediately; on success creates
  TCP stream keyed by `accepted_socket_id` in the existing connections map, applies
  nodelay/keepalive, returns canonical local/peer endpoints; WouldBlock keeps pending for
  `poll`; `Close` listener cancels pending accept and closes listener without touching
  active child connections; `Close` child removes connection and any pending accept with
  that child id. `HostTransport` routes `TcpListen`/`TcpAccept` to TCP; wrong-protocol
  requests still fail closed; pending accepts count as pending work for poll loops.
- CLI `--net-allow-tcp-inbound IP:PORT` repeatable, exact literal IPv4/`[IPv6]`, port
  1..65535, combined max 64 across outbound TCP/UDP/inbound, adds inbound policy rule;
  `--net-allow`/`--net-allow-udp` semantics unchanged; HostTransport uses full policy;
  named store/MCP untouched.
- TS SDK: `NetErrorCode` adds 13; codec parses ops 10/11 and encodes completions 17..20
  with matching validation; `NetworkTransport` adds optional `listen` and `accept`
  methods; built-in `TcpTransport` adds `allowedInbound` constructor allowlist
  (default deny), `#listeners` map using `node:net` `createServer` with exact literal
  `host`, `port`, `backlog`, `ipv6Only: true` for IPv6, bounded per-listener queued
  accepted sockets (capacity `backlog+1`, excess destroyed), no wildcard/mapped binds,
  policy re-check, `listen` Promise resolves on listening after verifying `address()`,
  `accept` resolves queued/pending socket and inserts it into `#sockets` for existing
  data-plane methods, `close` listener removes server state synchronously, destroys queued
  sockets, settles pending listen/accept, calls `server.close()` (does not wait for
  active child streams), and leaves delivered accepted sockets alone; `dispose` closes
  all. `Sandbox.run` routes listen/accept through `tcpDispatch` and reports a clear
  `DinoeError` when a custom transport lacks the optional method. Builder
  `allowTcpInbound(host, port)`, static option `networkTcpInboundAllows`, WASM builder
  export `dinoe_sandbox_add_net_allow_tcp_inbound` (ABI 8, shared 64-rule/phase/UTF-8/
  NULL/error semantics, reuses pump/deadline exports, 0 imports, 72 exports measured).
- Version matrix: workspace/SDK 0.16.0; snapshot v14; WASM ABI 8 (0 imports); 128 syscalls;
  `DINOEFS` v3/manifest 2.

## 4. Implemented design summary

- **Kernel:** `NetworkDirection::{Outbound, Inbound}` and `NetworkPolicy::allow_tcp_inbound`
  (exact concrete literal endpoint, TCP only, shared 64-rule bound); `NetError::AddrInUse=13`;
  `TcpListen`/`TcpAccept` requests (ops 10/11) and completions (tags 17..20) with strict
  codec validation; synchronous kernel-only `bind` reservation (`EACCES` policy denial,
  `EADDRINUSE` live guest conflict, `EACCES` wildcard/mapped/port0, forced `IPV6_V6ONLY=1`);
  blocking combined `listen` (`ListenPending`/`Listening`/`ListenFailed`), backlog clamp
  127/capacity `backlog+1` hard 128, one standing `TcpAccept` with a pre-allocated child id
  and slot/budget reservations, bounded accept queue, Linux sockaddr copy/cap/fault rules
  (fault consumes child), `SO_RCVTIMEO` accept deadline, `EINTR` coherence, poll/epoll
  readiness, `SO_ERROR` one-shot errors, `SO_ACCEPTCONN`, listener/failed-listener
  operation errors, and cleanup/cancellation of pending/queued children while delivered
  accepted children stay usable. UDP `bind`/`listen`/`accept` remain `EOPNOTSUPP`.
- **Core:** `SNAPSHOT_VERSION=14`; snapshot/restore/fork reject all live TCP server states
  (Bound/ListenPending/Listening/ListenFailed/AcceptedPending, queues/pending accepts/
  errors, host attachments/requests, blocked `NetListen`/`NetAccept`, close tombstones)
  and v13/earlier; unconnected sockets + full TCP+UDP policy roundtrip/fork byte-identically;
  guest `fork(2)` shares listener descriptors/queues; deterministic accept deadlines via
  `NetworkWait`.
- **Native/CLI:** native `TcpTransport` listener map (`listen`/`accept`/nonblocking accept
  progress/close), exact bind + `IPV6_V6ONLY` + backlog/option capture + `EADDRINUSE`
  mapping, `HostTransport` routing, CLI repeatable `--net-allow-tcp-inbound IP:PORT`
  (combined 64 with `--net-allow`/`--net-allow-udp`, default deny) and real loopback
  fixtures.
- **WASM/SDK:** WASM ABI 8 adds `dinoe_sandbox_add_net_allow_tcp_inbound` (reuses pump/
  deadline/codec exports; 0 imports, 72 exports); TS codec adds `NetErrorCode=13`, listener
  request parsers/completion encoders, optional `NetworkTransport.listen?/accept?`, clear
  missing-method errors, builder `allowTcpInbound`/static `networkTcpInboundAllows`,
  `TcpTransport.allowedInbound`, per-listener bounded queue (`backlog+1`, excess destroyed),
  pending accept delivery, accepted sockets in `#sockets`, synchronous listener close
  leaving delivered streams, and dispose cleanup.
- **Fixtures:** committed AArch64 freestanding ELFs `netserver.elf` (IPv4 full lifecycle/
  options/names/errors/FIFO/close-listener), `netserver6.elf` (IPv6 `::1`, forced v6only,
  names/data, v4 refusal), `netserverdeny.elf` (default-deny `EACCES` with no host
  requests, unbound listen `EINVAL`, UDP unsupported), `netservertimeout.elf`
  (`SO_RCVTIMEO` accept `EAGAIN` + option inheritance), `netserverfork.elf` (guest fork
  shared listener queue), and `netserverwait.elf` (low-level mock pump). Linux 3.22.4 arm64
  root+uid65534, release CLI and WASM/Bun outputs are byte-identical (§6).

## 5. Deviations and explicit limits

- **TCP server slice only, concrete literal binds:** no wildcard `0.0.0.0`/`::`, mapped
  IPv6, link-local-scoped, or port-0 binds; bind requires explicit
  `allow_tcp_inbound` otherwise `EACCES`; no unbound `listen` auto-bind (`EINVAL`); IPv6
  listeners are single-stack `IPV6_V6ONLY=1` (forced at bind; `setsockopt` after
  bind/listen `EINVAL`). Linux accepts wildcard/mapped/port0 binds and dual-stack
  listeners; these are deliberately excluded so every listener is an explicit exact
  literal policy capability with no ambient exposure.
- **Bind/listen error timing:** guest-vs-guest conflicts (`EADDRINUSE`), malformed
  sockaddr, policy denials (`EACCES`) are synchronous at `bind`; host OS bind/listen
  failures (external process port conflict, nonlocal interface) surface synchronously from
  blocking `listen`, which consumes a host pump roundtrip even for nonblocking sockets.
  Linux `bind` can report host conflicts immediately; Dinoe documents this timing split.
  `listen` state is `ListenPending` while the host roundtrip is pending; a signal
  interrupted `EINTR` leaves that pending state coherent for a later `listen`/close.
- **Backlog/queue:** clamp 127 and capacity `backlog+1` (hard 128) instead of Linux
  `somaxconn=4096`; repeated `listen` updates kernel capacity only (host OS backlog fixed
  at first listen); kernel proactively accepts into its bounded queue; host-side excess
  connections follow OS backlog/Node transport drop policy (TS queues at most capacity,
  destroys excess). Accepted child options are inherited when host accept creates the
  child; host `nodelay`/`keepalive`/`reuseaddr` captured at first listen, kernel-visible
  option inheritance uses listener current values at child creation.
- **Listener operations/shutdown:** `shutdown(SHUT_RD)` on a listener returns 0 without
  side effects; `SHUT_WR`/`RDWR` return `ENOTCONN` side-effect-free (Linux mutates poll
  bits on failed listener shutdown); bind+connect (client local-source bind) unsupported;
  `SO_REUSEADDR` does not allow two live guest listeners on one endpoint and
  `SO_REUSEPORT` is unsupported; Linux dual-stack accepted mapped names are not produced.
- **Accepted socket faults/teardown:** address-copy faults consume and close the queued
  child like Linux; `EMFILE` leaves it queued; closing a listener drops queued children
  via host Close (client sees FIN/EOF or reset depending host OS buffered data, whereas
  Linux probe showed reset); active accepted children survive listener close.
- **Snapshot/fork/control plane/versions:** snapshot/fork/restore reject all live listener/
  accepted states; only unconnected sockets + inbound policy roundtrip v14; guest fork(2)
  shares listener descriptors/queues; named-store/MCP remain network-free/default-deny.
  Version matrix 0.16.0 / snapshot v14 / WASM ABI 8 / 128 syscalls / `DINOEFS` v3 /
  manifest 2.

## 6. Verification (implemented 0.16.0)

All gates were run on the final tree after version bump and release rebuild (and rerun
after review fixes; final counts mirrored in spec §23.3):

- `cargo fmt --all -- --check`: clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`: clean.
- `cargo test --workspace`: **486 tests pass** across 65 test binaries/doc-test suites
  (0 failed, 0 ignored): ABI 5; memory 12; ELF 12; CPU 28; kernel 206 (unit 45, credential
  11, kernel contract 25, TCP client contract 13, `net_server_contract` 14 including 4
  review regression tests, UDP contract 9, proc/device 12, process 18, shared-mapping 5,
  socket 17, thread/event 13, timer 24); core 95 (unit 31 including snapshot v14 policy/unconnected roundtrip, live
  listener/queued/accepted/blocked-waiter rejection, crafted blob/v13 rejection and
  NetworkWait/deadline/fork/cleanup; plus 18 M0/M1, 7 credential/exec, 8 filesystem image,
  6 proc/device, 6 process, 2 shared, 2 socket fixture, 2 structural image, 6 thread/event,
  7 timer); CLI 41 (unit 1, cli 15, control 7, network 14 including real loopback
  TCP/UDP and new server fixtures, OCI 2, registry 2); control 11; MCP 11; OCI 28;
  `dinoe-net` 33 (unit 3, net fixture 3, new `tcp_fixture_contract` 4, pump/mock 5, TCP
  transport 11, UDP fixture 2, UDP transport/composite 5); WASM ABI 8 unit 4.
- Bun: `bun run typecheck` clean; `bun test`: **81 tests pass** across 4 files
  (`network.test.ts` 39 including listener codec/mock pump/missing-method/real
  `node:net` listener/fixture tests and 4 review regressions for queued-peer close before
  accept, bounded queue/listener-close/rebind, pending-listen cancellation and mapped
  allowlist canonicalization, `sdk.test.ts` 24, `control.test.ts` 11,
  `oci_registry.test.ts` 7).
- Release WASM ABI 8 rebuilt/embedded via `bun run scripts/build.ts` after review fixes:
  **1,545,317 bytes**, sha256
  `ec475f59ffc74a1cc9488bdba24aad06a6d2dfa3578c4be74c9150687b642fae`, **0 imports**,
  **72 exports** (69 functions + memory + `__data_end`/`__heap_base`),
  `dinoe_abi_version() == 8`.
- Release CLI: `dinoe 0.16.0` (`--version`); snapshot v14; 128 syscalls; `DINOEFS` v3;
  manifest format 2.
- Real Linux Alpine 3.22.4 arm64 (`python:3.11-alpine3.22`, `--security-opt
  apparmor=unconfined`) root and uid 65534 stdout byte-identical to release CLI 0.16.0 and
  WASM/Bun SDK `TcpTransport` outputs for all four positive fixtures:
  `netserver` (106 bytes, sha256 `111a966945cfbcc170c90c150823e4ef7fdfe23775fb7401616216b3384891e0`),
  `netserver6` (34 bytes, `5e6f9859b1923bdeca39fcdd2fa158ff75f59465470b7180a5c8f76e501cac36`),
  `netservertimeout` (27 bytes, `b837d3de896026276af09f73323ba01bfdea3cb54d189886781ec384e782eb88`),
  `netserverfork` (14 bytes, `c7cc7688eaee3b2031a520fb66516d00809ec5ffd59f1b0aae72347242fc16ee`).
  `netserverdeny.elf` with no policy, outbound-only policy and WASM default deny exits 0
  with `deny=1\ndone=1\n` and zero host requests.
- Mock transport sequence for `netserverwait.elf`: listen(id 1), accept(id 2), re-armed
  standing accept(id 3), Close child 2, Close listener 1, preemptive Close pending child 3.
- Probe outputs, runner scripts and logs remain under git-ignored `target/m3h2c-probe/`.
- **CI:** GitHub Actions run `51663031208` (push of review-fix commit `7ae56fe`) completed
  success at `2026-12-24T20:42:25Z` (2026-12-25 03:42 +07:00):
  https://github.com/mavec-ai/dinoe/actions/runs/51663031208 — `rust-and-sdk` passed fmt,
  native+wasm clippy, workspace tests, release WASM/CLI builds, CLI smoke, Bun typecheck
  and SDK tests.

## 7. Independent review and fixes

Two fresh read-only reviewers examined commit `0185e99f7ea9474a981473744a2ac5d8d5ba23a0`.
Every concrete finding was fixed with regression coverage and all gates above were rerun
green after the fixes (counts and WASM hash above are post-fix).

### Kernel/policy/state machine/snapshot reviewer

| # | Severity | Finding | Fix / regression |
|---|----------|---------|------------------|
| K1 | Medium | AF_UNIX `connect` checked `sockets.len()` instead of `total_net_socket_count()`, so a guest could exceed `max_sockets` when network sockets/pending accepts existed and make state invalid. | Use `total_net_socket_count()` in `socket.rs`; `shared_socket_limit_covers_af_unix_connect_with_pending_accept` fills AF_UNIX 2 + TCP listener + pending accept child + extra socket at `max_sockets=5`, asserts `ENFILE` and valid state. |
| K2 | Medium | Pending-accept children were excluded from `net_host_attached_count()`/request budget, so after completions capacity reached 4097 and a child could not arm standing Recv. | Count `pending_accept` children as reserved host attachments from arming time; `pending_accept_reservations_prevent_request_cap_overcommit` saturates with 2 standing accepts + close tombstones (connect loop hits `ENOBUFS`, third `listen` hits `ENOBUFS`), completes both accepts with `validate_network_state == Ok`/<=4096, guest-accepts children and completes one Close to verify both standing Recv arms. |
| K3 | Medium | Standing `TcpAccept` was not re-armed when capacity was freed by an AF_UNIX close, raised by repeated `listen`, or checked on empty-queue `accept` (deadlock/EAGAIN with free slot). | `release_socket_ref` ends with `net_enqueue_due_requests()`; listening `listen` and `accept` call `net_maybe_enqueue_accept`; `closing_af_unix_socket_and_backlog_growth_rearm_standing_accept` covers slot-cap rearm after AF_UNIX close + blocking accept completion and backlog-growth rearm after a full backlog-0 queue. |
| K4 | Low | `IPV6_V6ONLY` remained settable in TCP `Connecting`/`Connected`/`Failed`, unlike Linux probes (`EINVAL` after connect and failed connect). | Reject those states in `net_setsockopt`; `ipv6_v6only_rejected_after_connect_attempts` verifies `EINVAL` and unchanged value across all three states. |
| K5 | Low | `validate_network_state` did not reject UDP-only state fields on stream sockets (and option snapshot consistency was overstated). | `no_io_state` includes `open_request`/UDP queues/`udp_error`; stream validation unconditionally rejects UDP-only state (assertions in `validation_rejects_corrupt_listener_queues_and_requests`). Comparing `AcceptedPending` child or pending `TcpListen` option snapshots to *current* listener options was intentionally not added: `setsockopt` on a listener can legally change options after accept arming/child creation, so that check would reject reachable valid states; spec wording refined instead. |

### Host/TS/WASM/ABI/fixtures/docs reviewer

| # | Severity | Finding | Fix / regression |
|---|----------|---------|------------------|
| H1 | High | TS `TcpTransport` queued raw sockets and read `localAddress`/`remoteAddress` at `accept()`; Bun clears those properties when the peer closes before accept, producing `EIO` instead of an accepted child with EOF/ECONNRESET. | Snapshot/validate/canonicalize endpoints at connection time into `QueuedTcpConnection` (`#captureConnection`) and resolve from the snapshot; `TcpTransport accepts queued connections that close before accept` covers graceful `end()` and `destroy()` with exact local/peer endpoints and EOF/ECONNRESET recv outcome. |
| H2 | Low | Missing required TS tests for bounded accept queue/excess destruction, listener close dropping queued sockets + rebind, and pending-listen cancellation on close/dispose. | Added `TcpTransport bounds the accept queue and drops queued sockets on listener close` (backlog 0 capacity 1 destroys excess; backlog 2 queues 3 then close destroys all and port immediately rebinds) and `TcpTransport cancels a pending listen on close and dispose` (both modes reject `ENOTCONN`, `openListeners=0`, rebind works). |
| H3 | Low | README crate table still said WASM ABI v7. | Updated to v8. |
| H4 | Low | `dinoe_abi_version` doc comment said “currently 7”. | Updated to 8. |
| H5 | Low | `TcpTransportOptions.allowedInbound` JSDoc claimed mapped entries are rejected, while they canonicalize to IPv4 like the kernel. | Clarified JSDoc and added `TcpTransport canonicalizes IPv4-mapped inbound allowlist entries` (mapped allowlist authorizes the canonical IPv4 listener). |

### Reviewer verification notes

- Reviewer 1 independently verified policy/direction, bind/listen/accept state machine,
  queue/refcount/cleanup ordering, completion/codec validation, snapshot v14/crafted-v13
  rejection, fork sharing, forbidden host calls and bounded allocations; ran kernel unit
  (45) + `net_server_contract` (10) + `net_contract` (13) + `net_udp_contract` (9) before
  fixes.
- Reviewer 2 independently verified native/CLI listener paths, WASM ABI 8 (0 imports, 72
  exports, ABI 8), Rust/TS codec parity, fixture ELF reproducibility (all six
  `netserver*.elf` rebuilt byte-identically via zig 0.17.1), docs/counts; reproduced the
  queued-peer-close TS bug directly.
