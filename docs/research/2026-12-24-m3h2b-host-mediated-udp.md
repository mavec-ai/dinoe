# M3h2b research: host-mediated UDP datagram client, policy and transport

**Date:** 2026-12-24
**Scope:** outbound `AF_INET`/`AF_INET6` `SOCK_DGRAM` UDP client sockets on top of the
M3h2a host-mediated transport seam: explicit default-deny `NetworkPolicy` with TCP+UDP
exact literal rules, bounded deterministic kernel datagram state, cooperative host
`UdpTransport`/`HostTransport` pump, WASM ABI 7, TypeScript `UdpTransport`, snapshot v13,
and real Linux arm64 differential verification. **No kernel or WASM host
socket/path/process/DNS calls; no new WASM imports.**
**Environment:** Linux 6.8 arm64 container (`python:3.11-slim` for glibc/ctypes probes,
`python:3.11-alpine3.22` = Alpine 3.22.4 for fixture differential) via Docker Desktop
arm64, host macOS arm64 workspace (Bun 1.3.14). Probe sources/outputs are kept under
git-ignored `target/m3h2b-probe/` (`udp_abi.c`, `udplib.py`, `probe_udp_basic.py`,
`probe_udp_basic2.py`, `probe_udp_io.py`, `probe_udp_misc.py`, `probe_udp_more.py`,
`probe_udp_v6.py`, `probe_udp_flags.py`, `probe_udp_final.py`, `probe_udp_edges.py`,
`out_udp_*.txt`, `bun_dgram_probe.ts`).

## 1. Goal and non-goals

Deliver the outbound datagram slice after M3h2a:

- `socket(AF_INET|AF_INET6, SOCK_DGRAM, 0|IPPROTO_UDP)` in the deterministic kernel, with
  `connect`, `sendto`, `send`/`write`, `recvfrom`/`recv`/`read`, `readv`/`writev`,
  `shutdown`, `getsockname`/`getpeername`, socket options, `fcntl`, `dup`/`fork(2)`,
  `fstat`, `/proc/<pid>/fd`, `ppoll`/`epoll`, blocking/wakeup/`EINTR`/`SIGPIPE`.
- `NetworkPolicy` extended with `NetworkProtocol::Udp`: exact canonical literal IPv4/IPv6
  + port + protocol, combined cap 64 rules, default deny; `allow_tcp`/`allow_udp`.
  Loopback/private/link-local/metadata reachable only when listed. Source datagrams are
  accepted only when their canonical source endpoint is allowed by a UDP rule (connected
  sockets additionally require source == peer), enforced in kernel and host transport.
- Deterministic bounded kernel datagram state: 32 datagrams / 64 KiB queues per direction,
  max payload 65507 (IPv4) / 65527 (IPv6), one in-flight UdpOpen/UdpSend/UdpRecv per socket
  plus the existing pending-request budget/Close reservation, virtual `SO_RCVTIMEO`/
  `SO_SNDTIMEO` deadlines, zero-length datagrams, truncation/`MSG_PEEK`/`MSG_TRUNC`.
- Host protocol additions on the existing request/completion seam: `UdpOpen`, `UdpSend`,
  `UdpRecv`, `UdpClose`; canonical endpoints, zero-length payload support, local wildcard
  endpoint validation; `NetError::MessageTooLarge=12`; WASM ABI 7 explicit exports
  (`dinoe_sandbox_add_net_allow_udp`) with zero imports; native `UdpTransport` +
  `HostTransport` composite; CLI `--net-allow-udp`; SDK `allowUdp`, `DatagramTransport`,
  `UdpTransport`, async pump option `datagramTransport`; named-store/MCP remain
  network-free/default-deny.
- Snapshot v13 serializes UDP policy/options/unconnected sockets/queues/requests and
  rejects any live UDP state on snapshot/fork/restore; v12 rejected.
- Guest fixtures and real Linux 6.8 arm64/Alpine 3.22.4 differential verification.

Non-goals for M3h2b (documented as deviations): UDP `bind`/`listen`/`accept` (`EOPNOTSUPP`;
explicit local address/port server binding deferred to a later server/listener slice),
DNS/hostnames, raw/ICMP sockets, multicast/broadcast sends, `sendmsg`/`recvmsg`/ancillary
data/`IP_PKTINFO`/`SO_BROADCAST` semantics, `UDP_CORK`/`SO_RCVLOWAT`/`SO_SNDLOWAT`/
`SO_REUSEPORT`, asynchronous ICMP port-unreachable error queue, DNS resolution, proxy/env
network configuration, live UDP migration/snapshot, named-store/MCP network policy.

## 2. Verified Linux AArch64 facts (probes)

### 2.1 ABI constants (`udp_abi.c`)

Already present: `AF_INET=2`, `AF_INET6=10`, `SOCK_DGRAM=2`, `SOCK_STREAM=1`,
`IPPROTO_IP=0`, `IPPROTO_TCP=6`, `IPPROTO_IPV6=41`, `SOL_SOCKET=1`, all common
`SO_*`, `IPV6_V6ONLY=26`, `MSG_PEEK=2`, `MSG_TRUNC=0x20`, `MSG_DONTWAIT=0x40`,
`MSG_WAITALL=0x100`, `MSG_OOB=1`, `MSG_NOSIGNAL=0x4000`, `MSG_ERRQUEUE=0x2000`,
`EINVAL=22`, `EAFNOSUPPORT=97`, `EPROTONOSUPPORT=93`, `ESOCKTNOSUPPORT=94`,
`EOPNOTSUPP=95`, `ENETUNREACH=101`, `EHOSTUNREACH=113`, `ECONNREFUSED=111`,
`ETIMEDOUT=110`, `EINPROGRESS=115`, `EISCONN=106`, `ENOTCONN=107`, `EPIPE=32`,
`EACCES=13`, `EDESTADDRREQ=89`, `EMSGSIZE=90`, `EADDRINUSE=98`, `EADDRNOTAVAIL=99`,
`ENOBUFS=105`, `EAGAIN=11`. New constants pinned by M3h2b: `IPPROTO_UDP=17`,
`SO_BROADCAST=6`, `MSG_ERRQUEUE=0x2000` (plus existing `SO_RCVLOWAT/SNDLOWAT`).

### 2.2 Creation, options, names

- `socket(AF_INET|AF_INET6, SOCK_DGRAM, 0|17)` succeeds; protocol 6/99 fails
  `EPROTONOSUPPORT`; `SOCK_STREAM` with protocol 17 fails `EPROTONOSUPPORT`;
  `socketpair(AF_INET/AF_INET6, SOCK_DGRAM)` fails `EOPNOTSUPP`. `SO_TYPE=2`,
  `SO_DOMAIN=2/10`, `SO_PROTOCOL=17`, `SO_ERROR=0`, `SO_ACCEPTCONN=0`.
- Defaults: `SO_REUSEADDR=0`, `SO_BROADCAST=0`, `SO_KEEPALIVE=0`, `SO_REUSEPORT=0`,
  `SO_SNDBUF=SO_RCVBUF=212992` (Linux dynamic doubling; Dinoe keeps fixed 65536 like
  M3h2a), `SO_RCVTIMEO/SNDTIMEO=0`, `SO_RCVLOWAT=1`, `SO_SNDLOWAT=1`.
- Boolean options require optlen≥4 and read int; extra bytes accepted, <4 `EINVAL`, NULL
  `EFAULT`; unknown option `ENOPROTOOPT`, unknown level `EOPNOTSUPP`; getsockopt copies
  `min(user_len, actual)` and reports copied length.
- Timeouts: `SO_RCVTIMEO` validates 16-byte timeval, `tv_usec` 0..999999 (`EDOM`
  otherwise), negative `tv_sec` stores zero, microsecond roundtrip. `SO_RCVTIMEO` blocking
  recv on empty socket expires with `EAGAIN` (~100 ms observed).
- `TCP_NODELAY` on UDP: setsockopt `ENOPROTOOPT`; getsockopt Linux 6.8 returns
  `EOPNOTSUPP` on AF_INET and `ENOPROTOOPT` on AF_INET6 (Dinoe returns `ENOPROTOOPT`
  consistently for UDP, documented deviation). `IPV6_V6ONLY` on AF_INET getsockopt
  `EOPNOTSUPP`, setsockopt `ENOPROTOOPT`; on AF_INET6 default 0; settable before
  bind/connect/send, after bind/connect/send returns `EINVAL` and value remains unchanged.
- Fresh `getsockname` writes unspecified family address port 0 (16/28 bytes) and
  `getpeername` returns `ENOTCONN`; `getsockname` truncates to `min(cap, full)` but writes
  full outlen (16/28), cap 0 writes nothing and succeeds, NULL addr/lenptr `EFAULT`.
- `bind` on Linux UDP succeeds for wildcard/loopback/explicit port, port 0 assigns
  ephemeral port, repeated bind `EINVAL`, conflicts `EADDRINUSE` unless both sockets set
  `SO_REUSEADDR` or `SO_REUSEPORT`, nonlocal `EADDRNOTAVAIL`; `bind` NULL len0 `EINVAL`,
  short/invalid family errors match parsing below. Dinoe M3h2b does **not** implement guest
  `bind` (returns `EOPNOTSUPP`); host transport binds a wildcard ephemeral host UDP socket
  automatically when first needed.

### 2.3 Address parsing / connect / names

- UDP sockaddr parsing reads family first then requires per-family minimum:
  - `AF_INET` requires length ≥16; `AF_INET6` requires length ≥24 (bytes beyond ignored).
  - AF_INET socket + AF_INET6 sockaddr: len 16/23 `EINVAL`, len ≥24 `EAFNOSUPPORT`.
  - AF_INET6 socket + AF_INET sockaddr length 16: accepted when `IPV6_V6ONLY=0` (connect
    and sendto; local/peer format as mapped `::ffff:a.b.c.d`, source from v4 peer formats
    mapped); with `IPV6_V6ONLY=1`: connect returns `EAFNOSUPPORT`, sendto returns
    `ENETUNREACH`.
  - Short `AF_INET` length 15 `EINVAL`; short `AF_INET6` length 16/23 `EINVAL`; unknown
    family/`AF_UNIX` `EAFNOSUPPORT`; wrong family on v4 `EAFNOSUPPORT` after min-length.
  - `connect(NULL, 0)` returns `EINVAL`; `connect(NULL, len>=2)` returns `EFAULT`;
    `sendto` NULL destination always means "use peer" (unconnected `EDESTADDRREQ`;
    connected succeeds, ignoring addrlen), non-NULL with len 0/15 `EINVAL`.
  - `connect` `AF_UNSPEC` with length ≥2 (len 2/8/16/28) succeeds and disconnects; `sendto`
    with `AF_UNSPEC` returns `EAFNOSUPPORT`.
- `connect` on UDP has no handshake: returns 0 immediately, auto-binds a local ephemeral
  port (Linux shows concrete route-selected address, e.g. `127.0.0.1:port`), sets peer
  (`getpeername` maps values as above). A second connect to same or different peer succeeds
  and replaces peer; local port stays unchanged without disconnect. `sendto` with an
  explicit destination while connected overrides the datagram destination without changing
  peer. Connected receive filters incoming datagrams: datagrams from non-peer sources are
  silently dropped (probe with two sender sockets; only peer datagram delivered).
- `connect(AF_UNSPEC)` resets `getpeername` to `ENOTCONN` and Linux unbinds local port
  (`getsockname` returns `0.0.0.0:0`/`:: :0`); reconnect gets a new ephemeral port.
  Dinoe deviation: disconnect clears peer but keeps the existing host/ephemeral binding and
  local port (explicit rebind semantics deferred to server/listen slice).
- Auto-bind triggers: fresh `sendto`, connected `send`/`write` and `connect` bind an
  ephemeral port; fresh nonblocking `recvfrom`/`read`, poll, `getsockname`, and blocking
  recv timeout on an unbound socket do **not** bind (local port stays 0). `write` on an
  unconnected socket fails `EDESTADDRREQ` (Linux still auto-binds; Dinoe keeps failed
  writes side-effect-free).
- `sendto` malformed destinations: port 0 `EINVAL` (after parse), null `EDESTADDRREQ`,
  broadcast `EACCES` without `SO_BROADCAST`, multicast/unspecified succeed on Linux
  (loopback/route dependent). Dinoe applies deterministic remote validation from M3h2a
  (port 0 `EINVAL`; unspecified/multicast/broadcast/IPv6 link-local `ENETUNREACH`; exact
  policy allowlist `EACCES`); broadcast/multicast are never sent even with `SO_BROADCAST`
  stored. `connect` on Linux accepts port0/unspecified/multicast, rejected broadcast
  `EACCES`; Dinoe validates policy/remote at connect (`EINVAL`/`ENETUNREACH`/`EACCES`).
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) canonicalizes to IPv4 for policy/transport; with
  `IPV6_V6ONLY=1` connect/sendto mapped both fail `ENETUNREACH`; with default dual-stack
  they send IPv4 packets and local/peer/source format back mapped on AF_INET6 sockets.
- `AF_INET6` `sendto` to v4 destination auto-binds wildcard `::` port (no concrete local
  address); `connect` to v4 destination shows mapped concrete local address on Linux.
  Dinoe host transport binds a host wildcard UDP socket (`0.0.0.0` or `::`); local
  `getsockname` after auto-bind is the wildcard address with assigned port for both
  connect/sendto (documented deviation from Linux concrete connect local address).

### 2.4 Data-plane semantics

- One datagram per `recvfrom`/`read`/`readv`; boundaries preserved. Zero-length datagram
  is a real packet: `sendto`/`write` with len 0 succeeds (returns 0), receiver sees
  readiness and `recvfrom` returns 0 with source address; empty queue returns `EAGAIN` on
  nonblocking/DONTWAIT or blocks. `sendto`/`write` payload max: IPv4 65507 bytes
  (`65508` → `EMSGSIZE`), IPv6 65527 bytes (`65528` → `EMSGSIZE`); `writev` sums iov
  lengths, > max `EMSGSIZE`; empty `writev` (all zero-length iovecs) returns 0 without
  sending (while `write`/`sendto` length 0 sends a zero-length datagram).
- Truncation: `recvfrom(buf, 3)` on an 8-byte datagram returns 3, copies 3, discards the
  remainder. `MSG_TRUNC` returns the full datagram length (8) while copying up to buffer
  size; `MSG_TRUNC|MSG_PEEK` returns full length and leaves the datagram queued. `MSG_PEEK`
  alone leaves datagram and source. `MSG_WAITALL` is ignored (returns one datagram).
  `recvfrom` count 0 consumes the datagram and returns 0 (or full length with
  `MSG_TRUNC`). `readv` scatters prefix across iovs, discards remainder, returns copied
  bytes; source variant absent.
- Source address output: `recvfrom` with `addr != NULL && addrlen_ptr != NULL` writes
  `min(cap, 16/28)` bytes and sets outlen to full 16/28 (even cap 0/1); `addr == NULL`
  succeeds and leaves lenptr untouched; `addr != NULL && lenptr == NULL` returns `EFAULT`.
  Source write/data copy faults (`EFAULT`) consume the datagram (next recv sees empty);
  NULL data pointer with count 0 succeeds. Dinoe matches by popping non-PEEK datagrams
  before guest-memory writes.
- `read` works on unconnected and connected UDP sockets (no source needed). `write`/`send`
  require peer (`EDESTADDRREQ` otherwise). `writev` on unconnected `EDESTADDRREQ`.
- `sendto` flags: `MSG_OOB` returns `EOPNOTSUPP`; `MSG_DONTWAIT`/`MSG_NOSIGNAL`/
  `MSG_ERRQUEUE` accepted/ignored. `recvfrom` flags: `MSG_OOB` ignored, `MSG_ERRQUEUE`
  returns `EAGAIN` when no error queue (does not consume data), `MSG_WAITALL` ignored,
  `MSG_PEEK/MSG_TRUNC/MSG_DONTWAIT` as above.
- `shutdown`: unconnected/bound unconnected UDP returns `ENOTCONN` for RD/WR/RDWR; Linux
  failed shutdown mutates internal poll bits (Dinoe keeps failed shutdown side-effect-free
  like M3h2a TCP). Connected UDP: `SHUT_RD`/`SHUT_RDWR` return 0 and set read shutdown;
  queued datagrams remain readable, `recvfrom` with empty queue returns 0 immediately with
  source length 0 (even blocking), poll reports `POLLIN|POLLRDHUP`; `SHUT_WR`/`SHUT_RDWR`
  return 0 and make subsequent sends `EPIPE` (+`SIGPIPE` without `MSG_NOSIGNAL`); recv still
  receives datagrams after WR; poll reports `POLLHUP` only when both read and write
  shutdown flags are set (`RDWR` poll `0x2015`, `RD` `0x2005`, `WR` `0x4`).
- Poll/epoll masks: fresh/unconnected/bound/connected UDP with requested `POLLOUT` reports
  `0x4` (`POLLOUT`), no HUP; data ready reports `POLLIN|POLLOUT` (`0x5`); epoll maps the
  same bits (`EPOLLIN=1`, `EPOLLOUT=4`, `EPOLLERR=8`, `EPOLLHUP=16`, `EPOLLRDHUP=0x2000`).
  `read_shutdown` adds `POLLIN` (regardless of queue) and requested `POLLRDHUP`; both
  shutdown flags add `POLLHUP`; asynchronous/transport error surfaces `POLLERR`.
- Asynchronous ICMP port-unreachable: connected UDP to a closed loopback port send succeeds,
  then Linux exposes `SO_ERROR=ECONNREFUSED` and poll `POLLOUT|POLLERR` (`0xc`); next recv
  returns `ECONNREFUSED` once (or SO_ERROR read-clear first then recv EAGAIN). Unconnected
  UDP does not surface it. Dinoe does not model ICMP error queues (documented deviation);
  host UDP transport uses an unconnected host socket and surfaces OS send/recv/open
  failures as one-shot `udp_error` consumed by `SO_ERROR` or next recv/send and reported by
  poll `POLLERR`.

### 2.5 Host runtime probes (native/socket2, Bun node:dgram)

- `socket2` 0.6 `Socket::new(Domain::IPV4/IPV6, Type::DGRAM, Some(Protocol::UDP))`,
  `set_only_v6`, `set_nonblocking`, wildcard `bind` port 0, `local_addr`, conversion to
  `std::net::UdpSocket` are available without unsafe (Context7 verified).
- Bun 1.3.14 `node:dgram`: `createSocket("udp4")`, `bind(0,"0.0.0.0")` → `address()` returns
  `0.0.0.0:ephemeral`; `send(msg, port, "127.0.0.1", cb)` works; received `rinfo` has
  IPv4 address/port/family. `createSocket({type:"udp6"})` binds `::`, can send to mapped
  literal `"::ffff:127.0.0.1"` (v4 packet received by v4 server; reply `rinfo` on udp6 is
  `"::ffff:127.0.0.1"` with family IPv6); sending dotted v4 string to udp6 gave `EINVAL`.
  `createSocket({type:"udp6", ipv6Only:true})` accepts option. `address()` before bind
  throws `ERR_SOCKET_DGRAM_NOT_RUNNING`. Node docs (Context7) confirm `ipv6Only` option,
  `send` callback/error semantics, `bind`/`address`/`message`/`close` APIs. Therefore TS
  `UdpTransport` uses `udp4`/`udp6` sockets, binds wildcard ephemeral, maps canonical v4
  remote endpoints to `::ffff:a.b.c.d` on dual-stack udp6 sockets, canonicalizes incoming
  mapped IPv6 rinfo to IPv4 bytes, and keeps a bounded persistent message queue because
  `dgram` message events are dropped when no listener is attached.
- macOS arm64 host caveat: default `net.inet.udp.maxdgram` is 9216 bytes, so Python/native
  `sendto` of 65507 bytes on loopback returned `EMSGSIZE` on Darwin while Linux succeeds.
  Native `map_io_error` and TS `netErrorCodeFromError` therefore map OS `EMSGSIZE` to
  `NetError::MessageTooLarge` (code 12), and host-boundary tests accept the OS rejection
  on Darwin while verifying full 65507-byte echo round-trip on Linux. The differential
  `netudp.elf` fixture checks the synchronous kernel/protocol boundary (`sendto(65507)`
  returns 65507, `sendto(65508)` returns `EMSGSIZE`); it deliberately sends max-size
  datagrams to allowed closed port 1 because the full wire send is host-OS dependent.

## 3. Architecture comparison

| Option | Determinism / snapshot | Wire/ABI/TS | Security | Decision |
|---|---|---|---|---|
| In-kernel UDP "stack" / direct host send | nondeterministic host calls inside kernel; snapshot impossible | no protocol growth | violates kernel no-host-IO | **Rejected** |
| Overload TCP `Connect/Send/Recv` with datagram flag | compact enum, but Send/Recv semantics (EOF vs zero-length, endpoints, size, error) collide; codec validation would be ambiguous | ABI bump still needed | confusing validation/state invariants | **Rejected** |
| **Dedicated UDP request/completion variants + `NetSocketKind`/`NetState::Datagram`** | explicit bounded queues/state; snapshot v13 validates every field; live state rejected; no host I/O in kernel | additive ops/tags on same `NetworkRequest`/`NetworkCompletion` seam; WASM ABI 7 reuses pump exports; TS parser/encoder extended cleanly | separate validation branches, explicit wildcard local endpoint rule, policy source filter, fail-closed transports | **Chosen** |
| Separate `UdpSocket` table / `FdEntry::UdpSocket` | clean stream isolation but duplicates fd/procfs/epoll/refcount/snapshot integration across kernel/core | new ABI untouched | more surface for refcount/validation bugs | **Rejected** |
| Host-connected UDP socket for guest `connect` | kernel peer filter not needed; local concrete address possible | extra Connect/Disconnect host ops; dual-stack/override quirks; OS differences | host socket state can diverge from kernel peer/filter; reconnect races | **Rejected** (kernel keeps peer/source filtering; host socket stays unconnected) |
| Guest UDP `bind` in M3h2b | requires host bind policy/port collision/rebind semantics | new bind ops/options | inbound listener exposure without explicit inbound policy | **Deferred to server/listen slice**; ephemeral host auto-bind only |
| `TcpTransport` extended with UDP vs separate `UdpTransport` + `HostTransport` | independent protocol transports keep code small; composite routes by request variant | native `NetworkTransport` single trait; TS `NetworkTransport` (stream) + `DatagramTransport` with `Sandbox.run` options | fail-closed wrong-protocol requests; no cross-protocol state confusion | **Chosen** |

Sub-decisions:

- **Codec:** additive request ops 6=UdpOpen, 7=UdpSend, 8=UdpRecv, 9=UdpClose; completion
  tags 11/12=UdpOpen done/error, 13/14=UdpSend done/error, 15/16=UdpRecv data/error;
  UdpClose ack reuses CloseDone tag 10 with `NetworkCompletion::Close`. Endpoints use
  existing family+bytes+port encoding; UdpOpen includes family + v6only flag; UdpSend
  payload length 0..=family maximum (65507 v4 / 65527 v6 enforced by the codec itself);
  UdpRecv `max_len` 1..=65536 and data length 0 allowed; decode enforces canonical
  source/local endpoints and bounded remote/local validation; error codes extend through
  `MessageTooLarge=12`. `MAX_ENCODED_REQUESTS_BYTES` budgets the worst-case 19-byte
  endpoint + 65527-byte IPv6 UdpSend per request (4 + 4096 * 65567 bytes) in Rust and TS.
- **Kernel state:** `NetSocketKind::{Stream,Datagram}`, `NetState::Datagram`; per-socket
  `udp_send_queue`, `udp_recv_queue`, `open_request`, `udp_error`, `broadcast`; reuse
  existing `send_request`/`recv_request`, `local`/`peer`, `host_attached`, shutdown/timeout
  fields, fd table, epoll/poll/procfs/refcounts and 4096 request budget with per-host-
  attached-socket reservation. `UdpOpen` is lazily enqueued by first policy-approved
  `connect` or `sendto` (not by `recvfrom` on an unbound socket, matching Linux not
  binding on fresh recv); host completion reports wildcard local endpoint with assigned
  port; queued sends and standing recv requests are armed via rescan-on-completion.
  Host driver deadline tracking from M3h2a applies to UDP `SO_RCVTIMEO`/`SO_SNDTIMEO`.
- **Source filtering:** received datagram completion source must be canonical remote
  endpoint, allowed by a UDP policy rule, and equal to `peer` when connected; otherwise
  kernel drops and re-arms `UdpRecv` without waking. Host `UdpTransport` also filters
  incoming sources by its own UDP allowlist.
- **Host drivers:** native `UdpTransport` with nonblocking `socket2`/std `UdpSocket`,
  wildcard bind, mapped-destination handling, pending send/recv retry, policy double-check,
  source filter, Close/drop cleanup; `HostTransport` routes request variants between
  `TcpTransport` and `UdpTransport`. CLI uses `HostTransport` and adds `--net-allow-udp`.
  TS `UdpTransport` (`node:dgram`) keeps persistent message listeners/queues, routes v4
  mapped destinations on udp6, filters sources, enforces its own allowlist; SDK pump
  accepts `{networkTransport?, datagramTransport?}` and throws clear config errors if a
  request has no matching transport.
- **WASM:** ABI 7 adds `dinoe_sandbox_add_net_allow_udp` while reusing pending
  len/copy/complete/run_steps/timeout exports; zero imports; existing TCP export semantics
  unchanged; 71 exports final (measured after build).

## 4. Delivered design summary (filled during implementation)

- **Kernel:** `NetworkProtocol::Udp` + `allow_udp`; dedicated UDP request/completion types
  and codec tags; `NetSocketKind`/`NetState::Datagram`; bounded 32-datagram/64 KiB queues;
  lazy host open; connect/peer/disconnect, sendto/send/write/writev, recvfrom/recv/read/
  readv, truncation/peek/zero-length, shutdown/poll/epoll, options matrix, source policy +
  peer filtering, async error one-shot, virtual timeouts, request-budget reservations,
  snapshot/state validation.
- **Core:** snapshot v13; UDP policy/sockets/queues/requests validation; live-state
  snapshot/fork rejection; unconnected UDP socket options roundtrip; `NetworkWait`/deadlines
  reuse; guest fork sharing; v12 rejection.
- **Native/CLI:** `UdpTransport`, `HostTransport`, CLI `--net-allow-udp` exact literal
  options, default deny, named store/MCP unchanged network-free.
- **WASM/SDK:** ABI 7 export, TS types/codec, `allowUdp`, `UdpTransport`, `DatagramTransport`
  pump, static run options, tests.
- **Fixtures:** `netudp.elf` (28-check differential UDP behavior), `netudpdeny.elf`
  (default deny), plus `netudpwait.elf` (blocking recv/zero-length pump),
  `netudpdeadline.elf` (virtual SO_RCVTIMEO EAGAIN), `netudpsendqueue.elf` (32-packet
  backpressure), `netudpfork.elf` (guest fork shared descriptor/queues) and
  `netudpfreshrecv.elf` (unbound blocking recv deterministic Deadlock), with real Linux
  Alpine 3.22.4 arm64 root+uid65534 comparison.

## 5. Deviations and explicit limits

- **UDP client only, host-mediated:** no guest `bind`/`listen`/`accept` (`EOPNOTSUPP`);
  explicit local port/address binding deferred to a server/listener slice; no multicast/
  broadcast transmits (SO_BROADCAST stored only; broadcast/multicast/unspecified/port0
  destinations fail deterministic `ENETUNREACH`/`EINVAL` like M3h2a instead of Linux route
  quirks); no DNS/hostnames; no raw/ICMP/`sendmsg`/`recvmsg`/ancillary/`IP_PKTINFO`; no
  `UDP_CORK`/`SO_RCVLOWAT`/`SO_SNDLOWAT`/`SO_REUSEPORT` (ENOPROTOOPT); `TCP_NODELAY` on UDP
  returns ENOPROTOOPT for get/set (Linux getsockopt differs by domain, documented).
- **Host socket model:** unconnected host UDP socket bound wildcard ephemeral; local
  `getsockname` after auto-bind/connect is wildcard (`0.0.0.0`/`::`) with assigned port
  (Linux connect shows route-selected concrete address). Auto-bind/Open is asynchronous:
  local endpoint becomes visible after host `UdpOpen` completion is pumped; guest
  `connect`/`sendto` return immediately and queue datagrams; host open/send errors surface
  asynchronously via `udp_error` (`SO_ERROR`/POLLERR/next recv/send) rather than the
  originating syscall. `connect(AF_UNSPEC)` clears peer but keeps local host binding/port
  (Linux unbinds/resets port0). Failed write on unconnected UDP and failed shutdown are
  side-effect-free (Linux auto-binds on failed write and mutates poll bits on failed
  shutdown). No asynchronous ICMP error queue: connected UDP to closed port does not
  produce Linux's ECONNREFUSED/SO_ERROR behavior; only actual host transport errors surface.
- **Address/options deviations:** `bind` NULL/len quirks not applicable (always EOPNOTSUPP);
  v6 dual-stack AF_INET sockaddr/v4-mapped canonicalization and v6only error matrix match
  probes; `IPV6_V6ONLY` settable only before host open (after EINVAL); `SO_SNDBUF`/`SO_RCVBUF`
  fixed 65536; source output/recvfrom EFAULT consumption matches probes; `MSG_ERRQUEUE`
  recv EAGAIN (error queue not modeled); unknown flags ignored except MSG_OOB send
  `EOPNOTSUPP`; unbound blocking recv with no timeout ends in deterministic `Deadlock`
  (no pending host request can wake it), matching Dinoe's deadlock model.
- **Snapshot/fork/control plane:** snapshot v13 rejects live UDP state (open pending/
  attached, queues, pending requests, connected peer, errors, blocked network waiters);
  unconnected UDP socket/options/policy roundtrip byte-identically. No UDP migration;
  guest `fork(2)` shares UDP descriptors/queues. Named-store `create`/`exec`, MCP and
  `LocalSandboxStore` expose no network policy/transport and stay network-free/default
  deny. Version matrix: workspace/SDK **0.15.0**, snapshot **v13**, WASM ABI **7** (0
  imports), 128 syscalls unchanged, `DINOEFS` v3/manifest format 2 unchanged.

## 6. Verification

Environment: macOS arm64 workspace, Rust 1.96 toolchain with
`DEVELOPER_DIR=/Library/Developer/CommandLineTools`, Bun 1.3.14, Docker arm64
`python:3.11-alpine3.22` (Alpine 3.22.4). Probe artifacts and differential scripts/outputs
remain under git-ignored `target/m3h2b-probe/`
(`run_netudp_linux.py`, `run_netudp_dinoe.py`, `linux_netudp_root.txt`,
`linux_netudp_nobody.txt`, `dinoe_netudp.txt`, `release_dinoe_netudp.txt`).

- **Formatting/lints:** `cargo fmt --all -- --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` clean;
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` clean.
- **Workspace tests:** `cargo test --workspace` → **452 passed, 0 failed** (ABI 5, memory
  12, ELF 12, CPU 28, kernel 189 — unit 42, kernel 25, TCP net 13, UDP net 9, socket 17,
  timer 24, process 18, thread/event 13, proc/device 12, credential 11, shared 5; core 93 —
  unit 29, core 18, credential 7, fsimage 8, proc/device 6, process 6, shared 2,
  socket-fixture 2, structural 2, thread/event 6, timer 7; CLI 35 — cli 15, control 7,
  network 8, oci 2, oci_registry 2, unit 1; control 11; MCP 11; dinoe-net 25 — unit 3, TCP
  fixture 3, pump 5, TCP transport 7, UDP fixture 2, UDP transport/composite 5; OCI 28;
  WASM ABI 7 unit 3).
- **Bun SDK:** `bun run typecheck` clean; `bun test` → **67 passed, 0 failed** across 4
  files (25 network tests: UDP codec/bounds/batch guard/malformed, mock UDP pump/static
  options/missing transport errors, real `node:dgram` UdpTransport loopback queue/source
  filter/zero-length/mapped-v4 dual stack/v6only validation, in-flight open cancellation/
  reopen ordering, protocol-max/host-maxdgram mapping, `netudp.elf` and `netudpdeny.elf`
  over real loopback). Bun 1.3.14 accepts `ipv6Only`, zero-length dgram sends, mapped
  `::ffff:` v4 destinations, and persistent `message` listeners; no Bun-specific UDP caveats
  were observed (unlike Bun's TCP half-open caveat documented in M3h2a).
- **WASM release:** rebuilt `wasm32-unknown-unknown --release` ABI **7**; **1,528,559
  bytes**, **0 imports**, **71 exports**, `dinoe_sandbox_add_net_allow_udp` present,
  embedded via `sdk/typescript/scripts/build.ts`; snapshot v13, 128 syscalls, `DINOEFS`
  v3/manifest 2 unchanged.
- **Release CLI:** `target/release/dinoe --version` → `dinoe 0.15.0`;
  `netudp.elf` over `HostTransport` passes all 28 checks with byte-identical output to
  Linux root/uid65534; `netudpdeny.elf` prints `deny=1`/`done=1`; existing TCP `net.elf`
  differential still passes.
- **Real Linux differential:** Docker arm64 `python:3.11-alpine3.22` (Alpine 3.22.4,
  aarch64) ran `netudp.elf` with two Python UDP echo servers as root and uid 65534: both
  exited 0 with all 28 flags `=1`; `diff` against each other and release CLI output was
  empty. `netudpdeny.elf` under Dinoe core/CLI/TCP-only-rule/WASM default deny prints
  `deny=1`/`done=1`.
- **Snapshot/fork/schema:** v13 unconnected TCP+UDP policy/options roundtrip and fork are
  byte-identical; v12/v11 headers rejected; live UDP states (open pending, open failed live
  socket with no pending request, standing receive, queued datagram, close tombstone,
  blocked waiters, crafted live envelopes) rejected; guest `fork(2)` shares UDP
  descriptor/queue; unbound blocking recv is deterministic Deadlock.

## 7. Independent review and fixes

Two fresh independent read-only review passes were run against the M3h2b diff
(kernel/security/transport/snapshot; ABI/TS/fixtures/docs). All concrete findings were
fixed with regression tests and gates rerun:

1. **TS `UdpTransport.open()` close/dispose race (High, both reviewers):** `close()`/
   `dispose()` ignored an in-flight bind and a later open could insert/resolve an
   untracked socket; reopening the same id could close the newer socket. Fixed with
   per-socket pending-open tokens/cancellation (`#pendingOpens`, `#cancelPendingOpen`),
   rejection with `ENOTCONN` on cancellation, listening/error cleanup of a bind that races
   close, and reopen ordering. Regression tests in `sdk/typescript/test/network.test.ts`
   cover close-during-open, dispose-during-open and same-id reopen.
2. **Kernel one-shot `udp_error` consumption left `UdpRecv`/queued sends unarmed
   (Medium-High):** after `SO_ERROR`/recv/send consumed an async error, no standing
   `UdpRecv` was re-armed, stalling poll/epoll-driven receives. `net_udp_take_error` now
   consumes the error and triggers `net_enqueue_due_requests`. Regression:
   `consumed_async_error_rearms_receive_and_send_requests` in
   `crates/dinoe-kernel/tests/net_udp_contract.rs` (SO_ERROR read-clear and send
   consumption both re-arm delivery).
3. **Kernel `readv`/`writev` validated iovecs after socket state/consumption
   (Medium):** bad iovec descriptor memory could return EAGAIN/block, consume a queued
   datagram, or report EDESTADDRREQ instead of EFAULT. `net_udp_readv_io`/
   `net_udp_writev_io` now copy all iovec descriptors before socket state/readiness or
   datagram dequeue (matching Linux `import_iovec`). Regression:
   `readv_writev_validate_iovec_descriptors_before_state_and_consumption` (empty queue
   EFAULT, zero-length datagram preserved, valid-first/invalid-second descriptor preserved,
   unconnected writev EFAULT).
4. **UDP `sockaddr` length upper-bound/signed validation and full copy (Medium):** Linux
   `move_addr_to_kernel` rejects signed int lengths <0/>128 (EINVAL) and copies all
   declared bytes. Added `udp_sockaddr_len` signed 32-bit 0..=128 check before NULL pointer
   faults and full declared-length copy (page-crossing declared buffers EFAULT); updated
   `netudp.c` malformed checks for len 129/0xffffffff (Linux differential re-verified).
   Regression: `udp_sockaddr_length_bounds_signed_int_and_full_copy_faults`.
5. **Codec request batch bound undercounted worst-case IPv6 `UdpSend` (Low, both
   reviewers):** Rust `MAX_ENCODED_REQUESTS_BYTES` now budgets 19-byte endpoint + 65527-byte
   payload (`4 + 4096 * 65567`); TS `parseNetworkRequests` enforces the same total-length
   guard. Regression: Rust `codec_request_batch_bound_covers_worst_case_ipv6_udp_send` and
   TS oversized-view guard test; spec/research corrected to state the codec itself enforces
   family maxima 65507/65527 (and max_len 1..=65536).
6. **Host max-payload portability/docs (Medium):** macOS default `net.inet.udp.maxdgram`
   (9216) rejects 65507 host sends with OS EMSGSIZE; native/TS transports map this to
   `MessageTooLarge` (code 12). Added platform-aware real host boundary tests (native
   `udp_transport_max_payload_boundary_and_host_os_limit_mapping`: full 65507 echo
   round-trip on Linux or mapped `MessageTooLarge` when OS rejects; TS equivalent test),
   clarified `netudp.elf` checks synchronous kernel boundary returns, and documented the
   host-OS limit in README/SDK README/spec/research.
7. **TS `validatePort` threw plain Error without `.code` (Low):** now throws
   `transportError("EINVAL", ...)`; added direct port-0 code assertion.
8. **Stale ABI/TCP-only docs and doc comments (Low):** WASM lib comment updated to ABI 7;
   README CLI synopsis/pump/API/crate table/runtime deps updated for UDP; research/spec
   verification and review records finalized.

Final post-fix gates: `cargo fmt --all -- --check`; workspace + wasm clippy `-D warnings`;
`cargo test --workspace` **452 passed**; Bun typecheck + `bun test` **67 passed**; release
WASM **1,528,559 bytes / 0 imports / 71 exports / ABI 7**; release CLI `dinoe 0.15.0`;
`netudp.elf` output identical across Linux Alpine 3.22.4 root/uid65534 and release CLI
(28 lines); `netudpdeny.elf` default deny `deny=1`/`done=1`.
