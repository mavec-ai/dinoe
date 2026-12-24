# M3h2d research: host-mediated UDP server sockets and explicit inbound UDP policy

**Date:** 2026-12-25
**Scope:** guest-visible `AF_INET`/`AF_INET6` `SOCK_DGRAM` UDP server sockets on the
M3h2a/M3h2b/M3h2c host-mediated seam: UDP `bind`, explicit default-deny **inbound UDP**
policy, arbitrary-source receive and reply semantics, host protocol/transport support,
CLI/SDK/WASM configuration, snapshot/fork rejection of live server state, fixtures and
real Linux arm64 differential verification.
**Status:** design approved (A1 exact concrete literal binds + B2 bounded learned-peer
replies + C1 blocking UdpBind + keep M3h2b disconnect deviation + M3h2c-consistent naming)
and implemented/verified in 0.17.0 (snapshot v15, WASM ABI 9); final gate, differential and
review evidence is recorded in §7. Sections 1–6 remain the pre-implementation research
record.

**Environment:** macOS arm64 workspace (Rust 1.96 toolchain, Bun 1.3.14), Docker Desktop
arm64 container. Linux kernel:
`6.8.0-117-generic #117-Ubuntu SMP PREEMPT_DYNAMIC Thu May 7 17:26:37 UTC 2026 aarch64`.
Probe rootfs: `python:3.11-alpine3.22` = Alpine 3.22.4, Python 3.11.15. All Linux probes
used `--security-opt apparmor=unconfined`.
**Probe artifacts:** git-ignored `target/m3h2d-probe/` (`probe_udp_bind.py`,
`probe_udp_ops.py`, `probe_udp_disconnect.py`, `probe_udp_extra.py`,
`probe_udp_bind_fail.py`, `probe_udp_v6only_fail.py`, `probe_bun_udp_bind.ts`,
`probe_bun_udp_bind2.ts`, and `out_*.txt`). Final verification artifacts in the same
git-ignored directory: `run_udp_linux_capture.py`, `run_udp_cli_fixtures.py`,
`run_udp_wasm_fixtures.ts`, `compare_udp_differential.py`, `diff_out/*`, and gate logs.
Linux probes reuse `target/m3h2b-probe/udplib.py` + `netlib.py` mounted at `/probe`.

## 1. Goal and non-goals

M3h2d delivers the remaining host-mediated networking slice after M3h2c:

- Guest-visible `AF_INET`/`AF_INET6` `SOCK_DGRAM` UDP server sockets: `bind` to an
  explicit concrete local endpoint, receive from arbitrary valid remote UDP sources,
  send/reply under an explicit policy model, `connect`/disconnect, `recvfrom`/`sendto`/
  `read`/`write`/`readv`/`writev`, `shutdown`, socket options, `ppoll`/`epoll`, `dup`/
  `fork(2)`, `fstat`/procfs, timeouts and existing M3h2b queue/payload bounds.
- An explicit default-deny **inbound UDP** rule (`NetworkPolicy::allow_udp_inbound`,
  combined max 64 with outbound TCP/UDP and inbound TCP), checked by the kernel and
  independently by native/TS transports.
- Host protocol/transport support for host UDP bind (new request/completion op/tag),
  native `UdpTransport`/`HostTransport`, CLI `--net-allow-udp-inbound`, TypeScript
  `allowUdpInbound`/`networkUdpInboundAllows`/`DatagramTransport.bind?`/built-in
  `UdpTransport` bind, and WASM ABI 9 export `dinoe_sandbox_add_net_allow_udp_inbound`
  (expected 73 exports, 0 imports; measured only at implementation completion).
- Snapshot **v15** rejecting all live UDP bind/bound/server/learned-peer state and v14 and
  earlier; unconnected UDP/TCP option sockets plus full outbound+inbound policy roundtrip/
  fork byte-identically; guest `fork(2)` shares bound UDP descriptors/state within the
  deterministic kernel.
- Fixtures (`udpserver*.elf`) and real Linux Alpine 3.22.4 root+uid65534 differential,
  independent read-only reviews, full gates and push/CI as in M3h2c.

**Explicit non-goals / scope correction:**

- **UDP `listen`/`accept`/`accept4` remain `EOPNOTSUPP`.** The roadmap sentence mentions
  `bind`/`listen`/`accept` for UDP, but Linux probes confirm UDP `listen` returns
  `EOPNOTSUPP` (`ENOTSUP=95`) and `accept`/`accept4` return `EOPNOTSUPP` on fresh, bound
  and connected UDP sockets; `accept4` validates invalid flags first and returns `EINVAL`.
  Dinoe should keep these operations unsupported and document the roadmap wording
  correction. M3h2d is a UDP `bind` + datagram server slice, not a connection accept
  queue.
- No wildcard `0.0.0.0`/`::`, IPv4-mapped IPv6, scoped link-local, multicast/broadcast or
  port-0 binds (proposed, consistent with M3h2c); no DNS/hostnames, proxy/env config,
  raw/ICMP, `sendmsg`/`recvmsg`/ancillary data, `IP_PKTINFO`, `SO_REUSEPORT`, multicast
  membership, or client local-source bind/connect-after-bind.
- No host socket/path/process/DNS calls in the kernel; WASM stays 0-import; MCP and
  named-store paths remain network-free/default-deny.

## 2. Verified Linux AArch64 facts (probes)

### 2.1 Fresh UDP sockets and syscall surface

`out_udp_bind.txt` (Linux Alpine 3.22.4 arm64):

- Fresh `AF_INET`/`AF_INET6` `SOCK_DGRAM` sockets report `getsockname` wildcard
  `0.0.0.0:0` / `[::]:0`, `getpeername` `ENOTCONN`, `SO_TYPE=2`, `SO_DOMAIN=2/10`,
  `SO_PROTOCOL=17`, `SO_ACCEPTCONN=0`, `SO_ERROR=0`, `SO_REUSEADDR=0`,
  `SO_BROADCAST=0`, `SO_KEEPALIVE=0`; IPv6 `IPV6_V6ONLY=0` by default. Poll returns
  `POLLOUT` (4) with normal mask; epoll returns `[POLLOUT]`.
- Fresh/bound/connected UDP: `listen(fd, 8)` and `listen(fd, -1)` return
  `ENOTSUP` (`EOPNOTSUPP=95`); `accept`/`accept4` with valid/zero flags return
  `EOPNOTSUPP`; `accept4(fd, ..., 0x10)` returns `EINVAL` first on every state (flag
  validation precedes protocol-kind check). `SO_ACCEPTCONN` stays 0.
- No new syscall is needed (`bind` already in the 128-syscall surface); no new `NetError`
  code is needed (`AddrInUse=13`, `AddrNotAvail=8`, `Denied`, `MessageTooLarge=12` already
  exist).

### 2.2 Bind address parsing, lengths, families, and local-endpoint validation

`out_udp_bind.txt`, `out_udp_bind_fail.txt`:

- **Length and copy model** (same Linux `move_addr_to_kernel` behavior as M3h2c):
  - `addrlen` interpreted as signed 32-bit: `<0`/`>128` (`len=129`, `0xffffffff`) ->
    `EINVAL`.
  - `NULL, len=0` -> `EINVAL`; `NULL, len=1/2/15/16/24/28/128` -> `EFAULT`;
    `NULL, len=129` -> `EINVAL`.
  - non-NULL `len=0/1/2/3/4/8/15` -> `EINVAL` (on v4 socket); `len=16..=128` with an
    AF_INET sockaddr succeeds (assigned port when port 0); v6 socket requires
    `len=24..=128` for AF_INET6.
  - **All declared bytes are copied** before family/length protocol checks: a valid v4
    sockaddr ending at a page boundary succeeds at declared len 16 but returns `EFAULT`
    at declared len 17/32/128; v6 sockaddr ending at a page boundary succeeds at len 28
    but returns `EFAULT` at len 29/64/128 (`probe_udp_bind.py` mmap section).
- **Family/length ordering** (important for a shared bind parser):
  - On an AF_INET socket, wrong-family sockaddr with declared len `<16` returns
    `EINVAL`; at len `>=16` (`AF_INET6`, `AF_UNIX`, AF_UNSPEC with nonzero address) it
    returns `EAFNOSUPPORT`; AF_UNIX/AF_UNSPEC short lengths return `EINVAL`.
  - On an AF_INET6 socket, all lengths `<24` return `EINVAL` regardless of family;
    at len `>=24`, AF_INET/AF_UNIX/AF_UNSPEC return `EAFNOSUPPORT`; AF_INET6 lengths
    24..=128 succeed (getsockname always emits 28 bytes, flow/scope zero).
  - **Existing M3h2c note:** `crates/dinoe-kernel/src/net_server.rs::parse_bind_sockaddr`
    currently checks the AF_INET family before `len < 16`, so a v4 socket with an
    AF_INET6 sockaddr and declared len 2..15 returns `EAFNOSUPPORT` instead of Linux
    `EINVAL`. The current M3h2c tests only probe len 16/28. When extracting the bind
    parser for reuse in M3h2d, fix this ordering and add a regression test (verify the
    TCP bind path too).
- **AF_UNSPEC quirk on v4:** family 0 with all-zero bytes at len 16/24/28 binds wildcard
  ephemeral on Linux; family 0 with nonzero address bytes returns `EAFNOSUPPORT`. On v6
  sockets family 0 returns `EAFNOSUPPORT`. Dinoe rejects AF_UNSPEC strictly
  (`EAFNOSUPPORT`), as in M3h2c.
- **Linux accepted bind endpoints vs Dinoe proposal:**
  - Linux accepts wildcard `0.0.0.0`/`::` (with port 0 or explicit), nonlocal literal
    `192.0.2.1` returns `EADDRNOTAVAIL`, broadcast `255.255.255.255` and multicast
    `224.0.0.1` binds succeed (`getsockname` reports them), loopback alias `127.0.0.2`
    succeeds, port 0 assigns an ephemeral port.
  - IPv6 mapped `::ffff:127.0.0.1`/`::ffff:0.0.0.0` bind succeeds when `IPV6_V6ONLY=0`
    and fails `EINVAL` when `IPV6_V6ONLY=1`; `fe80::1` with scope 0 fails `EINVAL`.
  - Binding an IPv4 sockaddr on an AF_INET6 socket always fails (`EINVAL` when len<24,
    `EAFNOSUPPORT` when len>=24), matching the length-before-family rule above.
  - Dinoe proposal (M3h2c parity): only policy-approved exact canonical concrete
    native-family unicast endpoints with port 1..=65535; wildcard/broadcast/multicast/
    mapped/link-local/port-0 binds are denied `EACCES` by policy validation before host
    bind. Nonlocal but syntactically valid unicast endpoints pass policy and surface the
    host's `EADDRNOTAVAIL` synchronously (same split as M3h2c TCP `bind`/`listen`).
- **IPv6 `IPV6_V6ONLY`:** fresh v6 set 0 -> get 0; after bind of concrete `::1` even
  when set 0 before bind, get becomes **1** (forced by Linux); wildcard `::` preserves
  v6only 0. `setsockopt(IPV6_V6ONLY, 0/1)` after concrete or wildcard bind, and after
  connect on a bound socket, returns `EINVAL` while value stays unchanged (Linux rejects
  both changing and setting the same value after bind). Dinoe should force
  `v6only=true` for concrete IPv6 UDP bind (all allowed binds are concrete) and reject
  `setsockopt(IPV6_V6ONLY)` once bound/bind-pending/connected (`EINVAL`).
- **Bind state errors:** second `bind` on a bound socket returns `EINVAL` (local unchanged);
  bind after `connect` (connect implicitly bound) returns `EINVAL`; failed bind
  (`EADDRINUSE`, `EADDRNOTAVAIL`) leaves the socket unbound (`getsockname` wildcard:0) and
  a later bind to another endpoint succeeds (`out_udp_bind_fail.txt`). Failed IPv6 bind
  also preserves the prior `IPV6_V6ONLY` value and leaves it settable (`v6only=0` stays 0
  after a failed `::1` bind, `setsockopt` still succeeds, and a later successful concrete
  bind then forces `v6only=1`; `out_udp_v6only_fail.txt`).
- **Bind parser precedence note:** Linux copies/validates declared length and family
  before endpoint availability; host conflict/nonlocal errors happen after parse. Dinoe
  should keep parse -> policy (`EACCES`) -> guest conflict (`EADDRINUSE`) -> blocking host
  bind (`EADDRINUSE`/`EADDRNOTAVAIL`/etc.) ordering consistent with M3h2c.

### 2.3 Conflicts, `SO_REUSEADDR`, `SO_REUSEPORT`, and TCP/UDP independence

`out_udp_bind.txt`, `out_udp_extra.txt`:

- Plain second bind on same exact/wildcard endpoint -> `EADDRINUSE`.
- `SO_REUSEADDR` on **both** sockets (set before bind) allows both to bind the same
  endpoint; on only the first or only the second -> `EADDRINUSE`. Setting
  `SO_REUSEADDR` on the first socket *after* it was bound also allowed the second
  reuse-enabled socket to bind (`out_udp_extra.txt`).
- With both sockets reuse-enabled, datagram delivery is not a deterministic round-robin:
  wildcard-then-concrete and concrete-then-wildcard tests delivered to the more-specific
  or first/last socket (`out_udp_bind.txt` delivery lines show A or B depending order);
  a concrete-then-wildcard pair delivered to A while wildcard-then-concrete delivered to B.
- `SO_REUSEPORT` on both allows both to bind; on only one -> `EADDRINUSE`.
- TCP and UDP port spaces are independent: TCP listener `127.0.0.1:P` and UDP
  `bind(127.0.0.1:P)` both succeed in either order (`out_udp_extra.txt`).
- **Dinoe decision direction:** reject any second live guest UDP endpoint with
  `EADDRINUSE` regardless of `SO_REUSEADDR` (mirrors M3h2c TCP no-sharing rule and avoids
  Linux's unclear/order-dependent reuse delivery). More importantly, **do not pass
  `SO_REUSEADDR` to the host UDP bind**: because UDP `SO_REUSEADDR` permits concurrent
  live binds, passing it would let a second Dinoe sandbox/transport (or unrelated host
  process) bind the same host port and share/steal datagrams. Native/TS transports should
  bind exclusively (no reuse option; `reuseAddr:false` in `node:dgram`). `SO_REUSEADDR`
  remains a stored option with no live-sharing effect. Linux's UDP reuse sharing is a
  documented deviation.
- `SO_REUSEPORT` remains unsupported (`ENOPROTOOPT`); Linux accepts setting it but Dinoe
  does not.

### 2.4 Bound UDP operations, sources, connect/disconnect, and readiness

`out_udp_ops.txt`, `out_udp_disconnect.txt`, `out_udp_extra.txt`:

- **Receive/reply source behavior:**
  - An unconnected bound UDP socket receives datagrams from arbitrary client sources;
    `recvfrom` returns the source IP/port, and `sendto` back to that source uses the
    bound local address/port as the source (`127.0.0.1:P`; wildcard-bound sends are
    route-selected to `127.0.0.1:P` on Linux).
  - Empty nonblocking `recvfrom` -> `EAGAIN`; empty blocking with `SO_RCVTIMEO=40ms` ->
    `EAGAIN` after ~42ms; poll/epoll empty `[POLLOUT]`, after queued datagram
    `[POLLIN|POLLOUT]`, after consuming -> `[POLLOUT]`.
  - `recvfrom` copy/fault rules on a bound socket match M3h2b/TCP: NULL addr ignores an
    invalid non-NULL lenptr and succeeds; non-NULL addr + NULL lenptr returns `EFAULT` and
    consumes the datagram; small addr cap writes only the prefix, sets full outlen and
    leaves trailing bytes untouched; zero-length datagrams work.
- **Connected bound UDP:**
  - `connect` on a concrete-bound socket keeps `getsockname` local endpoint and port;
    `getpeername` reports peer; datagrams from non-peer sources are **not delivered**
    (poll remains not-readable, recv `EAGAIN`); peer datagrams are delivered.
  - `send()`/`sendto(peer)` use the bound source; `sendto(other)` explicitly overrides the
    connected peer and still uses the bound source port.
  - Second `connect` to another peer updates peer; `bind` after connect -> `EINVAL`.
  - **Disconnect quirk (`out_udp_disconnect.txt`):** `connect(AF_UNSPEC)` on a
    concrete-bound UDP socket clears the peer, keeps the concrete address but resets
    `getsockname` port to **0** (`127.0.0.1:0`, `[::1]:0`); the next `sendto` auto-binds a
    new ephemeral port. A wildcard-bound socket narrows `getsockname` to the
    route-selected concrete address on connect, then reverts to `0.0.0.0:0` on disconnect.
    A second disconnect succeeds and stays `:0`; `bind` after disconnect while `:0` (or
    after next sendto) returns `EINVAL`. Existing Dinoe M3h2b deviation keeps the host
    binding/local port on disconnect; for M3h2d bound sockets the recommended behavior is
    to preserve existing M3h2b semantics (keep bound local endpoint/port) and document the
    Linux port-reset/wildcard-narrowing deviation rather than rebinding/unbinding host
    sockets on disconnect. This must be explicitly decided in the design.
- **Multiple source/reply sequence:** two clients with separate bound ports send; server
  receives both with distinct sources and replies to each from the same bound `P`; both
  clients receive replies from `P` (`out_udp_ops.txt`).
- **IPv6:** concrete `::1` bound server receives from `::1` client with source `::1:port`,
  replies from `::1:P`, getsockname/getpeername 28-byte records with flow/scope zero;
  v6only forced 1 after bind. Linux dual-stack wildcard `::` with v6only=0 receives a v4
  client as mapped source `::ffff:127.0.0.1` (Dinoe rejects wildcard/mapped binds).
- **`shutdown`/errors:** `shutdown(SHUT_RD/WR/RDWR)` on unconnected bound UDP returns
  `ENOTCONN` and mutates poll bits on Linux (`SHUT_RD` produced `POLLIN|POLLOUT|POLLRDHUP`
  8197; `SHUT_WR` stayed `POLLOUT`; `SHUT_RDWR` 8213). Dinoe M3h2b already makes failed
  shutdown side-effect-free; preserve that documented deviation. Connected bound UDP
  shutdown behaves like existing connected UDP.
- **Close/rebind:** closing a bound UDP socket releases the host port immediately; a new
  bind without reuse to the same endpoint succeeds (`out_udp_ops.txt` last section).
- **Options after bind:** `SO_REUSEADDR`, `SO_BROADCAST`, `SO_KEEPALIVE`, `SO_REUSEPORT`,
  `SO_RCVTIMEO`, `SO_SNDTIMEO` set/get succeed on Linux after bind (except
  `IPV6_V6ONLY` -> `EINVAL` once bound); Dinoe's stored-option model can retain existing
  behavior (SO_REUSEPORT unsupported `ENOPROTOOPT`, no live reuse).

### 2.5 Host runtime probes (Bun 1.3.14, macOS arm64)

`out_bun_udp_bind2.txt` (raw `node:dgram`; platform note: macOS dev host, CI runs Ubuntu
Bun; transport code must not rely on platform-specific reuse details):

- `createSocket("udp4")` before bind: `address()` throws
  `ERR_SOCKET_DGRAM_NOT_RUNNING`; bind exact `127.0.0.1:P` returns
  `{address:"127.0.0.1",family:"IPv4",port:P}`; wildcard/port 0 and concrete/port 0 bind
  succeed and report assigned port.
- Nonlocal `192.0.2.1` bind error code `EADDRNOTAVAIL`; second default bind same port
  error code `EADDRINUSE`.
- Reuse matrix on Bun: both sockets created with `reuseAddr:true` both bind the same
  port; default + reuse or reuse + default fails `EADDRINUSE`; default + default fails.
  `exclusive:true` did **not** change Bun's behavior (both `reuseAddr:true, exclusive`
  binds succeeded; default+exclusive second failed). Bun/libuv therefore must be treated
  like Linux for reuse: **Dinoe's `UdpTransport` must keep `reuseAddr:false` and never
  expose/share a guest port**; kernel + transport duplicate endpoint checks are still
  required because an external host process with reuse could coexist on some platforms.
- v6: `createSocket({type:"udp6", ipv6Only:true|false})` bound `::1` both succeed and
  report `family:"IPv6"`; `ipv6Only:true` v6 socket sends/receives `::1`; v4 send to the
  v6-only port returns normally at send (UDP no error) and is not delivered to the v6
  socket. A v4 client send from `127.0.0.1` to the dual v6 wildcard socket is delivered
  with a mapped source (raw Bun probe).
- Bound server `message` rinfo includes source `{port,address,family}`; `socket.send`
  back from the bound socket uses the bound local port; close then rebind same port works.
- `bind` after `connect` (auto-bind) rejects synchronously/with
  `ERR_SOCKET_ALREADY_BOUND`; `disconnect` exists as a function but the callback-style
  probe timed out (not needed: Dinoe kernel owns UDP connect/disconnect; host transport
  sockets stay unconnected and bound).

## 3. Existing architecture and reuse/comparison with M3h2c

### 3.1 Kernel/network state today (`net_udp.rs`, `net.rs`, `net_server.rs`)

- UDP sockets use `NetSocket { kind: Datagram, state: NetState::Datagram, ... }` and track
  host state through `OpenRequest`/`local`/`peer`/queues/`recv_request`/`send_request`.
  `UdpOpen` is lazy on first `connect`/`sendto`/enqueue; `UdpOpen`
  completion gives a wildcard host local endpoint with assigned port (M3h2b behavior).
  `bind` currently rejects `SocketKind::Datagram` with `EOPNOTSUPP` in `net_sys_bind`.
- One standing `UdpRecv` per open host-attached socket; `UdpSend` serializes one datagram
  at a time from a 32-datagram/64 KiB kernel queue; host payload limit 65507/65527;
  validation in `net_udp_validate_socket`/`net_udp_validate_request`; snapshot
  `is_snapshotable()` accepts only unconnected sockets with no local/peer/host state.
- `UdpRecv` completion filtering currently requires `peer.is_none_or(peer == source)` and
  `network_policy.allows(source, Udp)` (M3h2b exact-source policy for clients/replies).
  Queued received datagrams are validated with the same `allows(source, Udp)` rule.
  `sendto`/`connect` destinations require outbound `allows(destination, Udp)`.
- `NetworkPolicy`: `NetworkRule { endpoint, protocol, direction }`, exact canonical
  literal endpoints, combined max 64, `allow_tcp_inbound`/`allows_tcp_inbound`;
  `NetworkPolicy::validate()` currently rejects **any** inbound rule whose protocol is
  not TCP (`"inbound network policy rule must use TCP"`). Inbound uses
  `validate_remote()` (concrete canonical unicast, nonzero port, no unspecified/
  multicast/broadcast/link-local).
- `net_sys_accept` already validates `accept4` flags before kind (`EINVAL` before
  `EOPNOTSUPP`), matching Linux; `net_sys_listen` returns `EOPNOTSUPP` for Datagram.
- Multiplexed socket-slot/request invariants from M3h2c: `total_net_socket_count()`
  includes pending accept children; `net_can_attach_host_socket()` gates host attachment;
  request budget reserves 3 slots per host-attached socket and counts pending accept
  children from arming time; `release_net_socket_ref` queues Close tombstones and rescans;
  `net_request_capacity_used`/`validate_network_state` are strict.
- Shared bind parser `net_server.rs::parse_bind_sockaddr` currently private to TCP;
  extract to a shared helper (and fix the len<16/family ordering noted in §2.2). Reuse
  `NetworkEndpoint::validate_remote`, `native_concrete_endpoint`, policy helpers,
  `AddrInUse`/`AddrNotAvail` mapping, `BlockReason`/wait/snapshot rules pattern.

### 3.2 Codec/host transports/CLI/WASM/TS today

- Request ops 1..=11 (`Connect`, `Send`, `Recv`, `ShutdownWrite`, `Close`, `UdpOpen`,
  `UdpSend`, `UdpRecv`, `UdpClose`, `TcpListen`, `TcpAccept`); completion tags 1..=20;
  strict little-endian codec with worst-case IPv6 `UdpSend` batch bound. Next free slots:
  **op 12** and **tags 21/22** for a new `UdpBind` request/completion if chosen.
- Native `UdpTransport` (`crates/dinoe-net/src/udp.rs`): `UdpOpen` creates a nonblocking
  `socket2` UDP socket bound wildcard ephemeral honoring `v6only`; `submit_send` checks
  policy/destination/payload; `attempt_recv` filters `source_family_ok && validate_remote
  && policy.allows(source, Udp)`; no persistent queue (one pending send/recv per socket,
  nonblocking retry loop); `HostTransport` routes by request kind and fails wrong
  protocols closed.
- TypeScript `UdpTransport` (`sdk/typescript/src/network.ts`): `node:dgram` socket per
  kernel id; `open()` binds wildcard ephemeral with `createSocket({type, ipv6Only})`; a
  persistent `message` listener feeds a bounded 64-datagram/256 KiB host queue;
  `#deliverMessage` filters source against `#allowed`; `send()` checks `#allowed` and
  maps v4 destinations on dual-stack; `close/dispose` reject pending operations; no
  arbitrary-source server receive and no explicit bind yet. Browser-safe codec/types in
  `network-types.ts` independently validate every field; `DatagramTransport` requires
  `open/send/recv/close` and optional `dispose` (adding optional `bind?` preserves
  custom client-only transports; pump already reports missing `networkTransport`/
  `datagramTransport` methods).
- CLI `dinoe run`: repeatable `--net-allow`, `--net-allow-udp`,
  `--net-allow-tcp-inbound`, `--net-connect-timeout-ms`; builds policy via
  `policy_from_allow_literals_with_inbound` (TCP-only inbound list) and runs
  `HostTransport`.
- WASM ABI 8: `dinoe_sandbox_add_net_allow` (TCP outbound),
  `dinoe_sandbox_add_net_allow_udp` (UDP outbound),
  `dinoe_sandbox_add_net_allow_tcp_inbound`; `NetAllowKind` phase/error-slot/UTF-8/NULL/
  combined-64 semantics; 0 imports, 72 exports, header docs updated. ABI 9 would add
  `dinoe_sandbox_add_net_allow_udp_inbound` (expected 73 exports; 0 imports; update
  `DINOE_WASM_ABI_VERSION`, docs, build/embed, tests; `WebAssembly.Module` count verified
  at completion).
- Core/snapshot v14: postcard-serialized `SnapshotEnvelope` containing whole kernel state;
  `validate_network_snapshotable` rejects pending requests, blocked network waiters and
  non-snapshotable sockets; `validate_machine` validates blocked waits per state; policy
  `validate()` part of restore/fork; empty `NetSocket` state (no local/peer/host
  attachments/queues) roundtrips; v13/earlier rejected. Snapshot v15 must update
  `SNAPSHOT_VERSION`, core validation for any new block reason/fields, and tests.
- **Reusable M3h2c patterns:** connection/policy conformance helpers; host transport
  endpoint capture/validation; API/CLI/WASM naming symmetry (`allow_*_inbound`,
  `--net-allow-*-inbound`, `network*InboundAllows`, `dinoe_sandbox_add_net_allow_*_inbound`);
  fixture harness/differential script style (`target/m3h2c-probe/*.py` and compare
  routine); review focus list (policy bypass, queue/refcount/cleanup, blocking/readiness,
  host lifecycle, snapshot/ABI/docs parity).

## 4. Design options and recommendation (pending approval)

### 4.1 Inbound bind endpoint model

- **Option A1 (recommended):** exact canonical concrete literal local endpoint only,
  policy-approved by `allow_udp_inbound`; wildcard/mapped/link-local/multicast/broadcast/
  port-0 -> `EACCES`; port is nonzero; no host-level reuse. Consistent with M3h2c
  capability model and snapshot determinism; Linux deviations documented.
- **Option A2:** allow wildcard/port-0 binds (needed by some real servers), with inbound
  rules matching wildcard local endpoints or ephemeral assignment. This weakens exact
  capability semantics, makes policy matching/snapshot/transport mapping much more
  complex, and would need a separate design; not recommended in this slice.
- **Option A3:** allow wildcard/port-0 only with a separate explicit rule form; deferred
  until a concrete need; not recommended now.

### 4.2 Source/reply authorization for bound server sockets

A bound UDP server must receive from arbitrary client sources; existing M3h2b source
policy (`allows(source, Udp)`) would drop arbitrary clients in kernel and host transport.
For sending replies:

- **Option B1 — strict outbound for replies:** inbound-bound sockets receive any valid
  remote source, but `sendto`/`connect` still require exact outbound UDP rules. Simple
  and maximally strict, but a normal request/response server cannot reply to an
  arbitrary client ephemeral source port unless the peer is statically allowlisted (or
  uses `connect` to an allowed peer). Provides limited UDP-server usefulness.
- **Option B2 — bounded learned-peer replies (recommended):** an inbound-bound socket may
  send only to remote endpoints from which it has accepted datagrams (plus normal
  outbound-policy destinations). Keep a deterministic bounded learned-peer set per socket
  (proposal: kernel keyed FIFO/LRU of 64 distinct canonical valid remote endpoints, updated
  when an accepted `UdpRecv` completion is processed; host transports mirror accepted
  source tracking with a capacity at least kernel capacity + host queue slack, e.g. 128,
  and reject sends not in outbound policy or their learned set). This preserves direction
  separation (inbound rule does not grant arbitrary outbound sends), supports normal
  UDP servers, is bounded/deterministic, and snapshot rejects live bound sockets so no
  learned set serialization is needed. Validation must check set bounds/canonical
  endpoints/family; host double-check remains independent.
- **Option B3 — inbound rule grants send-anywhere from bound socket:** simplest reply
  behavior but an inbound rule would become an outbound exfiltration capability; conflicts
  with the explicit no-cross-authorization rule. Reject.

Recommendation: **B2** (with kernel/host mirrors; if the reviewer/user prefers minimal
slice, B1 can be a fallback but should be explicitly documented as limiting reply
servers).

### 4.3 Host bind protocol and timing

- **Option C1 — blocking `UdpBind` request (recommended):** new request op 12
  `UdpBind { request_id, socket_id, endpoint }` (endpoint = concrete local IP:PORT;
  family implicit/encoded as usual) and completions tag 21 `UdpBindDone` (`u8 0`) / tag
  22 `UdpBindError` (code+reserved). Kernel `bind`:
  1. validate fresh unconnected UDP state, parse sockaddr via shared parser (with
     ordering fix), require policy `allow_udp_inbound`, check live guest UDP endpoint
     conflict (`EADDRINUSE`) and socket/request capacity (`net_can_attach_host_socket`,
     total socket count); reserve endpoint + state `BindPending` (new `BlockReason::NetBind`
     or equivalent), emit `UdpBind`, set host attachment, block caller (even O_NONBLOCK;
     Linux bind is synchronous roundtrip). EINTR leaves pending state coherent like
     ListenPending.
  2. host creates/binds exact endpoint asynchronously (native may bind synchronously in
     submit; TS dgram bind is async) and completes; kernel validates completion
     (request/socket match, local == requested canonical concrete endpoint, v6only true),
     on Ok clears pending -> bound (`local` set, host_attached true, inbound flag true);
     on Err maps `NetError` to errno (`AddrInUse` -> `EADDRINUSE`, `AddrNotAvail` ->
     `EADDRNOTAVAIL`, `Denied` -> `EACCES`, `Other` -> `EIO`) and returns unbound fresh
     state (retry bind allowed). Close while pending cancels request and queues
     `UdpClose`/ephemeral cleanup so a late host bind cannot leak; stats/slot budget
     count pending attachments from emission time (lease reuse M3h2c request-capacity
     management, including counting pending host attachments).
  3. After bind success, `UdpOpen` is never needed; `connect`/`sendto`/`recvfrom` use the
     existing host socket/requests; `UdpClose` closes it on last ref. `udp_bind_request`
     + `inbound_bound` fields (or equivalent) are validated/snapshot-rejected.
- **Option C2 — lazy host bind on first I/O:** kernel reserves endpoint at `bind` and
  host bind happens at first `recvfrom`/`sendto`. Rejected: Linux `bind` reports host
  `EADDRINUSE`/`EADDRNOTAVAIL` synchronously, so lazy bind would change server startup
  semantics and require new async error paths; M3h2c chose a blocking host roundtrip at
  the only setup syscall (`listen`) for the same reason.
- **Option C3 — extend `UdpOpen` with optional endpoint/flags:** would reuse existing
  open machinery but couples client auto-open wire/completion semantics (M3h2a/M3h2b
  regression risk, tests, host APIs) and confuses wildcard client open with explicit
  server bind. Separate `UdpBind` is cleaner, additive op/tag, and reuses socket/budget/close
  infrastructure. Reject.

### 4.4 Proposed kernel/core/host/API shape (for approval)

- **Kernel policy:** add `NetworkPolicy::allow_udp_inbound(ip, port)` and
  `allows_udp_inbound(endpoint)`; allow inbound rules with protocol UDP in
  `NetworkPolicy::validate`; inbound TCP/UDP/outbound TCP/UDP all share the 64-rule set;
  `allows()` remains outbound-only; no cross-authorization; canonicalization of mapped
  IPv6 input to IPv4 as existing helpers.
- **Kernel UDP model:** extract shared bind sockaddr parser (fix ordering); add UDP bind
  path in `net_server::net_sys_bind`/`net_udp.rs`; add bind-pending field/state,
  `inbound_bound` marker, conflict check among UDP endpoints only (TCP/UDP independent),
  host bind request op 12/tags 21/22, `BlockReason::NetBind`, completion validation,
  close/refcount cleanup, validation of `udp_bind_request`/inbound local/remote learned
  peers, poll/getsockname/getpeername/connect/disconnect/shutdown/options behavior per
  probes/deviations; UDP `listen`/`accept4` remain `EOPNOTSUPP` (accept4 flags
  `EINVAL` precedence preserved); `SO_REUSEADDR` stored only, never host-shared;
  `SO_REUSEPORT` unsupported; new `NetSocket` fields in postcard snapshot (v15).
- **Source/reply rules (B2):** inbound-bound socket receive accepts any canonical
  valid remote source of the family (still peer-filtered when connected); auto-open
  client sockets retain M3h2b `allows(source, Udp)` exact source rule; sends from
  inbound-bound socket allowed if destination passes outbound `allows` OR is in bounded
  learned-peer set; kernel validation checks queued datagrams/sources/learned set and host
  transports mirror (native/TS). If B1 chosen, omit learned set and document replies
  require outbound rules.
- **Snapshot/fork/control plane:** `SNAPSHOT_VERSION=15`; reject all live bind-pending/
  bound/learned/queued/request states and v14/earlier; unconnected TCP/UDP sockets and
  full policy (all 4 direction/protocol combinations) roundtrip/fork byte-identically;
  crafted dirty v15 rejected; guest fork(2) shares bound descriptor/learned state;
  named-store/MCP stay network-free/default-deny.
- **Native/TS/CLI/WASM:** new `NetworkRequest::UdpBind`/`NetworkCompletion::UdpBind`;
  native `UdpTransport` bind/create path, policy `allows_udp_inbound` double-check,
  `set_only_v6(true)` for v6, no reuseaddr, learned-peer mirror, HostTransport routing,
  wrong-protocol fail-closed; TS request/completion types/op 12/tags 21/22, optional
  `DatagramTransport.bind?(request): Promise<void>` (missing method -> clear
  `DinoeError` naming `datagramTransport.bind`), built-in `UdpTransport` bind with
  `allowedInbound` option (UDP-specific; `reuseAddr:false`; exact address/port verify;
  IPv6 `ipv6Only:true`; pending-bind cancellation/close/dispose; source/reply/learned
  handling; bounded queue preserved), index pump routing, `udp_bind_ok`/`udp_bind_error`;
  CLI `--net-allow-udp-inbound` (combined max 64) and policy helper extension; WASM ABI 9
  `dinoe_sandbox_add_net_allow_udp_inbound` + docs/tests (expected 73 exports, 0 imports,
  measured at completion); factory helpers reusable across open/bind.
- **Versions (planned):** workspace/SDK **0.17.0**, snapshot **v15**, WASM ABI **9**,
  128 syscalls unchanged, `DINOEFS` v3/manifest 2 unchanged.

### 4.5 Candidate deviations and limits to document in spec §24

- **Concrete literal binds only:** Dinoe denies wildcard/mapped/link-local/multicast/
  broadcast/port-0 UDP binds `EACCES`; Linux accepts wildcard/broadcast/multicast/mapped
  (v6only=0) and port 0 assigns ephemeral. Dinoe requires an explicit inbound rule for
  each exact local endpoint; no auto-wildcard/ambient exposure.
- **Host bind timing:** Dinoe `bind` blocks for host `UdpBind` so host
  `EADDRINUSE`/`EADDRNOTAVAIL` surface synchronously (kernel conflict is synchronous
  before host request; EINTR coherent pending state). Host queue/kernel queue bounds are
  Dinoe deterministic bounds (32 datagrams/64 KiB kernel; TS host persistent queue
  64/256 KiB as in M3h2b; native nonblocking retry), not Linux socket buffer sizes.
- **No live sharing:** Dinoe rejects two live guest UDP endpoints `EADDRINUSE` even when
  both sockets set `SO_REUSEADDR`; host binds never pass `SO_REUSEADDR` (UDP reuse would
  allow cross-sandbox/host sharing). `SO_REUSEPORT` unsupported (`ENOPROTOOPT`). Linux
  reuse-address sharing/delivery order is a documented deviation.
- **Source/reply policy:** Dinoe enforces deterministic inbound/outbound rules and
  learned-peer reply bounds (if B2); Linux accepts any source/replies freely on an
  unconnected bound socket. If B1, replies require explicit outbound rules.
- **Disconnect/shutdown/poll quirks:** `connect(AF_UNSPEC)` on a bound socket preserves
  the bound local endpoint/port in Dinoe (M3h2b deviation), whereas Linux clears the port
  to 0 while keeping the address and rebinds ephemeral on next send; Linux wildcard-bound
  connect narrows `getsockname` (moot for Dinoe since wildcard bind forbidden). Failed
  UDP shutdown remains side-effect-free in Dinoe (Linux mutates poll bits).
- **No listen/accept for UDP:** stays `EOPNOTSUPP` (Linux probes); `accept4` invalid
  flags `EINVAL` precedence retained.
- **Snapshot/fork:** live bound/bind-pending/learned state cannot be snapshotted/
  host-forked; only unconnected sockets + full policy roundtrip v15; guest `fork(2)`
  shares descriptors/learned set; named-store/MCP remain network-free.

## 5. Verification plan (after design approval)

- **Task order (mirroring M3h2c plan):** (1) policy direction/rule + `allow_udp_inbound`
  + `UdpBind` request/completion/codec + shared bind parser fix tests; (2) kernel UDP
  bind state machine (bind pending/synchronous host completion, policy/conflict,
  connect/send/recv/source/reply/learned peers, poll/options/errors, close/cleanup,
  validation, request budget); (3) snapshot v15 + core rejection/fork/blocked NetBind
  validation + crafted-v15 tests; (4) native `UdpTransport`/`HostTransport`/CLI flag/tests
  including real loopback `udpserver.elf` over native transport; (5) WASM ABI 9 export +
  TS codec/types/pump/`DatagramTransport.bind?`/`UdpTransport` bind/inbound/learned
  peers + missing-method tests + real loopback fixture tests; (6) guest fixtures
  (`udpserver.elf`, `udpserver6.elf`, `udpserverdeny.elf`, plus any reply/queue helper),
  Rust/CLI/TS tests, Linux Alpine root+uid65534 byte-identical differential; (7) version
  0.17.0 docs/spec §24/plan finalization, release WASM/CLI rebuild, full gates, two fresh
  independent read-only reviews with fixes/regression tests, push/CI.
- **Regression tests for requirements:** UDP bind sockaddr matrix incl. page-fault full
  copy and family/len ordering (including existing M3h2c TCP parser edge fix); wildcard/
  mapped/broadcast/multicast/port-0 policy `EACCES` without host request; guest conflict
  `EADDRINUSE` regardless of reuseaddr; host `UdpBind` error EADDRINUSE/EADDRNOTAVAIL and
  retry; IPv6 v6only forcing/EINVAL; bind after connect/bind/idempotence; TCP/UDP port
  coexistence; arbitrary-source receive and reply policy (B2 learned bounds or B1 strict);
  connected peer filtering/sendto override/disconnect policy; recvfrom addr/cap/EFAULT;
  queue/payload/timeout/poll/epoll/shutdown/close/dup/fork; snapshot v15 rejection/roundtrip/
  crafted dirty/v14 rejection; request budget and pending-bind close cancellation;
  wrong-protocol/missing transport method fail-closed; ABI count/imports/phase/UTF-8/NULL/
  error-slot parity; CLI/WASM/TS policy combination 64.
- **Differential fixtures:** `udpserver.elf <port>` (IPv4 comprehensive bind/names/
  conflicts/options/default and explicit policy/recvfrom/sendto arbitrary sources/replies/
  connect/disconnect expectations adjusted for Dinoe deviations/poll/epoll/timeout/close/
  rebind), `udpserver6.elf <port>` (`::1`, v6only force, IPv6 sources/replies, v4 refusal),
  `udpserverdeny.elf` (no inbound rule -> bind EACCES no host request; TCP-only inbound
  rule does not authorize UDP bind; outbound-only rule does not; listen/accept still
  EOPNOTSUPP; exit outputs fixed `key=1` lines); output only port-independent booleans so
  release CLI 0.17.0, native `UdpTransport`/`HostTransport`, WASM/Bun
  `UdpTransport` + `allowedInbound`, and Alpine 3.22.4 root+uid65534 are byte-identical.
  Avoid asserting Linux-vs-Dinoe divergent details in the shared fixture (wildcard/port0/
  reuse sharing/disconnect port reset/host error timing where diverged).
- **Final gates:** `cargo fmt --all -- --check`; workspace + wasm clippy `-D warnings`;
  `cargo test --workspace`; `bun run typecheck` + `bun test`; release CLI/WASM rebuild &
  measured exports/bytes/hash/ABI; `git status` clean; two fresh independent read-only
  reviewers; record counts/measurements/hashes; push main + CI green.

## 6. Open decisions for approval (before spec §24 + plan)

1. **Inbound endpoint scope:** confirm A1 (exact canonical concrete literal local
   endpoints only, no wildcard/port0/mapped, no live reuse) vs adding wildcard/port0.
   Recommendation: A1.
2. **Reply/source policy:** confirm B2 (bounded learned-peer replies) vs B1 (strict
   outbound rules for replies). Recommendation: B2 with kernel 64/host >=128 learned sets
   and deterministic update/validation rules.
3. **Host bind timing/protocol:** confirm C1 (blocking `UdpBind` op 12/tags 21/22 with
   `BlockReason::NetBind`, synchronous host errno, pending reservation/cleanup) vs lazy or
   extended `UdpOpen`. Recommendation: C1.
4. **Disconnect behavior for bound sockets:** confirm preserving M3h2b deviation (keep
   local endpoint/port on `connect(AF_UNSPEC)`) and document Linux's port-reset/wildcard
   narrowing; or model Linux reset/rebind. Recommendation: preserve M3h2b deviation.
5. **API naming (consistency with M3h2c):** propose `allow_udp_inbound`,
   `--net-allow-udp-inbound`, `networkUdpInboundAllows`, `UdpTransportOptions.allowedInbound`,
   `DatagramTransport.bind?`, `dinoe_sandbox_add_net_allow_udp_inbound`, ABI 9/73 exports,
   snapshot v15/0.17.0. Confirm or adjust.

Also record the discovered **M3h2c TCP bind parser ordering edge** (AF_INET socket +
wrong-family sockaddr with declared len 2..15: Linux `EINVAL`, current parser
`EAFNOSUPPORT`) to fix while extracting the shared bind parser in the M3h2d plan.

## 7. Implementation verification and review record (0.17.0)

### 7.1 Final gates and measurements

Final gates ran on the verified working tree after the final review-fix kernel changes and
release rebuild (macOS arm64 workspace; Docker arm64 Alpine 3.22.4
`python:3.11-alpine3.22` with `--security-opt apparmor=unconfined`):

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` | clean |
| `cargo test --workspace` | **518 passed**, 0 failed, 0 ignored across 66 test binaries/doc-test suites |
| `bun run typecheck` | clean |
| `bun test` (Bun 1.3.14) | **92 passed**, 0 failed across 4 files (50 network, 24 SDK engine, 11 control, 7 registry) |
| Release WASM (`wasm32-unknown-unknown`, 0.17.0) | **1,567,328 bytes**, sha256 `11eb98781661a3e528143bcbf380ec164e38716d9e24a04d29d13b935d439ec6`, **0 imports**, **73 exports** (70 functions + memory + `__data_end`/`__heap_base`), ABI **9** |
| Release CLI | `dinoe 0.17.0`, 128 syscalls, snapshot v15, `DINOEFS` v3/manifest 2 |
| Fixture reproducibility | `guest/build.sh` rebuilt all committed ELFs (including `udpserver*.elf`) without diffs |
| Working tree | clean before push; review-fix commit and docs/CI-record commits verified separately |

Test-count breakdown: kernel 222 (48 unit, 11 credential, 25 kernel contract, 13 TCP client,
14 TCP server, 9 UDP client, 13 UDP server, 12 proc/device, 18 process, 5 shared-mapping,
17 socket, 13 thread/event/epoll, 24 timer); core 97 (33 unit, 18 core contract, 7
credential/exec/snapshot, 8 fsimage, 6 proc/device, 6 process, 2 shared, 2 socket fixture,
2 structural image, 6 thread/event, 7 timer); CLI 46 (1 unit, 15 CLI, 7 control, 19
network, 2 OCI layout, 2 registry); `dinoe-net` 41 (3 unit, 3 net fixture, 6 pump/mock,
4 TCP server fixture, 12 TCP transport, 5 UDP fixture, 8 UDP transport); ABI 5, memory 12,
ELF 12, CPU 28, control 11, MCP 11, OCI 28, WASM 5.

### 7.2 Linux/Alpine differential

Positive fixtures run with argv `<port>`; source output is port-independent booleans:

| Fixture | Runs compared | Output bytes | SHA-256 |
|---|---|---|---|
| `udpserver.elf` | Linux Alpine root, Linux Alpine uid 65534, native `UdpTransport`, native `HostTransport`, release CLI 0.17.0, WASM ABI 9 + Bun `UdpTransport` | 121 | `8a518c47430ecc447d17c05e442a124deb3d04b7dc67a1fc39715bb1252c2ae9` |
| `udpserver6.elf` | same six runs | 72 | `ee62790bf3f31fb81949031e92a6eb7e605d27a61c700d5fb11d29d283d4f405` |

All six outputs are byte-identical per fixture. Line sets:

- `udpserver.elf`: `socket`, `malformed`, `bind`, `conflict`, `source`, `reply`, `zero`,
  `meta`, `poll`, `epoll`, `timeout`, `connect`, `rebind`, `done` (all `=1`).
- `udpserver6.elf`: `malformed`, `socket`, `bind`, `conflict`, `source`, `reply`, `rebind`,
  `done` (all `=1`).
- `udpserverdeny.elf`: `deny=1\ndone=1\n` (14 bytes, sha256
  `ca5ef4ab5e9392273ce425a8af42d7a74d080fc925611fc2d62a66b6204b6723`) under no policy,
  outbound TCP, outbound UDP, TCP inbound, and WASM default/TCP-inbound/outbound-UDP
  policies; zero host requests.
- `udpserverwait.elf`: two-round mock datagram pump verifies `udp_bind`, `udp_recv`,
  `udp_send` and close in Rust and Bun; missing `datagramTransport.bind`/transport errors
  reject clearly.
- `udpserverfork.elf`: core fixture verifies guest fork shares the bound UDP descriptor and
  learned peers (child/parent replies to a learned source).

### 7.3 Independent read-only reviews and fixes

Two fresh independent read-only reviewers ran against base `824891b` plus the Task 7
working tree (kernel/policy/snapshot; native/TS/WASM/CLI/fixtures/docs), then confirmed
fixes in read-only follow-ups. All 14 concrete findings (1 high, 2 medium, 11 low) were
fixed with regression tests; no unresolved findings remain.

| ID | Severity | Finding | Fix / regression |
|---|---|---|---|
| K1 | High | Bind accepted a socket with pending `udp_error`, creating invalid bind-pending state and rejecting UdpBind completion forever | Freshness rejects `udp_error` and all retained queue/request/cleanup state; `udp_bind_rejects_pending_open_error_and_allows_after_consume` |
| K2 | Medium | Stale `udp_bind_error` survived non-bind UdpOpen, corrupting request/state validation and stale bind errno | `net_udp_ensure_open` clears stale bind error only after budget gate; `udp_bind_error_is_consumed_when_non_bind_operation_opens_socket`, `udp_stale_bind_error_survives_budget_failure` |
| K3 | Low | Learned-peer FIFO eviction invalidated queued/in-flight sends to evicted learned-only peer | Evict oldest learned peer not referenced by send queue; `udp_bound_learned_peer_eviction_preserves_pending_send_destination` |
| K4 | Low | Second `bind` while pending blocked and could return success instead of `EINVAL` | Non-retry pending bind returns `EINVAL`; `udp_bind_pending_rejects_second_bind_without_duplicate_request` |
| K5 | Low | Connect cleared learned peers while queued replies targeted learned-only peers, invalidating state | Added `queued_learned_peers` retention subset; connect prunes stale peers, retains queued send destinations, completion prunes; new learned-only `sendto` while connected denied; `udp_bound_connect_retains_only_queued_learned_destinations_until_send_completion` |
| K6 | Low | `net_udp_ensure_open` consumed stale bind error before `ENOBUFS` budget check | Capacity check precedes clearing; `udp_stale_bind_error_survives_budget_failure` |
| H1 | Medium | TS learned queue-overflow dropped sources before dropping them, evicting peers kernel still authorized and denying replies | Learn only on pending delivery or queue admission; `UdpTransport bind does not learn sources dropped at the queue bound` |
| H2 | Low | Host transports learned non-peer connected sources, potentially evicting kernel-authorized learned peers | Kernel connect prunes learned/denies new learned-only connected sends; host cap (128) >= kernel (64) + host queue (64) maintained; kernel connect regressions |
| H3 | Low | Wrong-protocol `Close`/`UdpClose` acknowledged without releasing live host socket/listener | Both transports release matching host state before ack; `udp_transport_denied_oversized_malformed_close_and_wrong_protocol`, `tcp_transport_wrong_protocol_close_releases_live_socket_and_listener` |
| H4 | Low | WASM doc claimed mapped IPv6 inbound policy literals rejected while implementation canonicalizes | Corrected export docs; mapped `::ffff:127.0.0.1` canonicalization assertion in ABI 9 test |
| H5 | Low | IPv4 UDP test probes could silently return early and pass | 127.0.0.1 probes now `expect`/panic in fixture/transport/CLI tests; only IPv6 `::1` remains optional |
| H6 | Low | No native host learned-peer 128/FIFO regression test | `udp_transport_bind_learns_128_peers_fifo_without_reorder_on_duplicate` |
| H7 | Low | README/SDK/spec/version/WASM evidence stale | Final docs sweep to 0.17.0 / snapshot v15 / ABI 9 / 73 exports / final measurements |
| H8 | Low | `connect(AF_UNSPEC)` before queued-send completion left connect-retained learned peer unpruned | `queued_learned_peers` pruning independent of current peer; legitimate relearn clears retention; `udp_bound_disconnect_before_queued_send_completion_prunes_retained_peer` + corrupt-state validation |

### 7.4 CI

GitHub Actions run `51689210624` for push of review-fix commit
`196fe79d08faf68ea17a052c84d8693c035d10d0` completed success at
`2026-12-24T23:54:15Z` (2026-12-25 06:54:15 +07:00):
https://github.com/mavec-ai/dinoe/actions/runs/51689210624 (`rust-and-sdk`: checkout,
pinned Rust toolchain, fmt, native+wasm clippy, workspace tests, release WASM/CLI builds,
CLI smoke, Bun setup/install, WASM embed, typecheck, and SDK tests all green; job
`rust-and-sdk` started `2026-12-24T23:50:43Z`). This docs-only follow-up commit records
that run and is pushed to `main`; its CI run is verified green before final delivery.
