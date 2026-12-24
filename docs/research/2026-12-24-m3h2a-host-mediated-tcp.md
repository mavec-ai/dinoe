# M3h2a research: host-mediated TCP client, policy and transport pump

**Date:** 2026-12-24
**Scope:** first networking slice of roadmap M3 after M3h1: guest-visible `AF_INET`/`AF_INET6`
`SOCK_STREAM` TCP client sockets with an explicit default-deny policy, a deterministic bounded
kernel state machine, cooperative host transport pumping (no WASM imports), WASM ABI 6 and
TypeScript SDK transport, snapshot v12 validation, and real Linux arm64 differential
verification. **No kernel or WASM host socket/path/process calls.**
**Environment:** Linux 6.8 arm64 containers (`python:3.11-slim` and
`python:3.11-alpine3.22` = Alpine 3.22.4, Docker Desktop arm64) + host macOS arm64
workspace (Bun 1.3.14). Probe scripts and raw
outputs are kept under git-ignored `target/m3h-probe/` (`netlib.py`, `net_abi.c`,
`probe_net_ctl.py`, `probe_net_states.py`, `probe_net_flags.py`, `probe_net_misc.py`,
`probe_net_unconn.py`, `probe_net_fixture_dbg.py`, `probe_net_fixture_block.py`,
`run_net_fixture.py`, `host_net_harness.py`, and matching `out_net_*.txt`).

## 1. Goal and non-goals

Deliver the M3h2a slice agreed after M3h1:

- `socket(AF_INET|AF_INET6, SOCK_STREAM, 0|IPPROTO_TCP)` TCP client endpoints in the
  deterministic kernel (`crates/dinoe-kernel/src/net.rs`), with `connect`, `getsockname`,
  `getpeername`, `sendto`/`recvfrom`, generic `read`/`write`/`readv`/`writev`, `shutdown`,
  `setsockopt`/`getsockopt`, `fcntl O_NONBLOCK`/`CLOEXEC`, `dup`/`fork(2)`, `fstat`,
  `/proc/<pid>/fd`, `ppoll`/`epoll` readiness, blocking/wakeup/EINTR/SIGPIPE integration.
- Explicit default-deny **NetworkPolicy**: exact canonical literal IPv4/IPv6 + port + TCP
  rules (max 64); no hostnames/DNS, wildcard, CIDR, proxy or environment network inputs;
  loopback/private/link-local/metadata reachable only if explicitly listed. Policy is
  enforced in the kernel before any host request and independently re-checked by the native
  transport; denial is `EACCES` and creates no host request.
- A host-side `NetworkTransport` seam over requests/completions with bounded kernel
  buffers, one outstanding Connect/Send/Recv/ShutdownWrite per socket, deterministic ids,
  nonblocking native `TcpTransport` (socket2), CLI allowlist flags, WASM ABI 6 pump exports
  and a promise-based TypeScript `NetworkTransport` + Node/Bun `TcpTransport`; **WASM remains
  import-free** and **MCP remains network/path-free**.
- Explicit connect timeout in native/CLI/SDK transports and guest `SO_RCVTIMEO`/`SO_SNDTIMEO`
  as deterministic virtual deadlines for blocking send/recv.
- Snapshot v12 serializes policy/options/network tables/requests and **rejects live network
  state** on snapshot, restore and host `Sandbox::fork`; unconnected network sockets with
  options roundtrip; guest `fork(2)` keeps sharing descriptors.
- Differential verification of the same freestanding fixture (`guest/programs/net.c`) under
  Dinoe native/CLI/WASM and real Linux 6.8 arm64/Alpine, including root and uid 65534.

Non-goals for M3h2a (documented in spec §21 and README): TCP server (`bind`/`listen`/
`accept` return `EOPNOTSUPP`), UDP/dgram, raw/ICMP/multicast, `sendmsg`/`recvmsg`/ancillary
data, DNS/hostnames, proxy/env network configuration, keepalive probing, `SO_LINGER`,
`TCP_INFO`/`TCP_MAXSEG`/keepalive tuning, live migration/snapshot of established TCP
connections, network policy persistence in named-sandbox manifests/MCP, and host-network
access from browser WASM hosts. `socketpair(AF_INET*)` returns `EOPNOTSUPP` (probed Linux).

## 2. Verified Linux AArch64 facts (probes)

### 2.1 ABI constants and structures (`net_abi.c`, `probe_net_ctl.py`)

AArch64 asm-generic numbers already in M3h1: `socket=198`, `socketpair=199`, `bind=200`,
`listen=201`, `accept=202`, `connect=203`, `getsockname=204`, `getpeername=205`,
`sendto=206`, `recvfrom=207`, `setsockopt=208`, `getsockopt=209`, `shutdown=210`,
`accept4=242` (128 total syscalls unchanged; AArch64 has no separate `send`/`recv`).
`AF_UNSPEC=0`, `AF_INET=2`, `AF_INET6=10`; `IPPROTO_IP=0`, `IPPROTO_TCP=6`,
`IPPROTO_IPV6=41`; `SOL_SOCKET=1`; `SO_REUSEADDR=2`, `SO_TYPE=3`, `SO_ERROR=4`,
`SO_SNDBUF=7`, `SO_RCVBUF=8`, `SO_KEEPALIVE=9`, `SO_REUSEPORT=15`, `SO_RCVLOWAT=18`,
`SO_SNDLOWAT=19`, `SO_RCVTIMEO=20`, `SO_SNDTIMEO=21`, `SO_ACCEPTCONN=30`,
`SO_PROTOCOL=38`, `SO_DOMAIN=39`; `TCP_NODELAY=1`, `TCP_MAXSEG=2`, `TCP_KEEPIDLE=4`,
`TCP_KEEPINTVL=5`, `TCP_KEEPCNT=6`, `TCP_INFO=11`, `IPV6_V6ONLY=26`.
`struct sockaddr_in` is 16 bytes (`family`2/`port`2/`addr`4/`zero`8); `sockaddr_in6` is 28
bytes (`family`2/`port`2/`flowinfo`4/`addr`16/`scope_id`4). `struct timeval` is 16 bytes;
`pollfd` is 8 bytes. New errnos pinned: `EDOM=33`, `ENETUNREACH=101`, `ECONNABORTED=103`,
`EHOSTUNREACH=113` (plus existing `EACCES=13`, `EADDRNOTAVAIL=99`, `ETIMEDOUT=110`,
`ECONNREFUSED=111`, etc.).

### 2.2 Creation, address parsing, names (`probe_net_ctl.py`, `probe_net_states.py`, `probe_net_unconn.py`)

- `socket(AF_INET|AF_INET6, SOCK_STREAM, 0)` and protocol 6 succeed; protocol 17 fails
  `EPROTONOSUPPORT`; `SOCK_SEQPACKET` fails `ESOCKTNOSUPPORT`; `SOCK_RAW` fails
  `EPROTONOSUPPORT` with protocol 0 on Linux. Dinoe deviation: all non-`SOCK_STREAM`
  AF_INET/AF_INET6 types (`SOCK_DGRAM`/`SOCK_SEQPACKET`/`SOCK_RAW`) are rejected early with
  `ESOCKTNOSUPPORT` (type before protocol). `socketpair(AF_INET/AF_INET6, ...)` fails
  `EOPNOTSUPP`.
  `SO_DOMAIN` is 2/10, `SO_TYPE=1`, `SO_PROTOCOL=6`, `SO_ERROR=0`, `SO_ACCEPTCONN=0`.
  UDP `SOCK_DGRAM` exists on Linux but is deferred to M3h2b in Dinoe
  (`ESOCKTNOSUPPORT`).
- Unconnected `getsockname` writes family-only unspecified address (IPv4 0.0.0.0:0 16 bytes,
  IPv6 `::`:0 28 bytes) and updates outlen; `getpeername` is `ENOTCONN`. NULL `addrlen` is
  `EFAULT`; `addrlen` capacity 0 with non-NULL addr succeeds/reports full length; non-NULL
  addr with capacity>0 writes prefix; NULL addr with cap>0 is `EFAULT`.
- `connect` input length: IPv4 requires ≥16 bytes, IPv6 requires ≥24 bytes (`sin6_addr`
  through scope optional); bytes beyond 16/28 are ignored; length below minimum is `EINVAL`.
  Family mismatch (`AF_INET6`/invalid on an IPv4 socket) is `EAFNOSUPPORT`; NULL addr is
  `EFAULT`. Linux accepts/ignores nonzero IPv6 flowinfo and scope for non-link-local
  loopback; link-local needs scope, absent scope `EINVAL`, no-route scope `ENETUNREACH`;
  multicast `ENETUNREACH`. `::ffff:a.b.c.d` connects to IPv4 on default `IPV6_V6ONLY=0`
  and getsockname/getpeername format it back as IPv4-mapped IPv6; setting
  `IPV6_V6ONLY=1` rejects mapped connect `ENETUNREACH`.
- IPv4 socket connection refused is `ECONNREFUSED` (blocking) or `EINPROGRESS` then
  `SO_ERROR=111` (nonblocking); broadcast/multicast fail `ENETUNREACH`. Linux 6.8
  `connect(0.0.0.0)` maps to loopback, an implementation-dependent behavior Dinoe rejects
  as a non-unicast destination.
- `recvfrom` on TCP does **not** return a source address: with non-NULL addr+len it writes
  length 0 and leaves storage untouched; with non-NULL addr and NULL len it returns
  `EFAULT`; with NULL addr it succeeds (length unchanged). Dinoe implements this exact
  behavior (`net_write_peer_name`), discovered by differential fixture probe.

### 2.3 Socket options (`probe_net_ctl.py`, `probe_net_misc.py`)

- Defaults: `SO_REUSEADDR=0`, `SO_KEEPALIVE=0`, `TCP_NODELAY=0`, `SO_SNDBUF=16384`
  (Linux doubles/clamps sets), `SO_RCVBUF=131072`, `SO_RCVTIMEO`/`SO_SNDTIMEO` zero 16-byte
  timeval; `IPPROTO_IPV6/IPV6_V6ONLY` on AF_INET6 defaults 0; on AF_INET getsockopt level 41
  is `EOPNOTSUPP` and setsockopt `ENOPROTOOPT`.
- Boolean options require optlen≥4 and read an int (extra bytes accepted, <4 `EINVAL`, NULL
  `EFAULT`); unknown option `ENOPROTOOPT`, unknown level `EOPNOTSUPP`; setsockopt/getsockopt
  level `SOL_SOCKET`/`IPPROTO_TCP`/`IPPROTO_IPV6` supported per spec. getsockopt copies
  `min(user_len, actual)` and reports that copied length, so a 0/1/2/3-byte buffer truncates.
- Timeouts require optlen≥16; `tv_usec` must be 0..999999 (`EDOM` otherwise); negative
  `tv_sec` stores zero; values round-trip at microsecond precision. Probes also confirmed
  `SO_KEEPALIVE`/`SO_REUSEADDR`/`SO_REUSEPORT` sets, but M3h2a supports only stored
  `SO_REUSEADDR`/`SO_KEEPALIVE` (no probing), `TCP_NODELAY` (passed to host), and
  `SO_RCVTIMEO`/`SO_SNDTIMEO`; `SO_SNDBUF`/`SO_RCVBUF` are fixed 65536 in Dinoe (Linux
  dynamic doubling not modeled; documented deviation).

### 2.4 Connect/data/error/readiness semantics (`probe_net_states.py`, `probe_net_flags.py`, `probe_net_misc.py`, `probe_net_unconn.py`)

- Blocking connect succeeds normally; blocking refused returns `ECONNREFUSED` and leaves
  `SO_ERROR=0`; nonblocking connect returns `EINPROGRESS`, marks poll ready with
  `POLLIN|POLLOUT|POLLERR|POLLHUP|POLLRDHUP` (0x201d) and `SO_ERROR=ECONNREFUSED` (cleared
  on read). On Linux loopback a second connect immediately after can return 0 if the
  handshake completed while the socket is still internally `SS_CONNECTING`; after
  observing connected it returns `EISCONN`. Dinoe chooses deterministic `EALREADY` while
  Connecting and `EISCONN` once Connected (documented race removal).
- Unconnected TCP: `send` returns `EPIPE` (+SIGPIPE without `MSG_NOSIGNAL`), `recv` returns
  `ENOTCONN`, `shutdown` returns `ENOTCONN`, fresh `poll` reports `POLLOUT|POLLHUP` (0x14).
  Calling failed `shutdown` can mutate Linux internal shutdown bits (subsequent poll/recv can
  report 0x2015/0), so the fixture validates recv before shutdown; Dinoe keeps failed
  shutdown side-effect-free.
- Send/recv: zero-length send on connected returns 0; `MSG_PEEK` leaves data; `MSG_WAITALL`
  waits for full requested amount and returns partial data on timeout/EOF; TCP `MSG_TRUNC`
  with a stream shows a Linux odd no-copy quirk; Dinoe treats stream `MSG_TRUNC` as an
  accepted copy (documented deviation). `SO_RCVTIMEO` expiry returns `EAGAIN` after the
  configured time. Send/recv on an unconnected/invalid stream match above.
- `shutdown(SHUT_WR)` makes subsequent send `EPIPE` (+SIGPIPE), keeps `POLLOUT` set, and
  peer sees EOF; recv remains possible. `SHUT_RD` makes local recv return EOF and poll
  `POLLIN|POLLOUT|POLLRDHUP` (0x2005). Full local shutdown or local write shutdown followed
  by peer close raises `POLLHUP` (0x2015); peer close alone reports 0x2005 (`IN|OUT|RDHUP`);
  RST reports 0x201d (`IN|OUT|ERR|HUP|RDHUP`), recv returns `ECONNRESET` once then EOF, and
  poll becomes 0x2015 after the error is consumed. Epoll maps the same POLL bits
  (`EPOLLIN/OUT/ERR/HUP/RDHUP`).
- Socket timeouts: `SO_RCVTIMEO`/`SO_SNDTIMEO` validated lengths/EDOM; `SO_SNDTIMEO` on a
  blocking connect with a full backlog expired as `EINPROGRESS` on Linux (not modeled as a
  guest connect timeout; host transport owns the explicit connect timeout).

### 2.5 Differential fixture discoveries

Running the freestanding fixture against Linux 6.8 found two subtle behaviors that are now
matched/covered:

1. TCP `recvfrom` source-address rules above.
2. Linux's failed `shutdown` side effect (ordering in fixture), and Linux's nonblocking
   read-after-write needs poll readiness before read; fixture uses poll + pong sequencing.

## 3. Architecture comparison

| Option | Determinism / snapshot | Host access & WASM | Complexity / security | Decision |
|---|---|---|---|---|
| Direct host sockets inside kernel | Non-deterministic host calls in engine; snapshot cannot represent sockets | Violates no-host-access; WASM needs socket imports | Simple code, unacceptable isolation | **Rejected** |
| Synchronous callback tarpit in core during syscall | Blocks run_steps on real network; timeouts use wall clock inside engine; snapshot/fork during in-flight I/O unsafe | WASM cannot synchronously call JS/network; callback API can hang engine | Coupling kernel/core to host I/O; reentrancy | **Rejected** |
| In-kernel userspace TCP/IP stack (gVisor netstack-like) | Deterministic only with synthetic packets; real host access needs TAP/raw sockets | Requires host packet plumbing/privileges; browser impossible; huge scope | Very high complexity before first usable client | **Deferred (not M3h2a)** |
| **Async virtual network endpoints + host request/completion pump** | Kernel owns all state/buffers/policy; deterministic given completion sequence; explicit NetworkWait and virtual deadlines; snapshot rejects live host state | Kernel never touches host; WASM stays import-free via explicit pump exports; native/JS transports reusable | Bounded state machine + clear seam; policy double-check; testable with mock and real transports | **Chosen** |

Transport/policy sub-decisions:

- **Policy lives in the kernel snapshot** (default deny exact literal IP/port/proto) and is
  independently enforced by transports. Kernel-only would let a buggy host connect; host-only
  would mean the engine without a host still emits forbidden requests. Shared canonicalization
  (`::ffff:` -> IPv4) prevents policy bypass; `EACCES` rejection happens before request
  creation. No DNS by design (no resolver input from guest/env).
- **Snapshot/fork rule:** serialize network tables/policy/options/counters, but reject
  snapshot/fork when any pending request or non-Unconnected socket exists. Attempting to
  serialize real TCP windows/sequence state or silently dropping connections would be
  unsafe/deceptive. Unconnected sockets with options remain snapshotable; guest `fork(2)`
  shares descriptors normally. `Sandbox` is no longer `Clone`; `Sandbox::fork` returns
  `Result` so the guard cannot be bypassed.
- **Run-loop rule:** `RunStatus::NetworkWait` is returned only when all tasks are blocked on
  network waits/poll watches containing network fds and pending requests can progress; the
  virtual clock does not advance automatically in that state. Host drivers wait real time
  toward the exposed virtual deadline, then call `expire_next_deadline`; native drivers
  slice guest execution and pump nonblocking between slices so busy-polling guests still
  make host progress. Socket `SO_RCVTIMEO`/`SO_SNDTIMEO` use virtual deadlines (host waits
  real time); connect timeout is an explicit host transport timeout (`ETIMEDOUT`).
- **Native transport:** `dinoe-net` exposes `NetworkTransport { submit, poll }`; `TcpTransport`
  uses safe `socket2` nonblocking sockets, pumps on a 1 ms slice, maps OS errors to bounded
  `NetError`, and double-checks policy. `NetworkPump` tracks submitted ids and ignores stale
  completions; `run_with_network` implements sliced cooperative pumping and Close draining.
- **WASM/SDK:** ABI 6 adds builder allow entries, pending-request export, completion import,
  `run_steps`, wait-deadline query/expiry and status code 4; binary protocol is
  little-endian/length-bounded. TypeScript SDK parses/encodes the protocol in a browser-safe
  module; `TcpTransport` lives behind `@mavec/dinoe/network` and uses `node:net` with literal
  IPs only and its own allowlist. High-level `Sandbox.run({networkTransport})` pumps promises
  between slices and on `network_wait`.

## 4. Delivered design summary

- **Kernel:** `NetSocket` table (part of `max_sockets` total), per-socket 64 KiB send/recv
  `VecDeque`s, state `Unconnected -> Connecting -> Connected` or `Failed(error)`; deterministic
  request ids; `NetworkRequest::{Connect,Send,Recv,ShutdownWrite,Close}`; `NetworkCompletion`
  validation; one in-flight Send/Recv/Shutdown per socket; proactive standing Recv read-ahead
  limited by free buffer; partial Send progress; close cancels non-Close pending requests and
  queues a Close ack request; snapshot/state validation checks policy, refs (fds, epoll,
  blocked waits), queue bounds, ids, endpoint canonicalization, request/state correspondence.
- **Kernel API/blocking:** `BlockReason::{NetConnect{sock}, NetRead{sock,needed,deadline},
  NetWrite{sock,needed,deadline}}` (NetRead `needed` is 1 normally, the `MSG_WAITALL` target
  while accumulating partial data, and timeout/EOF still wake/return partial); read-side
  `reset` and write-side `write_error` are separate so a failed Send/ShutdownWrite preserves
  buffered receive data and reports the write errno. `net_connect_completed` thread flag
  distinguishes a blocking connect retry from a fresh connect (`0` vs `EISCONN`);
  `retry_timed_out` returns `EAGAIN`/partial `MSG_WAITALL` and is cleared after every
  non-network dispatch too (stale EBADF retry cannot poison later sockets);
  `net_write_wake_ready` checks free bytes/write_error; `net_read_wake_ready` checks
  `recv_buf.len() >= needed`, EOF, shutdown or reset; NetRead timeout takes priority over
  partial WAITALL data. Pending requests are capped at 4096 including per-host-attached-
  socket reservations (standing Recv, Send/ShutdownWrite, eventual Close), so a guest
  connect/close loop fails with `ENOBUFS` before the codec bound; completions rescan and
  re-arm skipped standing requests. Validation rejects blocked network waiters whose socket
  is not in the matching state; codec decode rejects noncanonical mapped endpoints; DNS/
  canonicality and error codes are 1..=11 (`BrokenPipe=11` for host EPIPE/ENOTCONN).
- **Core:** `SNAPSHOT_VERSION=12`; `RunStatus::NetworkWait` (not persisted/terminal);
  builder `network_policy`; public `pending_network_requests`, `complete_network_request`,
  `pending_network_bytes`, `complete_network_bytes`, `next_wait_deadline_ns`,
  `virtual_time_ns`, `expire_next_deadline`; `Sandbox::fork() -> Result`; snapshot precheck
  and restore validation reject live state; validation loops updated for NetSocket refs and
  BlockReasons; `select_task` yields NetworkWait before auto-advancing deadlines when a
  network waiter and pending requests exist.
- **WASM ABI 6:** version 6, 70 exports, 0 imports; new exports
  `dinoe_sandbox_add_net_allow`, `dinoe_sandbox_network_pending_len/copy`,
  `dinoe_sandbox_network_complete`, `dinoe_sandbox_run_steps`,
  `dinoe_sandbox_next_wait_timeout_ns`, `dinoe_sandbox_expire_next_deadline`; status 4
  `network_wait`; fork error message propagated via slot error; codec tests cover malformed
  inputs and exact bytes.
- **Native/CLI:** `dinoe-net` transport/pump; CLI `run` flags `--net-allow IP:PORT`
  (repeatable, IPv4 or `[IPv6]:PORT`, exact literal, max 64, default deny) and
  `--net-connect-timeout-ms MS` (1..=300000, default 10000); named-store/MCP paths remain
  network-free/default-deny.
- **TypeScript SDK:** `SandboxBuilder.allowTcp(host,port)`, `Sandbox.run(options?)` with
  `networkTransport`/`networkSliceSteps`, `Sandbox.runSteps`, `pendingNetworkRequests`,
  `completeNetworkRequest`, `SandboxRunOptions.networkAllows/networkTransport`,
  `DEFAULT_MAX_STEPS`; `@mavec/dinoe/network` `TcpTransport({allowed, connectTimeoutMs})`;
  codec helpers and address parse/format exports. `fork()` throws descriptive live-network
  errors.
- **Fixture:** `guest/fixtures/net.elf <echo_port> <refused_port>` covers creation/poll/
  options/timeouts/unconnected errors/malformed addresses/blocking echo/PEEK/timeout/
  half-close EPIPE+EOF/poll/nonblock poll+read/write/refused blocking+nonblocking;
  `netdeny.elf` covers default-deny EACCES with no requests; `netwait.elf` is a helper for
  SDK/WASM low-level pump, completion-validation and fork-guard tests; `netwaitall.elf`
  drives blocking `MSG_WAITALL` partial-data/EOF retry tests; `netfork.elf` proves guest
  `fork(2)` shares the connection fd across a live TCP send/receive exchange;
  `netrcvtimeout.elf` and `netlongtimeout.elf` provide short (50 ms) and >2^31-1 ms host
  timer deadlines. All are built by `guest/build.sh` and committed under `guest/fixtures/`.

## 5. Deviations and explicit limits

- TCP client only; no `bind`/`listen`/`accept` (`EOPNOTSUPP`); no UDP/raw/seqpacket
  (non-stream `AF_INET*` types rejected `ESOCKTNOSUPPORT`; Linux `SOCK_RAW` protocol-0 probe
  returned `EPROTONOSUPPORT`, a documented errno deviation);
  `socketpair(AF_INET*)` `EOPNOTSUPP`; no `sendmsg`/`recvmsg`/ancillary; no DNS/hostnames;
  no proxy/env network config; no server/keepalive probing; `SO_LINGER`/`TCP_INFO`/
  `TCP_MAXSEG`/keepalive tuning/`SO_REUSEPORT`/`SO_RCVLOWAT`/`SO_SNDLOWAT` return
  `ENOPROTOOPT` (or probed level errors).
- Address validation deviations: port 0 `EINVAL`, unspecified/multicast/broadcast/IPv6
  link-local `ENETUNREACH` (Linux maps 0.0.0.0 locally and varies route errors); IPv6
  flowinfo/scope ignored for non-link-local and output as zero; mapped IPv6 requires
  `IPV6_V6ONLY=0`; link-local IPv6 unsupported (no interface scope model).
- Deterministic connect state: nonblocking connect returns `EINPROGRESS`, repeat while
  Connecting `EALREADY`, after failure `Failed` state + poll 0x201d + `SO_ERROR` once-clear
  to Unconnected; blocking failure returns errno and resets to Unconnected. Linux's
  loopback `connect` recompletion 0 race is intentionally not reproduced.
- `recvfrom` source address matches Linux TCP (zero length); `MSG_TRUNC` stream copy
  deviation; `MSG_WAITALL` waits up to kernel 64 KiB buffer; `MSG_OOB` `EINVAL`; unknown
  flags ignored where applicable. `SO_SNDBUF`/`SO_RCVBUF` fixed 65536.
- Timeouts: host connect timeout is real, bounded and configurable; guest recv/send timeouts
  are virtual-clock deadlines enforced by host drivers waiting real time toward the virtual
  deadline (network I/O is external input; determinism holds for a completion sequence).
  Guest `SO_SNDTIMEO` does not time out connect attempts (host timeout controls).
- Snapshot/restore/fork reject live network state; no TCP state migration; guest `fork(2)`
  sharing works; named-sandbox manifests/MCP have no network policy (default deny).
- Host runtime caveat (non-kernel): Bun 1.3.14 was the only JS runtime available in the
  verification environment (no `node` binary installed). Bun's `node:net` does not
  preserve TCP half-open reading after local `end()` the way full Node does: with
  `allowHalfOpen: true`, Bun still emits local `end`/`close` and EOF before the peer
  responds, and the accepted socket's `allowHalfOpen` read back as `false`. Therefore
  `TcpTransport.shutdownWrite` uses `socket.end()`, and the differential fixture/server
  protocol receives the peer's `"bye"` response before guest `shutdown(SHUT_WR)`, then
  checks `shutdown` success, subsequent send `EPIPE` and recv EOF. Node's full half-close
  path is not claimed as tested here; Dinoe kernel shutdown semantics are independent of
  host runtime and covered by native/Linux tests.

## 6. Verification (final)

- `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`: clean.
- `cargo test --workspace`: **422 tests pass** (exact breakdown in README): ABI 5, memory
  12, ELF 12, CPU 28, kernel 179 (unit 41 including policy/codec/canonicality/blocked-wait
  validation; 13 `net_contract` including request cap, write-error read-side preservation
  and stale timeout-marker clearing; 17 `socket_contract` regression; existing contracts),
  core 86 (unit 22 including snapshot v12/live-state/crafted-blob rejection, NetworkWait,
  MSG_WAITALL no-spin/partial EOF; 18 core contract; existing suites), CLI 31 (4 network
  tests), control-plane 11, MCP 11, OCI 28, `dinoe-net` 17 (2 unit including error mapping;
  7 TCP transport including invalid-destination fail-closed and huge-timeout overflow;
  5 pump/mock/timeout-progress/deadlock-close tests; 3 real fixture contract tests
  net/netdeny/netfork), WASM 2 (ABI credential/device regression + ABI 6 network policy/pump/codec/wait/fork).
- `bun run typecheck` clean; `bun test`: **55 tests pass** across 4 files (13 network tests:
  codec/IP/canonicality validation, default-deny `netdeny.elf`, low-level `network_wait`/
  completion/fork, mock successful/refused/EPIPE transport, builder validation,
  large-timeout chunking, progress timeout tracking via `netchunks.elf`, deadlock Close
  draining via `netdeadlock.elf`, static run option forwarding, Bun loopback `net.elf` over
  `TcpTransport`, allowlist/string-entry validation and dispose cleanup; plus existing 42
  tests).
- Release WASM: **1,473,086 bytes**, **0 imports**, **70 exports**, ABI **6**; release CLI
  `dinoe 0.14.0`, 128 syscalls; snapshot v12, `DINOEFS` v3, manifest format 2 unchanged.
- Real Linux differential: `net.elf` passes all 9 checks under `python:3.11-slim` arm64,
  Alpine 3.22.4 `python:3.11-alpine3.22` (root and `--user 65534:65534`) and under Dinoe
  native CLI with `--net-allow` for echo/refused ports, core/`TcpTransport`, and WASM SDK
  with Bun `TcpTransport`; `netdeny.elf` prints `deny=1/done=1` under WASM/core/CLI default
  deny; `netwait.elf` exercises `network_wait`, pending/completion validation and
  live-state fork rejection; `netwaitall.elf` drives core MSG_WAITALL partial/EOF tests;
  `netfork.elf` proves guest `fork(2)` shares a live connection; `netrcvtimeout.elf`/
  `netchunks.elf` verify virtual deadline expiry and non-restart under host progress;
  `netdeadlock.elf` verifies terminal Close draining; `netlongtimeout.elf` verifies
  >2^31-1 ms timeout chunking. `netfork.elf` and `netwaitall.elf` also match on real
  Alpine 3.22.4 arm64 Linux.
- Fixture server confirms wire protocol order and that the guest half-close/shutdown
  reaches the peer; native and SDK tests drain Close requests and leave zero host sockets.

## 7. Independent review and fixes

Two fresh read-only reviewers checked kernel/security/transport/snapshot and
integration/ABI/TS/fixtures/docs against the plan and §21. All findings were fixed with
regressions before final verification:

- Critical `MSG_WAITALL` partial-data wakeup spin: added `NetRead.needed`, wake only when
  target bytes/EOF/reset/timeout; core `netwaitall.elf` test returns `NetworkWait` (0 steps)
  on partial data and partial bytes on EOF.
- Critical unbounded `Close` tombstones (`connect`/`close` loop >4096 requests): added
  request budget with per-host-attached-socket reservations and rescan-on-completion;
  `connect` returns `ENOBUFS` at cap; kernel regression loops 4093+ requests and encodes the
  bounded batch.
- Critical driver timeout restart on host progress: both `dinoe-net` and TS drivers track
  remaining real wait per virtual deadline across completions; native
  `netchunks.elf` test and TS progress test assert partial timeout rather than indefinite
  extension; large-timeout clamping covered by `netlongtimeout.elf`.
- Important write-error state poisoning: added `write_error`, mapped EPIPE/ENOTCONN to
  `NetError::BrokenPipe` (code 11), preserved `recv_buf`/read reset across Send and
  ShutdownWrite errors with kernel and mapping tests.
- Important crafted blocked-waiter snapshot gap: kernel/core validation now requires
  NetConnect→Connecting and NetRead/NetWrite→Connected (and snapshotable rejects blocked
  network waiters); kernel unit test covers all three invalid combinations.
- Important transport/TS allowlist fail-open and codec parity: Rust `TcpTransport` validates
  endpoint/policy before OS socket; TS constructor/connect and codec parse/completion
  validation mirror unspecified/multicast/broadcast/IPv6-link-local and canonical mapped
  endpoint rules with tests.
- Other fixes: document decode canonicality, `retry_timed_out` cleared after non-network
  dispatch, checked connect-deadline overflow, TS `closeAll`/`dispose` plus docs, terminal
  Close draining on Deadlock (with native/TS `netdeadlock.elf` regressions), phase/error
  precedence in WASM `add_net_allow`, static `Sandbox.run` `networkSliceSteps` forwarding,
  README CLI/status docs and plan checkbox coverage corrections.
