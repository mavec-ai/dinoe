# M3h2a: Host-Mediated TCP Client, Network Policy and Transport Pump — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a default-deny, host-mediated `AF_INET`/`AF_INET6` `SOCK_STREAM` TCP client surface to Dinoe's deterministic kernel, with explicit exact-endpoint policy, bounded kernel state machine, cooperative `NetworkTransport` pump over CLI/native/SDK/WASM (zero WASM imports), snapshot v12 validation, and real Linux differential verification.

**Architecture:** `dinoe-kernel::net` owns policy, address canonicalization, `NetSocket` state machines/queues and deterministic `NetworkRequest`/`NetworkCompletion` data; `FdEntry::NetSocket` integrates with fds, poll/epoll, blocking, procfs and snapshots; `dinoe-core` exposes pending/completion APIs, `RunStatus::NetworkWait`, virtual wait deadlines and snapshot/fork guards; native `dinoe-net` provides `NetworkTransport` + nonblocking `TcpTransport` (socket2) and the host pump driver; `dinoe-wasm` ABI 6 exports policy/pump/completion calls and SDK TypeScript parses/encodes the same binary protocol with a Node/Bun `TcpTransport` helper. No WASM imports, no host syscalls in kernel, MCP remains network-free.

**Tech Stack:** Rust 2024 workspace crates (`dinoe-abi`, `dinoe-kernel`, `dinoe-core`, `dinoe-net`, `dinoe-wasm`, `dinoe-cli`), `socket2` 0.6 (nonblocking host TCP) + `libc` constants, `serde`/`postcard`, freestanding AArch64 C fixtures (zig), Bun/TypeScript SDK tests, Docker arm64 Alpine real-Linux differential smoke.

**Spec:** `docs/research/2026-12-24-m3h2a-host-mediated-tcp.md` and design addendum §21 in `docs/superpowers/specs/2026-12-23-dinoe-design.md`.

## Global Constraints

- Apache-2.0 clean-room; `#![forbid(unsafe_code)]` on all crates except the pre-existing `dinoe-wasm` FFI boundary; no kernel host network/path/process syscalls.
- Guest-visible networking is `AF_INET`/`AF_INET6` `SOCK_STREAM` TCP **client only** in M3h2a. `bind`/`listen`/`accept` return `EOPNOTSUPP`; `SOCK_DGRAM`/`SOCK_SEQPACKET`/`SOCK_RAW` unsupported; `socketpair(AF_INET*)` is `EOPNOTSUPP` (probed Linux); raw/ICMP/ancillary/`sendmsg`/`recvmsg` deferred.
- Default-deny explicit `NetworkPolicy`: exact canonical `(IPv4/IPv6, port)` + TCP rules only, max 64 entries; no hostname/DNS, wildcard, CIDR, proxy, or environment-derived rules. Loopback/private/link-local/metadata are reachable only if explicitly listed. Policy is enforced by kernel before enqueueing any request and independently re-checked by the native `TcpTransport`; denial is `EACCES` before any host operation.
- Address canonicalization: IPv4-mapped IPv6 `::ffff:a.b.c.d` under `AF_INET6` with `IPV6_V6ONLY=0` canonicalizes to IPv4 for policy/transport, formats back as mapped in names; `IPV6_V6ONLY=1` rejects mapped connect `ENETUNREACH`; link-local/multicast/broadcast/unspecified/port 0 rejected; `sin6_flowinfo`/scope ignored for non-link-local and outputs zero.
- Bounded state: total sockets (AF_UNIX + AF_INET) ≤ `max_sockets` (default 64); send/recv kernel buffers each 64 KiB; one outstanding Connect/Send/Recv/ShutdownWrite request per socket; pending requests bounded; no unbounded queues. Kernel owns all buffers; host transport owns only OS sockets.
- Snapshot v12: kernel state machine, options, policy, ids and pending requests serialize deterministically; **snapshot/fork reject live network state** (pending requests or any non-unconnected network socket) with clear errors; unconnected options/policy snapshot/fork roundtrip; WASM ABI 6; syscall count unchanged 128; `DINOEFS` v3 and manifest 2 unchanged; workspace/SDK 0.14.0.
- Errors: no panics on malformed guest addresses/options/completions; bounded codec decoding; exhaustive snapshot validation; tests for every rejection; no fmt/clippy warnings native+wasm; full Rust/Bun/release WASM/CLI/Alpine smoke and independent review with fixes before push/CI.

## Review Focus

- **Policy bypass via canonicalization:** IPv4-mapped IPv6, `V6ONLY`, zone/scope, flow, `0.0.0.0`/`::`, port 0, broadcast/multicast/link-local, duplicate/mapped policy entries, and transport double-check disagreement must all fail closed with no host request.
- **Transport/completion abuse:** malformed pending/completion blobs, unknown/stale ids, mismatched op types, overlong Recv/Send data, zero-length RecvData, mismatched local family, duplicate completions, completions racing guest close, and mock transport never panicking or corrupting state.
- **Blocking/readiness/wakeup gaps:** blocking connect/refused timeout, nonblocking connect EINPROGRESS/Already/IsConn/Failed + SO_ERROR clearing, standing Recv read-ahead and buffer-full backpressure, MSG_PEEK/WAITALL/timeouts, pause/consume of `SO_RCVTIMEO`/`SO_SNDTIMEO`, poll/epoll masks and virtual deadlines with host pump, signal EINTR and pin refcounts, guest fork(2)/dup/CLOEXEC.
- **Snapshot/fork/ABI parity:** live connect/send/recv/pending state rejected at snapshot/fork and crafted v12 blobs rejected; unconnected policy/options roundtrip; v11 rejection; WASM ABI 6 pending/completion codec roundtrip matches native; SDK/CLI behavior and docs agree on deviations.
- **Host transport hygiene:** explicit connect timeout, nonblocking connect completion, partial send/recv, RST/EOF/EPIPE/SIGPIPE, writable/readable masks, policy double-check, graceful `ShutdownWrite` flush, Close cancellation of pending ops, bound on sockets/threads/memory, and no leaked host fds on success/error/drop.

---

### Task 1: ABI network constants, TCP options and errno values

**Files:**
- Modify: `crates/dinoe-abi/src/socket.rs`, `crates/dinoe-abi/src/errno.rs`
- Test: `crates/dinoe-abi/tests/abi_contract.rs`

**Interfaces:**
- Consumes: existing Io/UAPI constants and errno enum.
- Produces:
  - Socket constants: `AF_UNSPEC=0`, `AF_INET=2`, `AF_INET6=10`; `IPPROTO_IP=0`, `IPPROTO_TCP=6`, `IPPROTO_IPV6=41`; `SO_REUSEADDR=2`, `SO_TYPE=3`, `SO_ERROR=4`, `SO_SNDBUF=7`, `SO_RCVBUF=8`, `SO_KEEPALIVE=9`, `SO_REUSEPORT=15`, `SO_ACCEPTCONN=30`, `SO_PROTOCOL=38`, `SO_DOMAIN=39`, `SO_RCVTIMEO=20`, `SO_SNDTIMEO=21`, `SO_RCVLOWAT=18`, `SO_SNDLOWAT=19`; `TCP_NODELAY=1`, `TCP_MAXSEG=2`, `TCP_KEEPIDLE=4`, `TCP_KEEPINTVL=5`, `TCP_KEEPCNT=6`, `TCP_INFO=11`, `IPV6_V6ONLY=26`; `SOCKADDR_IN_LEN=16`, `SOCKADDR_IN6_LEN=28`, `SOCKADDR_IN6_MIN_LEN=24`, `INET_TIMEOUT_TIMEVAL_LEN=16` (use exact names in implementation/tests).
  - Errno: `NetUnreach=101` ("ENETUNREACH"), `ConnAborted=103` ("ECONNABORTED"), `HostUnreach=113` ("EHOSTUNREACH") with name/decode.

- [x] **Step 1: Write failing ABI assertions** pinning every constant value/name above, errno values/names/decode, and unchanged syscall count 128.
- [x] **Step 2: Run `cargo test -p dinoe-abi`** verify fail.
- [x] **Step 3: Implement** constants and errno variants/decode/names without changing existing values.
- [x] **Step 4: Run `cargo test -p dinoe-abi` and clippy**; pass/clean.
- [x] **Step 5: Commit** `M3h2a: add IPv4/IPv6 TCP ABI constants and errnos`.

### Task 2: Network value types, policy and deterministic codec

**Files:**
- Create: `crates/dinoe-kernel/src/net.rs` (types/policy/address parsing/formatting helpers; kernel syscalls added Task 3), `crates/dinoe-kernel/src/net_codec.rs` (binary request/completion codec)
- Modify: `crates/dinoe-kernel/src/lib.rs` (`pub mod net; mod net_codec;` re-exports)
- Test: inline `#[cfg(test)]` in `net.rs`/`net_codec.rs`

**Interfaces:**
- Consumes: `dinoe_abi::errno::Errno`, socket constants.
- Produces:
  - `#[derive(Serialize, Deserialize, ...)] pub enum NetIp { V4([u8;4]), V6([u8;16]) }` with `from_ip`, `to_ip`, `to_canonical`, `is_unspecified`, `is_multicast`, `is_link_local`, `is_broadcast`.
  - `NetworkEndpoint { ip: NetIp, port: u16 }` `canonical()`, `to_socket_addr()`, `validate_remote()`, `validate_local()`.
  - `NetworkProtocol::Tcp`, `NetworkRule { endpoint, protocol }`, `NetworkPolicy` (BTreeSet, default deny, max 64, `allow_tcp(ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError>`, `allows(endpoint, protocol) -> bool`, `entries()`, `validate() -> Result<(), String>`, Builder-style value method).
  - `NetError` enum (codes stable 1..=11; `BrokenPipe=11` added for host EPIPE/ENOTCONN write failures) with `from_code`, `code`, `errno`.
  - `NetworkRequest::{Connect{request_id,socket_id,endpoint,nodelay,keepalive}, Send{request_id,socket_id,data}, Recv{request_id,socket_id,max_len}, ShutdownWrite{request_id,socket_id}, Close{request_id,socket_id}}` with accessors `request_id()`, `socket_id()`, `kind_code()`.
  - `NetworkCompletion::{Connect{request_id,result:Result<NetworkEndpoint,NetError>}, Send{request_id,result:Result<u32,NetError>}, Recv{request_id,result:Result<Option<Vec<u8>>,NetError>}, ShutdownWrite{request_id,result:Result<(),NetError>}, Close{request_id}}` with `request_id()`.
  - `net_codec::{encode_requests(&[NetworkRequest]) -> Result<Vec<u8>, NetCodecError>, decode_requests(&[u8]) -> Result<Vec<NetworkRequest>, NetCodecError>, encode_completion(&NetworkCompletion) -> Result<Vec<u8>, NetCodecError>, decode_completion(&[u8]) -> Result<NetworkCompletion, NetCodecError>` with exact little-endian format and bounds (`<= 64 KiB` Send/Recv payload, max 65536 requests, no trailing bytes, nonempty Recv data, valid error codes).
  - Constants: `NET_STREAM_BUFFER_BYTES = 64*1024`, `NET_MAX_POLICY_ENTRIES = 64`, `MAX_NETWORK_REQUESTS` (derive from socket limit? use `4096` codec bound + kernel limit; document), `UCRED`.

- [x] **Step 1: Write failing policy/address/codec tests:** IPv4/IPv6 mapped canonicalization, loopback/private explicit allowed, unspecified/multicast/broadcast/link-local/port0 rejected, 64-entry cap and dedup/ordering, policy snapshot validation rejects mapped/oversize/invalid; codec roundtrips every request/completion, exact bytes for one Connect/Send/Recv/Close, rejects truncated/extra bytes/bad tag/bad family/overlong data/zero Recv/unknown error code/oversize request count.
- [x] **Step 2: Run `cargo test -p dinoe-kernel net`** verify fail.
- [x] **Step 3: Implement types, policy, codec**; no unsafe, checked arithmetic, bounded allocations.
- [x] **Step 4: Run targeted tests + clippy** clean.
- [x] **Step 5: Commit** `M3h2a: add network policy, endpoint types and host protocol codec`.

### Task 3: Kernel NetSocket table, fds, TCP client syscalls, poll/epoll/blocking and validation

**Files:**
- Modify: `crates/dinoe-kernel/src/lib.rs` (Kernel fields `net_sockets`, `next_net_socket_id`, `net_requests`, `next_net_request_id`, `network_policy`, `FdEntry::NetSocket{id}`, refs/clone/release/acquire block refs/rename helpers), `crates/dinoe-kernel/src/net.rs` (all net syscall handlers/state/validation), `crates/dinoe-kernel/src/sys.rs` (dispatch/wrappers/read/write/readv/writev/fcntl/fstat/close/proc hooks), `crates/dinoe-kernel/src/procfs.rs`, `crates/dinoe-kernel/src/sys_poll.rs`, `crates/dinoe-kernel/src/sys_event.rs`, `crates/dinoe-kernel/src/process.rs` (`BlockReason::{NetConnect,NetRead,NetWrite}`), `crates/dinoe-kernel/src/lib.rs` (`poll_wakeups`, `advance_next_deadline` helpers)
- Test: create `crates/dinoe-kernel/tests/net_contract.rs`; inline net unit tests.

**Interfaces:**
- Consumes: Task 1/2 types/codec, existing fd/pipe/poll/epoll/block machinery, `socket_epipe`/SIGPIPE logic.
- Produces:
  - Kernel fields/methods: `pub fn set_network_policy(&mut self, policy: NetworkPolicy) -> Result<(), String>`, `pub fn network_policy(&self) -> &NetworkPolicy`, `pub fn net_sockets(&self) -> &BTreeMap<u64, NetSocket>`, `pub fn next_net_socket_id(&self)`, `pub fn pending_network_requests(&self) -> Vec<NetworkRequest>`, `pub fn complete_network_request(&mut self, completion: NetworkCompletion) -> Result<bool, String>`, `pub fn validate_network_snapshotable(&self) -> Result<(), String>`, `pub fn validate_network_state(&self) -> Result<(), String>`, `pub fn has_network_waiter(&self) -> bool`, `pub fn next_wake_deadline_ns(&self) -> Option<u64>`, `pub fn virtual_clock_ns(&self) -> u64`, `pub fn expire_next_deadline(&mut self) -> bool`.
  - `NetSocket` struct serializable (refs, domain, nonblock, options, timeouts, state, buffers, pending request ids, host_attached, flags) with `NetState::{Unconnected, Connecting{request_id}, Connected, Failed{error}}`.
  - Syscalls: `socket(AF_INET/AF_INET6, SOCK_STREAM, 0|IPPROTO_TCP)`; `connect` TCP client with parse/policy/state machine; `getsockname`/`getpeername`; `sendto`/`recvfrom` and `read`/`write`/`readv`/`writev`; `shutdown`; `setsockopt`/`getsockopt` (SOL_SOCKET + IPPROTO_TCP + IPPROTO_IPV6 `IPV6_V6ONLY`); `bind`/`listen`/`accept`/`accept4` on NetSocket -> `EOPNOTSUPP`; `socketpair` AF_INET -> `EOPNOTSUPP`; unsupported domains/types/protocols per spec.
  - `FdEntry::NetSocket` integration: dup/fork refs, CLOEXEC, fcntl F_GETFL/F_SETFL O_NONBLOCK shared, fstat `S_IFSOCK`, `/proc/pid/fd` link synthetic `socket:[net-id]` (distinct numeric inode range), fdinfo, lseek ESPIPE, epoll add/identity/refcount, poll readiness; `BlockReason::{NetConnect{sock}, NetRead{sock,needed,deadline}, NetWrite{sock,needed,deadline}}` wake/pin/release/validation (NetRead `needed` supports MSG_WAITALL partial waits without wake spins).
  - Error/state semantics per research: fresh unconnected poll `0x14`; connecting poll `0`; connected poll `0x4` + data/EOF/RDHUP/HUP/ERR rules; blocking connect waits; nonblock connect `EINPROGRESS`/`EALREADY`/`EISCONN`; failed connect state + `SO_ERROR` read-clear; unconnected send `EPIPE`+SIGPIPE/recv `ENOTCONN`/shutdown `ENOTCONN`; shutdown WR flushes queued data then requests host write EOF; read shutdown EOF; write shutdown/send EPIPE; `SO_RCVTIMEO`/`SO_SNDTIMEO` virtual deadlines (timeval validation incl. `EDOM`/`EINVAL` rules); `SO_SNDBUF/RCVBUF` fixed 65536; `IPV6_V6ONLY` mapped reject; `MSG_PEEK/DONTWAIT/WAITALL/NOSIGNAL/OOB` per spec; standing Recv read-ahead with 64 KiB buffer/backpressure; send buffer 64 KiB/partial writev progress; host request enqueue/completion/close cleanup; malformed completion rejection; policy denial before request.
  - Snapshot/serialized state and validation: policy bounds, refs exact against fds/epoll/blocked waits, ids/requests bounds/data lengths, state invariants; `validate_network_state` rejects live state in snapshot blob; `validate_network_snapshotable` allows only unconnected no-host-state sockets with empty buffers/flags and no pending requests; options/policy allowed.

- [x] **Step 1: Write failing contract tests** covering every interface/behavior in the Produces block: creation/type/proto/domain matrix & limits; malformed sockaddr lengths/family/address rejection; policy default deny/EACCES even when socket exists, allowed connect only enqueues; nonblock connect EINPROGRESS + completion success/failure/SO_ERROR; blocking connect via manual pump; getsockname/getpeername/truncation/EFAULT; options matrix get/set/optlen/timeouts/V6ONLY/TCP_NODELAY; unconnected/connecting/connected/failed poll masks and epoll mapping; data send/recv/read/write/readv/writev/peek/waitall/trunc/nonblock/full-buffer/blocking wake; shutdown WR/RD/RDWR/EPIPE/SIGPIPE; timeouts virtual wake; standing Recv enqueue/backpressure; close/fork/dup/CLOEXEC/proc/fstat; invalid completions stale/unknown/mismatch/overlong rejected/ignored; validation corrupt policy/refs/state/requests rejected.
- [x] **Step 2: Run `cargo test -p dinoe-kernel --test net_contract`** verify fail.
- [x] **Step 3: Implement** Kernel fields/fd integration, net module syscalls/state, block/poll/validation. Keep AF_UNIX behavior unchanged.
- [x] **Step 4: Run net tests, full `cargo test -p dinoe-kernel`, fmt/clippy; fix regressions (socket_contract remains green).**
- [x] **Step 5: Commit** `M3h2a: add bounded host-mediated TCP client state machine and syscalls`.

### Task 4: Core snapshot v12, run-loop network wait, public Sandbox pump API and fork guard

**Files:**
- Modify: `crates/dinoe-core/src/lib.rs` (`SNAPSHOT_VERSION=12`, `Error::Network`, `RunStatus::NetworkWait`, `Sandbox` no Clone/checked `fork() -> Result<Sandbox, Error>`, builder `network_policy`, `kernel.set_network_policy`, `pending_network_requests`, `complete_network_request`, `complete_network_bytes`, `pending_network_bytes`, `next_wait_deadline_ns`, `virtual_time_ns`, `expire_next_deadline`; `select_task` NetworkWait handling; snapshot precheck; validate_machine net validation & stop arm; re-exports)
- Test: inline core tests + `crates/dinoe-core/tests/net_contract.rs` (or inline) covering snapshot/fork/run wait; update all `.fork()` call sites in core/examples/wasm tests.

**Interfaces:**
- Consumes: Task 3 kernel methods/types.
- Produces:
  - `SandboxBuilder::network_policy(NetworkPolicy) -> Self`.
  - Re-exports `NetworkPolicy`, `NetworkRequest`, `NetworkCompletion`, `NetworkEndpoint`, `NetError`, codec functions.
  - `Sandbox::pending_network_requests() -> Vec<NetworkRequest>`, `complete_network_request(&mut self, NetworkCompletion) -> Result<(), Error>`, `pending_network_bytes() -> Result<Vec<u8>, Error>`, `complete_network_bytes(&mut self, &[u8]) -> Result<(), Error>`, `next_wait_deadline_ns() -> Option<u64>`, `virtual_time_ns() -> u64`, `expire_next_deadline() -> bool`.
  - `RunStatus::NetworkWait` returned when every task is blocked on a network wait (or polling network fds) and pending host requests can make progress; `run_steps` does not persist it in `stop`; `status()`/Display/validate updated.
  - `Sandbox::fork() -> Result<Sandbox, Error>` rejects live network state (`Error::Network` or `Error::Snapshot` clear message); guest `fork(2)` continues to work/share socket fds; `Sandbox::snapshot()` rejects live network state and preserves unconnected policy/options; v12 restore validates and rejects v11/live/corrupt states.
- [x] **Step 1: Write failing core tests:** network policy/options snapshot byte-identical roundtrip; live connecting/connected/pending/failed/buffered/blocked states rejected by `snapshot()` and `fork()`, crafted v12 restore rejected; v11 rejected; run result NetworkWait when blocked on connect/recv/poll; manual completion wakes; MSG_WAITALL partial data returns NetworkWait without spinning; remove Clone/fork callers compile updated. (Short `SO_RCVTIMEO` expiry EAGAIN and guest `fork(2)` connection sharing are covered by `dinoe-net` `netrcvtimeout`/`network_pump_contract` and `netfork` fixture tests because core has no standalone guest-fork harness.)
- [x] **Step 2: Run tests** verify failures.
- [x] **Step 3: Implement** core changes and fix all Rust callers/tests `fork()` -> `?`/`unwrap`.
- [x] **Step 4: Run core tests + full workspace tests, fmt/clippy; fix.**
- [x] **Step 5: Commit** `M3h2a: expose host network pump and snapshot v12 in core`.

### Task 5: Native `dinoe-net` transport + CLI pump and flags

**Files:**
- Create: `crates/dinoe-net/Cargo.toml`, `crates/dinoe-net/src/lib.rs`, `crates/dinoe-net/src/tcp.rs`, `crates/dinoe-net/tests/tcp_transport_contract.rs`
- Modify: `Cargo.toml` workspace members/dependencies (`dinoe-net`, `socket2 = "0.6"`, `libc = "0.2"`), `Cargo.lock`, `crates/dinoe-cli/Cargo.toml`, `crates/dinoe-cli/src/main.rs` (`RunArgs` `--net-allow`, `--net-connect-timeout-ms`; build policy/pump and run via `dinoe-net`), `crates/dinoe-cli/tests/cli.rs` (or new `net.rs`)

**Interfaces:**
- Consumes: core types/Sandbox, socket2 0.6 nonblocking `Socket`/`TcpStream`/`SockAddr`, std `Io`/`Duration`.
- Produces:
  - `pub trait NetworkTransport { fn submit(&mut self, request: NetworkRequest); fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion>; }`
  - `TcpTransport::new(policy: NetworkPolicy, connect_timeout: Duration) -> Self` (default? explicit; enforces policy double-check); nonblocking connect completion with timeout, partial send, recv max, shutdown write, close cancels all pending ops without stale completion, error mapping to `NetError`, drops fds on Drop, bounded by requests/connections.
  - `NetworkPump::{new(Box<dyn NetworkTransport>), pump(&mut self, &mut Sandbox, Duration) -> Result<usize, Error>}` tracks submitted ids, ignores stale requests/completions, submits new sorted requests, applies completions.
  - `run_with_network(&mut Sandbox, &mut NetworkPump, u64) -> Result<RunResult, Error>` step slices, nonblocking pump between slices, blocks on NetworkWait waiting for transport or virtual deadline real-time, expires deadline, drains Close requests at exit, returns aggregate steps/output/status.
  - CLI `dinoe run` accepts repeatable `--net-allow IP:PORT` (IPv4 or `[IPv6]:PORT`, exact literal, max 64/duplicates per policy) and `--net-connect-timeout-ms MS` (1..=300000, default 10000); no flags => default-deny; JSON/exit status unchanged; config errors clear. Named-store `create`/`exec`, MCP remain network-free default deny (documented).
- [x] **Step 1: Write failing Rust tests** for policy double-check (denied/invalid destinations -> Denied without OS connect), connect to local `TcpListener` success/refused, partial send/recv loop, shutdown write/peer EOF, close cancels pending recv and drops host fd, huge connect timeout fails closed, stale completions ignored, `NetworkPump` submit/idempotence/stale handling, `run_with_network` with mock transport (connect/recv/close, short timeout expiry, timeout progress tracking), real fixture send/recv/shutdown/guest-fork sharing, CLI parsing/help/default-deny.
- [x] **Step 2: Run targeted tests** verify fail.
- [x] **Step 3: Implement transport/pump/CLI** using safe Rust; verify no `unsafe`.
- [x] **Step 4: Run `cargo test -p dinoe-net`, CLI tests, full workspace fmt/clippy native+wasm.**
- [x] **Step 5: Commit** `M3h2a: add native TCP transport, pump driver and CLI network allowlist`.

### Task 6: WASM ABI 6 network pump exports and TypeScript SDK transport

**Files:**
- Modify: `crates/dinoe-wasm/src/lib.rs` (`DINOE_WASM_ABI_VERSION=6`, `BuildSpec.net_policy`, `add_net_allow`, pending len/copy, complete, next_wait_timeout_ns, expire_next_deadline, run_steps, status code 4 NetworkWait, fork error propagation, tests), `sdk/typescript/src/index.ts` (ABI 6, `RunStatus "network_wait"`, builder `allowTcp`, `runSteps`, pending/complete low-level APIs, codec parser/encoder, high-level `Sandbox.run({networkTransport})` async pump loop + deadline expiry, static `Sandbox.run` option, fork error read), create `sdk/typescript/src/network-types.ts` (transport interfaces/types), `sdk/typescript/src/network.ts` (`TcpTransport` using `node:net`, policy allowlist check, error mapping), `sdk/typescript/package.json` exports `./network`, version bump later Task 8, `sdk/typescript/test/sdk.test.ts` or new `network.test.ts`
- Test: `crates/dinoe-wasm/src/lib.rs` unit tests for exports/codec/limits; Bun tests with mock transport + real Node loopback server; default-deny test.

**Interfaces:**
- Consumes: core pending/completion/codec, `NetworkTransport` JS interface, WASM C ABI conventions (`dinoe_alloc`, `withBytes`, readBuffer, error slot).
- Produces:
  - Exports: `dinoe_sandbox_add_net_allow(handle, host_ptr, host_len, port) -> i32`; `dinoe_sandbox_network_pending_len(handle) -> i32`; `dinoe_sandbox_network_pending_copy(handle,dst,cap)->i32`; `dinoe_sandbox_network_complete(handle,ptr,len)->i32`; `dinoe_sandbox_run_steps(handle,max_steps:u32)->i32`; `dinoe_sandbox_next_wait_timeout_ns(handle)->f64` (-1 none); `dinoe_sandbox_expire_next_deadline(handle)->i32`; status code 4 = NetworkWait.
  - TS `SandboxBuilder.allowTcp(host, port)`; `DEFAULT_MAX_STEPS=10_000_000`; `Sandbox.pendingNetworkRequests()`, `Sandbox.completeNetworkRequest(completion)`, `Sandbox.runSteps(maxSteps)`, `Sandbox.run({networkTransport?, sliceSteps?})`; `NetworkTransport` interface `{ connect, send, recv, shutdownWrite, close }` promise per request; built-in `TcpTransport` (constructor allowed `{address,port}[]` + optional connect/io timeouts; uses `node:net`; enforces allowlist; maps Node error codes to NetError codes); SDK pump tracks submitted ids, applies completions, handles network_wait/step slices/deadlines/microtasks, returns RunResult (steps total, stdout/stderr, unsupported), throws on invalid completion/transport error.
  - SDK default-deny (no allowTcp -> EACCES no requests); low-level run returns `"network_wait"` if no transport; `fork` throws detail on live network; package subpath `./network`.
- [x] **Step 1: Write failing WASM unit tests and Bun tests** for ABI 6, builder allow validation/phase/error precedence, default-deny connect, codec roundtrip/validation parity, mock transport pump connect/refused/close, real loopback echo server with `net.elf` (connect/send/recv/shutdown/close), large-timeout timer chunking, static-run option forwarding, dispose cleanup, fork error live network, invalid completion errors. (Short 50 ms virtual-deadline expiry with a mock transport is covered by native `dinoe-net` `run_with_network` tests; `net.elf` also covers the 100 ms recv timeout.)
- [x] **Step 2: Run targeted tests** verify failures (WASM engine rebuild needed as part of test flow? Build release/debug wasm and embed).
- [x] **Step 3: Implement WASM exports and TS SDK/network module**; ensure browser-safe root (no static `node:*` import outside `network.ts`).
- [x] **Step 4: Run `cargo test -p dinoe-wasm`, wasm clippy, SDK typecheck/Bun tests; fix.**
- [x] **Step 5: Commit** `M3h2a: add WASM ABI 6 network pump and TypeScript SDK transport`.

### Task 7: Guest fixtures and real-Linux differential verification

**Files:**
- Create: `guest/programs/net.c` + `guest/fixtures/net.elf`, `netdeny.c`/`netdeny.elf`, `netwait.c`/`netwait.elf`, `netwaitall.c`/`netwaitall.elf`, `netfork.c`/`netfork.elf`, `netrcvtimeout.c`/`netrcvtimeout.elf`, `netlongtimeout.c`/`netlongtimeout.elf`; `guest/build.sh` already builds every `programs/*.c`; create test harnesses: `crates/dinoe-net/tests/net_fixture_contract.rs`, `crates/dinoe-net/tests/network_pump_contract.rs`, `crates/dinoe-net/tests/tcp_transport_contract.rs`, `crates/dinoe-cli/tests/network.rs`, `sdk/typescript/test/network.test.ts`; probe scripts under target/m3h-probe and research verification notes.
- Test: real Linux 6.8 arm64 Alpine 3.22 + Dinoe core/CLI/WASM differential.

**Interfaces:**
- Consumes: all net syscalls/options; host echo server protocol.
- Produces:
  - `net.elf <echo-port> <refused-port>`: deterministic checks for socket creation/poll/protocol errors, options matrix, unconnected names/errors/malformed sockaddr, blocking connect/peer name/local addr, send/recv source-name quirk/PEEK, 100 ms recv timeout EAGAIN, shutdown WR/EPIPE/EOF/poll, nonblocking connect + poll + write/read + SO_ERROR, refused blocking/nonblocking connect; prints `socket=1`, `options=1`, `unconnected=1`, `blocking=1`, `timeout=1`, `shutdown=1`, `nonblocking=1`, `refused=1`, `done=1`; exit 0 only if all pass. Identical stdout on real Linux and Dinoe (CLI + core/net transport; WASM via SDK Bun/Node-compatible `TcpTransport`).
  - Additional fixtures: `netdeny.elf` (default-deny EACCES, no requests), `netwait.elf` (low-level wait/completion/fork guard), `netwaitall.elf` (blocking MSG_WAITALL partial data + EOF), `netfork.elf` (guest `fork(2)` shares live TCP connection), `netrcvtimeout.elf` (50 ms virtual deadline expiry), `netlongtimeout.elf` (>2^31-1 ms timeout chunking). Kernel `net_contract` covers readv/writev, PEEK/WAITALL/timeout, name truncation and malformed completions.
  - Linux harness: Python echo server + closed port inside Docker container, runs `net.elf` on Alpine 3.22 arm64 root and uid 65534 with identical output; same fixture under Dinoe CLI with local Rust test server; core/net VM test with local `TcpTransport`; native fixture tests cover netwait/netdeny/netfork and `network_pump_contract` covers mock pump/stale/timeout/deadline expiry.
- [x] **Step 1: Write fixture C programs, compile via zig/guest build.sh, add failing fixture tests.**
- [x] **Step 2: Run tests, fix kernel/transport/SDK issues found by fixture.**
- [x] **Step 3: Run real Linux Alpine 3.22 differential root + uid 65534; compare fixture output exactly; record.**
- [x] **Step 4: Run all fixture paths (core manual pump/net transport, CLI, WASM SDK Bun `TcpTransport`, default-deny, netwaitall/netfork/netrcvtimeout/netlongtimeout) and full Rust/Bun tests.**
- [x] **Step 5: Commit** `M3h2a: add TCP client and default-deny guest fixtures with differential coverage`.

### Task 8: Version 0.14.0, docs/spec §21, release gates, independent review, push/CI

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `sdk/typescript/package.json`, version assertions, `README.md`, `sdk/typescript/README.md`, `docs/research/2026-12-24-m3h2a-host-mediated-tcp.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (status/roadmap/§21), plan.
- Rebuild release WASM (`wasm32-unknown-unknown`, size/imports/exports/ABI 6), embed SDK (`bun run scripts/build.ts --skip-cargo`), release CLI.

**Interfaces:**
- Consumes: all tasks; exact final counts/sizes.
- Produces: workspace/SDK 0.14.0; snapshot v12; WASM ABI 6 no imports; docs consistent; full gates; two independent reviewers (Rust kernel/security/snapshot/transport; integration/ABI/TS/docs/fixture) findings fixed with regressions; push/CI green.

- [x] **Step 1: Bump version 0.14.0** all manifests/lock/assertions; update snapshot/ABI/version references.
- [x] **Step 2: Rebuild release WASM, embed, release CLI; record size/imports/exports/ABI 6 and `dinoe --version`.**
- [x] **Step 3: Run full gates** fmt, clippy workspace native + wasm32 `-D warnings`, workspace tests, Bun typecheck/tests, CLI/WASM/core fixture smokes, real Alpine root+uid65534 fixture, default-deny, `git diff --check`.
- [x] **Step 4: Write/update research/README/SDK README/spec §21** with delivered scope, policy/determinism/snapshot/fork semantics, deviations (client-only, no bind/listen/DGRAM/DNS, EACCES policy, timeouts, packet quirks, named store/MCP), final test counts/size, probe evidence.
- [x] **Step 5: Independent review** (2 fresh subagents) with Review Focus; fix all findings with regression tests; rerun gates; final clean status; commit docs/review fixes.
- [x] **Step 6: Push `main`, watch GitHub Actions CI green; update plan delivery checkboxes + final commit/push/CI if needed; report concise Indonesian summary with evidence.** Delivered in commits `9f0d32a`/`28e8ae0`; CI run `51603328641` green (fmt/clippy native+wasm, 422 Rust tests, release WASM/CLI smoke, TS typecheck, 55 Bun tests).
