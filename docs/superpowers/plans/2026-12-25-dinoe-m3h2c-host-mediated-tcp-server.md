# M3h2c: Host-Mediated TCP Server/Listener Sockets and Inbound Policy — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: follow the plan task-by-task with checkboxes
> and independent review before push/CI. Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan.

**Goal:** Add guest-visible `AF_INET`/`AF_INET6` `SOCK_STREAM` TCP server/listener sockets
(`bind`/`listen`/`accept`/`accept4`) on Dinoe's deterministic host-mediated seam, with an
explicit default-deny exact-literal inbound policy, bounded accept queues, native/CLI/TS/
WASM integration, snapshot v14 live-state rejection, fixtures and real Linux differential
verification.

**Architecture:** `dinoe-kernel::net`/new `net_server.rs` extend the existing `NetSocket`
table with listener states, bounded accept queues and standing `TcpAccept` requests using
pre-allocated child socket ids; `NetworkPolicy` gains outbound/inbound rule direction and
`allow_tcp_inbound`; `NetworkRequest`/`NetworkCompletion`/codec gain `TcpListen` and
`TcpAccept` ops/tags plus `NetError::AddrInUse=13`. `dinoe-core` bumps snapshot v14 and
rejects live listener/accepted state; native `TcpTransport`/`HostTransport` and CLI gain
listener support and `--net-allow-tcp-inbound`; WASM ABI 8 adds the inbound builder export;
TypeScript gains matching codec/types, optional `NetworkTransport.listen`/`accept`,
`TcpTransport` listener support, `allowTcpInbound` and pump routing.

**Tech Stack:** Rust 1.96 (`#![forbid(unsafe_code)]` engine crates; existing WASM FFI
exception), AArch64 guest fixtures built with zig (`guest/build.sh`), TypeScript/Bun
1.3.14 (`node:net`, `node:dgram`), Docker arm64 Linux 6.8/Alpine 3.22.4 probes.

**Spec:** `docs/research/2026-12-25-m3h2c-host-mediated-tcp-server.md` and design
addendum §23 in `docs/superpowers/specs/2026-12-23-dinoe-design.md`.

## Global Constraints

- Apache-2.0 clean-room; `#![forbid(unsafe_code)]` on engine crates except the existing
  `dinoe-wasm` FFI; kernel never performs host socket/path/process/DNS calls; WASM stays
  0-import; MCP/named-store remain network-free/default-deny.
- Inbound policy is explicit default-deny exact canonical concrete literal local IPv4/IPv6
  `IP:PORT` + TCP, combined max 64 rules with outbound TCP/UDP; no DNS/hostnames/wildcards/
  CIDR/ranges/proxy/env; outbound and inbound rules do not cross-authorize. Kernel checks
  before host requests (`EACCES`); native/TS transports independently re-check and never
  bind wildcard/mapped/port 0; IPv6 listeners force `IPV6_V6ONLY=1`.
- No wildcard, mapped, link-local-scoped or port-0 listener binds; no unbound `listen`
  auto-bind; no bind+connect client local-source binding; UDP server ops stay
  `EOPNOTSUPP`; no `SO_REUSEPORT`; `SO_REUSEADDR` never permits two live guest listeners
  on one endpoint.
- Bounds: backlog clamped from `args[1] as u32` to 127, effective capacity `backlog+1`,
  hard accept queue 128; one pending `TcpAccept` per listener with pre-allocated child id;
  pending accepts reserve socket slots (`total_socket_count`); request budget 4096 with
  existing 3-request-per-host-attached reservation gated by `net_can_attach_host_socket()`;
  no unbounded allocations; malformed guest/host input errors without panics.
- Snapshot v14 rejects all live listener/listen-pending/queued/accepted/request/blocked
  `NetListen`/`NetAccept` state and v13 and earlier; unconnected TCP/UDP option sockets and
  full outbound+inbound policy roundtrip/fork byte-identically; guest `fork(2)` shares
  listener/accepted descriptors/queues.
- Version matrix: workspace/SDK **0.16.0**, snapshot **v14**, WASM ABI **8** (0 imports,
  72 exports measured), 128 syscalls unchanged, `DINOEFS` v3/manifest 2 unchanged.
- Final gates: fmt clean; workspace + wasm clippy `-D warnings`; workspace tests; Bun
  typecheck + tests; release WASM/CLI; real Alpine 3.22.4 root+uid65534 byte-identical
  differential; two independent read-only reviewers' findings fixed with regression tests;
  push/CI green before reporting completion.

## Review Focus

1. **Inbound policy/listener exposure bypass:** wildcard/mapped/port-0/AF_UNSPEC bind,
   outbound/inbound direction confusion, missing host policy double-check, IPv6 dual-stack
   leak (`set_only_v6` missing), listener created without an inbound rule, host-accepted
   local endpoint mismatch, crafted/deserialized policy admitting inbound UDP or invalid
   endpoints. (Tasks 1, 2, 4, 5)
2. **Accept queue/refcount/cleanup abuse:** closing a listener with queued children and a
   pending accept (Close ordering/preemptive Close(child)), stale/malformed `TcpAccept`
   completions, pre-allocated child id collision/wrap, queued `AcceptedPending` exposure
   via fd/epoll/waits, socket-slot/request-budget exhaustion causing `ENOBUFS`, accept
   `EFAULT` child consumption vs `EMFILE` queue preservation, active accepted child
   surviving listener close. (Tasks 2, 3, 4, 5)
3. **Blocking/readiness/timeout correctness:** blocking `listen` completion success/error
   and `EINTR` coherent `ListenPending`, blocking accept wake on completion/error/timeout,
   virtual `SO_RCVTIMEO` accept `EAGAIN` without restart across pump progress, listener
   poll/epoll masks (`POLLIN` only requested/queued, `POLLERR` on listener error), error
   consumption re-arming Accept, `NetworkWait` not spinning/deadlocking. (Tasks 2, 3, 6)
4. **Native/TS host lifecycle races:** Node auto-accepted sockets bounded per listener and
   excess dropped, listener close/rebind with active child, pending `listen`/`accept`
   cancellation on close/dispose, accepted child data-plane reuse, wrong-protocol requests
   fail closed, missing optional listener method / missing transport clear errors, Bun
   half-open caveat respected in differential fixtures. (Tasks 4, 5, 6)
5. **Snapshot/ABI/fixture/docs parity:** v14 live/crafted rejection + v13 rejection, ABI 8
   export phase/UTF-8/NULL/error parity and 0 imports/72 exports, Rust+TS codec exact
   op/tag/error/endpoint validation parity, fixture outputs byte-identical across Linux
   root/uid65534 and release CLI/native/WASM, exact test counts/WASM size/version docs.
   (Tasks 1, 3, 5, 6, 7)

---

### Task 1: Inbound policy direction, `AddrInUse`, protocol types and codec

**Files:**
- Modify: `crates/dinoe-kernel/src/net.rs`
- Modify: `crates/dinoe-kernel/src/net_codec.rs`
- Modify: `crates/dinoe-kernel/src/lib.rs` (re-exports)
- Test: unit tests in `net.rs`/`net_codec.rs`; `cargo test -p dinoe-kernel --lib`

**Interfaces:**
- Consumes: existing `NetworkPolicy`, `NetworkRule`, `NetworkProtocol`, `NetworkEndpoint`,
  `NetworkRequest`, `NetworkCompletion`, `NetError`, codec `Reader/put_endpoint/
  put_family/push_error_body`.
- Produces:
  ```rust
  pub enum NetworkDirection { Outbound, Inbound }
  pub struct NetworkRule { pub endpoint: NetworkEndpoint, pub protocol: NetworkProtocol, pub direction: NetworkDirection }
  impl NetworkPolicy {
      pub fn allow_tcp_inbound(self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError>;
      pub fn allows_tcp_inbound(&self, endpoint: NetworkEndpoint) -> bool;
  }
  pub const NET_LISTEN_MAX_BACKLOG: u16 = 127;
  pub enum NetError { /* existing */ AddrInUse } // code 13, errno AddrInUse
  pub struct AcceptedConnection { pub local: NetworkEndpoint, pub peer: NetworkEndpoint }
  pub enum NetworkRequest {
      /* existing 1..=9 */
      TcpListen { request_id: u64, socket_id: u64, endpoint: NetworkEndpoint, backlog: u16,
                  nodelay: bool, keepalive: bool, reuseaddr: bool }, // op 10
      TcpAccept { request_id: u64, socket_id: u64, accepted_socket_id: u64 }, // op 11
  }
  pub enum NetworkCompletion {
      /* existing */
      TcpListen { request_id: u64, result: Result<(), NetError> }, // tags 17/18
      TcpAccept { request_id: u64, result: Result<AcceptedConnection, NetError> }, // tags 19/20
  }
  ```
  `NetworkRequest::socket_id()` for `TcpAccept` returns listener `socket_id`;
  `NetworkRequest::op_code` returns 10/11; `NetworkCompletion::request_id` covers new
  variants. `NetworkRule` field order is `endpoint, protocol, direction` so existing
  same-endpoint TCP-before-UDP ordering is preserved and outbound sorts before inbound.
  Codec op 10 body: endpoint + little-endian u16 backlog + u8 flags (bit0 nodelay, bit1
  keepalive, bit2 reuseaddr). Op 11 body: little-endian u64 `accepted_socket_id`.
  Completions: tag 17 `TcpListenDone` + `u8 0`; 18 `TcpListenError` error body; 19
  `TcpAcceptDone` local endpoint + peer endpoint; 20 `TcpAcceptError` error body.

- [x] **Step 1: Write failing policy/error/codec tests.**
  Add unit tests asserting:
  - `NetworkPolicy::new().allow_tcp_inbound(127.0.0.1, 8080)` allows inbound only;
    `allows_tcp_inbound` is false for outbound `allow_tcp(127.0.0.1,8080)` and outbound
    `allows` is false for an inbound rule; `allow_udp` never authorizes inbound.
  - Combined 64 cap spans `allow_tcp`, `allow_udp`, `allow_tcp_inbound` (the 65th new rule
    returns `TooManyEntries`; duplicates are deduplicated and stay at 64); order is
    deterministic and inbound rules appear after outbound for the same endpoint/protocol.
  - `allow_tcp_inbound` rejects port 0, `0.0.0.0`, `::`, multicast, broadcast, IPv6
    link-local; accepts loopback/private explicit; `::ffff:127.0.0.1` canonicalizes to
    IPv4; `validate()` rejects crafted noncanonical/invalid endpoints and crafted
    `Inbound` + `Udp` rules.
  - `NetError::AddrInUse.code()==13`, `from_code(13)==Some(AddrInUse)`,
    `from_code(14)==None`, `errno()==Errno::AddrInUse`.
  - Codec request roundtrip for `TcpListen` (v4/v6 endpoints, backlog 0/127, all flag
    combinations, both ids) and `TcpAccept`; exact byte layout check for one TcpListen
    (op,u64 ids,family/address/port,u16 backlog,u8 flags) and TcpAccept (op,u64 ids,u64
    child); completion roundtrip for tags 17..20 including `AddrInUse` code 13; decode
    rejects backlog 128, flags `0x08`, trailing request/body bytes, zero/equal ids in
    TcpAccept, wildcard/mapped/port0/multicast/noncanonical TcpListen endpoints, AcceptDone
    endpoints with different families or invalid/mapped/wildcard/port0 values, error
    code 0/14, nonzero reserved byte, unknown tags; request batch worst-case IPv6 UdpSend
    bound still decodes/encodes as before.
  - Update existing `NetworkRule` literals/tests for the `direction` field.
- [x] **Step 2: Run tests to verify failure.**
  Run: `cargo test -p dinoe-kernel --lib net::tests net_codec::tests` (or exact module
  filters). Expected: compilation/test failures for missing variants/fields/methods.
- [x] **Step 3: Implement policy/error/types/codec.**
  Add `NetworkDirection`, extend `NetworkRule`/`NetworkPolicy`, implement
  `allow_tcp_inbound`/`allows_tcp_inbound`/validation, add `AddrInUse=13`,
  `AcceptedConnection`, request/completion variants and accessors, codec ops/tags and
  strict encode/decode validation; update codec module docs to ABI 8/ops 10-11/tags 17-20.
- [x] **Step 4: Run tests/clippy.**
  Run: `cargo test -p dinoe-kernel --lib` and
  `cargo clippy -p dinoe-kernel --all-targets -- -D warnings`. Expected: PASS/clean.
- [x] **Step 5: Commit.**
  `git add crates/dinoe-kernel/src/net.rs crates/dinoe-kernel/src/net_codec.rs crates/dinoe-kernel/src/lib.rs && git commit -m "M3h2c: add inbound policy, listener protocol types and codec"`

### Task 2: Kernel TCP server state machine, syscalls, queue, blocking, options and validation

**Files:**
- Create: `crates/dinoe-kernel/src/net_server.rs`
- Modify: `crates/dinoe-kernel/src/net.rs`, `socket.rs`, `process.rs`, `lib.rs`
- Test: create `crates/dinoe-kernel/tests/net_server_contract.rs`; extend
  `crates/dinoe-kernel/tests/net_contract.rs` / `net_udp_contract.rs` where shared behavior
  changes; unit validation tests in `net_server.rs`/`net.rs`.

**Interfaces:**
- Consumes: Task 1 types/codec; existing `NetSocket` table, `FdEntry::NetSocket`,
  `release_net_socket_ref`, `complete_network_request`, `net_enqueue_due_requests`,
  `net_socket_poll_revents`, `net_sys_sockname`, `net_sys_setsockopt/getsockopt`,
  `net_socket_send_io/recv_io`, `BlockReason` pin/wakeup machinery.
- Produces:
  ```rust
  // net.rs
  pub enum NetState { /* existing */ Bound, ListenPending { request_id: u64 }, Listening,
                      ListenFailed { error: NetError }, AcceptedPending }
  pub struct PendingAccept { pub request_id: u64, pub child_socket_id: u64 }
  // NetSocket new fields:
  pub listen_backlog: u16, pub accept_queue: VecDeque<u64>,
  pub pending_accept: Option<PendingAccept>, pub listener_error: Option<NetError>
  // process.rs
  BlockReason::NetListen { sock: u64 }
  BlockReason::NetAccept { sock: u64, deadline: Option<u64> }
  // Kernel methods (net_server.rs; socket.rs dispatches NetSocket fd to these before AF_UNIX logic)
  pub(crate) fn net_sys_bind(&mut self, id: u64, args: [u64; 6], mem: &mut GuestMemory) -> Result<SyscallReply, Errno>;
  pub(crate) fn net_sys_listen(&mut self, id: u64, args: [u64; 6]) -> Result<SyscallReply, Errno>;
  pub(crate) fn net_sys_accept(&mut self, id: u64, args: [u64; 6], mem: &mut GuestMemory, with_flags: bool) -> Result<SyscallReply, Errno>;
  pub(crate) fn net_maybe_enqueue_accept(&mut self, id: u64);
  pub(crate) fn net_listen_wake_ready(&self, id: u64) -> bool;
  pub(crate) fn net_accept_wake_ready(&self, id: u64) -> bool;
  pub(crate) fn net_listener_poll_revents(&self, socket: &NetSocket, events: i16) -> i16;
  pub(crate) fn net_pending_accept_slots(&self) -> usize;
  ```
  `Kernel::total_net_socket_count()` = AF_UNIX sockets + network sockets +
  pending-accept slots, used by every socket-allocation check and validation. New
  `net_sys_bind` behavior: `Datagram` returns `EOPNOTSUPP`; otherwise fresh Unconnected
  stream only; parse/copy declared length
  signed-32-bit 0..=128/full copy; v4/v6 family and minimum lengths; AF_UNSPEC rejected
  `EAFNOSUPPORT`; concrete native-family endpoint + `allows_tcp_inbound` else `EACCES`;
  conflict across `Bound/ListenPending/ListenFailed/Listening` else `EADDRINUSE`; set
  `Bound`, local, force IPv6 `v6only=true`. `net_sys_listen`: unbound `EINVAL`, Datagram
  `EOPNOTSUPP`, Listening updates backlog return 0, ListenFailed returns error once to
  Bound, ListenPending blocks, Bound emits `TcpListen` (clamped backlog, flags from current
  options), sets `ListenPending`/`host_attached`, blocks on `NetListen`; completion
  success -> `Listening` + arm Accept; error -> `ListenFailed{error}` + `host_attached=false`.
  `net_sys_accept`: fd lookup (`EBADF`), accept4 flags `EINVAL`, Datagram `EOPNOTSUPP`,
  state checks/listener error/timeout/nonblock/blocking as spec §23.1; allocate fd before
  popping; Linux sockaddr output/fault consume/drop; child flags/options/nonblock;
  transition to Connected, arm Recv/Accept. Add `net_server.rs` listener validation,
  listener completion handling, listener close/queue cleanup and request-budget/socket-slot
  helpers; wire `net.rs` request accessors/validation/release/poll/enqueue/options/
  getsockname/SO_ERROR/SO_ACCEPTCONN/v6only restrictions; wire `lib.rs`
  module/block-ref/wakeup/waiter/deadline/release-fd rescan.
- [x] **Step 1: Write failing kernel contract tests.**
  In `net_server_contract.rs` cover:
  - **Bind parsing/policy/state:** fresh defaults; `bind` NULL/len 0/2/16/129, nonnull
    len 1/2/15/16/17/128/129, page-crossing full declared copy fault; v4/v6 family/length
    matrix; AF_UNSPEC `EAFNOSUPPORT`; wildcard/port0/mapped/unlisted policy `EACCES`;
    allowed nonlocal literal becomes Bound then `TcpListen` error `AddrNotAvail` ->
    ListenFailed -> retry `EADDRNOTAVAIL` -> Bound; duplicate guest bind `EADDRINUSE`
    (both reuse flags still conflict); bind after listen/connected `EINVAL`; v6 bind
    forces v6only true, `setsockopt(IPV6_V6ONLY)` after bind/listen `EINVAL`.
  - **Listen/blocking:** unbound `EINVAL`, dgram `EOPNOTSUPP`, connected `EINVAL`;
    backlog clamp `-1`/`0xffff` -> 127, `0` -> 0, `>127` -> 127; blocking `listen` returns
    Blocked/`NetListen`, pending `TcpListen` request fields exact, completion success sets
    Listening and arms `TcpAccept`, completion error wakes retry with mapped errno then
    Bound; repeated listen updates backlog only; duplicate `listen` while pending waits
    same request; signal/EINTR leaves pending coherent (if harness supports); request
    budget/attachment cap returns `ENOBUFS`; stale/wrong TcpListen completion rejected.
  - **Accept queue/backlog/refcounts:** completing `TcpAccept` creates one
    `AcceptedPending` child with `refs=1`, local/peer/options inherited, queued in FIFO,
    not exposed via fd; next Accept armed only while queue.len()<capacity (backlog+1) and
    slot/budget available; queue capacity 1 for backlog 0, 2 for backlog 1, etc.; repeat
    listen shrink does not drop queued entries; accepted child fd transfer keeps refs=1;
    poll/epoll listener masks (fresh/Bound/ListenPending/Listening empty/queued/listener
    error/ListenFailed) exactly match probes; nonblocking accept empty `EAGAIN`; blocking
    accept blocks/wakes on completion and `AcceptError`; SO_RCVTIMEO virtual deadline
    expiry returns `EAGAIN` without restarting deadline across unrelated completions;
    accept4 flags/fd flags/cloexec/nonblock independent of listener; output sockaddr rules
    (NULL addr ignores bad lenptr/leaves len; nonNULL addr + NULL/bad lenptr `EFAULT`;
    cap 0/1/7/15/16/128 prefix/outlen/untouched tail); `EFAULT` drops child (next accept
    EAGAIN + `Close(child)` pending) while fd exhaustion (`EMFILE` via filled fd table)
    leaves queue intact; consumer closed/reset queued child accepted with EOF/ECONNRESET.
  - **Lifecycle/cleanup/reservations:** listener close cancels pending TcpAccept/Listen,
    queues Close(listener) then preemptive Close(pending child) then Close(each queued
    child) in id order; active Connected accepted child survives listener close and
    streams data; child close only closes child; queued child cannot be referenced by
    fd/epoll/blocked wait (validation corruption tests for duplicate/too-large pending
    child ids, wrong queue child state, refs mismatch, missing request); pending accept
    reserves max_sockets slot; close frees and re-arms due Accept; capacity loop near 4096
    yields ENOBUFS but cleanup fits reservations; malformed/stale/wrong-kind AcceptDone/
    ListenDone rejected without mutation.
  - **Operations/options/names/completions:** listener connect `EISCONN`, send
    `EPIPE`/SIGPIPE behavior, recv `ENOTCONN`, shutdown RD 0 side-effect-free vs WR/RDWR
    `ENOTCONN`, getpeername `ENOTCONN`, getsockname; SO_TYPE/DOMAIN/PROTOCOL/
    SO_ACCEPTCONN transitions, SO_ERROR consumption of ListenFailed/listener_error re-arms
    accept, fixed buffers, stored/inherited options/timeouts, v6 names; accepted child
    Connected data plane send/recv/shutdown/close; guest fork/dup listener refs/queue;
    UDP bind/listen/accept unchanged `EOPNOTSUPP`; existing TCP client/UDP tests green.
- [x] **Step 2: Run failing tests.** Run `cargo test -p dinoe-kernel --test
  net_server_contract`; expected missing methods/compile failures.
- [x] **Step 3: Implement state machine in `net_server.rs` and wire hooks.**
  Implement in small commits if useful: (a) states/fields/helpers + bind/listen;
  (b) accept queue/completions/validation; (c) blocking/timeouts/poll/options/cleanup.
  Keep `net.rs` exhaustive matches updated and maintain existing comments/docs.
- [x] **Step 4: Run kernel/full workspace tests and clippy.**
  Run `cargo test -p dinoe-kernel`, then `cargo clippy -p dinoe-kernel --all-targets --
  -D warnings`. Expected: PASS/clean, including existing `net_contract`,
  `net_udp_contract`, `socket_contract`.
- [x] **Step 5: Commit.**
  `git add crates/dinoe-kernel/src/net.rs crates/dinoe-kernel/src/net_server.rs crates/dinoe-kernel/src/socket.rs crates/dinoe-kernel/src/process.rs crates/dinoe-kernel/src/lib.rs crates/dinoe-kernel/tests/net_server_contract.rs && git commit -m "M3h2c: add deterministic host-mediated TCP listener sockets and syscalls"`

### Task 3: Core snapshot v14 and pump/wait/fork behavior

**Files:**
- Modify: `crates/dinoe-core/src/lib.rs`
- Test: core unit tests in `crates/dinoe-core/src/lib.rs` (and existing core test modules
  as appropriate).

**Interfaces:**
- Consumes: Task 1/2 `NetworkPolicy`, `NetworkRequest`, `NetworkCompletion`,
  `BlockReason::NetListen/NetAccept`, kernel `validate_network_snapshotable/state`.
- Produces: `SNAPSHOT_VERSION = 14`; re-export `AcceptedConnection` and any needed new
  network types from `dinoe_core`; validation loop accepts new blocked reasons only when
  socket state matches (`NetListen` requires `ListenPending`; `NetAccept` requires
  `Listening` or `ListenPending`, deadline optional) and rejects them on snapshot/fork;
  snapshot blob v14; all actions/complete_network_request APIs unchanged.
- [x] **Step 1: Write failing core tests.**
  Assert:
  - Unconnected TCP/UDP sockets with stored options + policy containing outbound TCP/UDP
    and inbound TCP rules snapshot/fork roundtrip byte-identically and validate.
  - `SNAPSHOT_VERSION==14`; v13/v12 blobs rejected with unsupported version; crafted v14
    dirty blobs for each live listener state (`Bound`, `ListenPending`, `Listening` with
    queue/pending/error, `ListenFailed`, `AcceptedPending`), queue child exposure, pending
    accept id, listener error, pending `TcpListen`/`TcpAccept`/Close tombstone, blocked
    `NetListen`/`NetAccept`, and live host-attached accepted child are rejected on
    restore/fork/snapshot validation.
  - Manual pump flow: blocking `listen` returns `RunStatus::NetworkWait`, `TcpListen`
    completion wakes listen 0, listener arms `TcpAccept`, blocking accept returns
    `NetworkWait`, `TcpAccept` completion creates accepted child/returns fd, accepted
    Send/Recv flow works; `AcceptError` returns errno and re-arms after consumption; accept
    `SO_RCVTIMEO` deadline via `next_wait_deadline_ns`/`expire_next_deadline` yields
    `EAGAIN` and doesn't restart; close listener drains Close(listener)+Close(child)
    requests via pump without leaks; guest fork(2) sharing listener/accepted descriptors
    shares queue/refcounts (use existing fork fixture pattern or new fixture in Task 6).
  - Existing M3h2a/M3h2b core tests stay green (update snapshot version constants/blobs).
- [x] **Step 2: Run failing tests.** `cargo test -p dinoe-core`; expected failures for
  version/validation.
- [x] **Step 3: Implement snapshot v14 and validation mirrors.**
  Bump constant, re-exports, core validation match arms for new BlockReasons/states,
  ensure fork/snapshot error messages clear; update version assertions.
- [x] **Step 4: Run core + workspace tests/clippy.**
  `cargo test -p dinoe-core` and `cargo clippy -p dinoe-core --all-targets -- -D warnings`;
  expected PASS/clean.
- [x] **Step 5: Commit.**
  `git add crates/dinoe-core/src/lib.rs && git commit -m "M3h2c: add snapshot v14 and listener pump validation"`

### Task 4: Native `TcpTransport` listeners, `HostTransport` routing and CLI flag

**Files:**
- Modify: `crates/dinoe-net/src/tcp.rs`, `crates/dinoe-net/src/lib.rs`,
  `crates/dinoe-cli/src/main.rs`
- Test: `crates/dinoe-net/tests/tcp_transport_contract.rs` (listener cases),
  `crates/dinoe-net/src/lib.rs` unit/HostTransport tests, `crates/dinoe-cli/tests/network.rs`
  (or new `network_server.rs`); fixture smoke wiring completed in Task 6.

**Interfaces:**
- Consumes: `NetworkTransport` trait (`submit/poll` unchanged), `NetworkPolicy::
  allows_tcp_inbound`, `NetworkRequest::{TcpListen,TcpAccept}`, `NetworkCompletion::{
  TcpListen,TcpAccept}`, `NetError::AddrInUse`, `HostTransport` composite.
- Produces:
  ```rust
  // dinoe-net/src/lib.rs
  pub fn policy_from_allow_literals_with_inbound<'a, 'b, 'c>(
      tcp_specs: impl IntoIterator<Item = &'a str>,
      udp_specs: impl IntoIterator<Item = &'b str>,
      inbound_tcp_specs: impl IntoIterator<Item = &'c str>,
  ) -> Result<NetworkPolicy, String>;
  // existing policy_from_allow_literals_with_udp delegates with empty inbound
  ```
  `TcpTransport` listener map (`Listener { socket, endpoint, pending_accept,
  nodelay, keepalive }` internal), nonblocking `TcpListen` submit (create/bind/listen exact
  endpoint, `set_only_v6(true)` for IPv6, `set_reuse_address` if requested, policy/backlog
  validation, errors close partial socket, complete done/error), `TcpAccept` submit/poll
  (register one pending accept, retry nonblocking accept, accepted stream inserted into
  existing `connections` keyed by `accepted_socket_id`, apply nodelay/keepalive, validate
  canonical local/peer and local==listener endpoint, complete done/error), `Close` handles
  listeners/pending accepts/children without touching active children, `poll`/pending work
  includes accepts; `HostTransport::submit` routes `TcpListen`/`TcpAccept` to TCP;
  CLI repeatable `--net-allow-tcp-inbound IP:PORT` parsed via
  `policy_from_allow_literals_with_inbound` alongside `--net-allow`/`--net-allow-udp`
  (combined cap 64; error messages name flag/endpoint/limit), help text updated,
  HostTransport uses combined policy when non-empty.
- [x] **Step 1: Write failing native/CLI tests.**
  In transport tests assert: denied/unlisted inbound request completes TcpListen
  `Err(Denied)` with no OS listener; wildcard/mapped/port0/wrong-family/backlog-128
  requests fail; valid loopback listener completes Done; std `TcpStream` connects; TcpAccept
  returns exact local/peer endpoints and accepted connection Send/Recv/ShutdownWrite/Close
  works; duplicate live listener returns `AddrInUse`; Close listener while accept pending
  drops pending/queued host state; Close listener leaves active accepted connection usable;
  Close listener then rebind same port after Close processed succeeds; IPv6 `::1` listener
  works when available and rejects v4; UDP/wrong-protocol request to TcpTransport fails
  closed; HostTransport routes both protocols and exposes policy. CLI tests assert flag
  parse/help/repeatable/literal IPv4+[IPv6]/port1..65535 rejections, combined 64 cap across
  `--net-allow`/`--net-allow-udp`/`--net-allow-tcp-inbound`, default deny, transport built
  for inbound-only policy; fixture run test added Task 6.
- [x] **Step 2: Run failing tests.** `cargo test -p dinoe-net --test
  tcp_transport_contract` and `cargo test -p dinoe-cli --test network` (or server test);
  expected compile/assertion failures.
- [x] **Step 3: Implement native transport, HostTransport routing and CLI flag.**
  Use safe `socket2` APIs; no unsafe; map `EADDRINUSE`->`AddrInUse`, `EACCES/EPERM`->
  `Denied`, `EADDRNOTAVAIL`->`AddrNotAvail`; handle `Close` for unknown/pending ids
  idempotently; `Drop` closes map entries. Update exhaustive `NetworkRequest` matches in
  `TcpTransport`/`UdpTransport`/`HostTransport` and tests; CLI parser shares 64-rule
  combined policy limit.
- [x] **Step 4: Run tests/clippy.** `cargo test -p dinoe-net -p dinoe-cli` and clippy on
  both; expected PASS/clean.
- [x] **Step 5: Commit.**
  `git add crates/dinoe-net/src/tcp.rs crates/dinoe-net/src/lib.rs crates/dinoe-cli/src/main.rs crates/dinoe-net/tests/tcp_transport_contract.rs crates/dinoe-cli/tests/network.rs && git commit -m "M3h2c: add native TCP listener transport and CLI inbound policy"`

### Task 5: WASM ABI 8 and TypeScript SDK server transport/pump

**Files:**
- Modify: `crates/dinoe-wasm/src/lib.rs`
- Modify: `sdk/typescript/src/network-types.ts`, `network.ts`, `index.ts`
- Test: WASM unit tests in `crates/dinoe-wasm/src/lib.rs`; TS tests in
  `sdk/typescript/test/network.test.ts` (or new `server.test.ts`)

**Interfaces:**
- Consumes: Task 1/3/4 kernel/core types, `NetworkPolicy::allow_tcp_inbound`, codec ops
  10/11 tags 17..20 error 13.
- Produces:
  - WASM `DINOE_WASM_ABI_VERSION = 8`; export
    `pub unsafe extern "C" fn dinoe_sandbox_add_net_allow_tcp_inbound(handle: u32,
    host_ptr: *const u8, host_len: u32, port: u32) -> i32` using shared builder phase/
    UTF8/NULL/port/error semantics calling `allow_tcp_inbound`; existing exports unchanged.
  - TS types:
    `NetErrorCode = 1|...|13`;
    `NetworkListenRequest { kind:"listen"; requestId; socketId; family:4|6; address:string;
    port:number; backlog:number; nodelay:boolean; keepalive:boolean; reuseaddr:boolean }`;
    `NetworkAcceptRequest { kind:"accept"; requestId; socketId; acceptedSocketId:number }`;
    `NetworkAcceptResult { localAddress:string; localPort:number; peerAddress:string;
    peerPort:number }`; `NetworkCompletion` adds `listen_ok`, `listen_error`,
    `accept_ok` (local+peer address/port), `accept_error`; parser ops 10/11 with
    endpoint/backlog<=127/flags bits0..2/ids distinct validation; encoder tags 17..20
    with endpoint/family/error validation; `NetworkTransport` optional `listen?(request):
    Promise<void>` and `accept?(request): Promise<NetworkAcceptResult>`.
  - `TcpTransportOptions.allowedInbound?: readonly (NetworkAllowEntry|string)[]`;
    `TcpTransport implements NetworkTransport` with `listen`/`accept` (node:net Server,
    IPv6 `ipv6Only:true`, exact literal host/port, backlog, bounded per-listener queue
    max `backlog+1`, excess destroy, pending state, accepted sockets in `#sockets`,
    synchronous close listener handling, dispose); `Sandbox.Builder.allowTcpInbound(
    host,port): this`, `SandboxRunOptions.networkTcpInboundAllows?`, builder create sends
    WASM inbound export; `Sandbox.run` tcpDispatch routes listen/accept with clear
    missing-transport/missing-method errors; close draining includes listener/child close.
- [x] **Step 1: Write failing WASM/TS tests.**
  WASM: ABI version 8 assertion; export exists; phase precedence (after build -> wrong
  phase and error slot unchanged), NULL/UTF-8/port0/hostname/wildcard/mapped/invalid
  endpoint/cap duplicate behavior mirroring UDP tests; combined 64 rule cap with TCP/UDP
  adds; build with inbound policy succeeds; zero imports/72 exports checked at build step.
  TS: codec parse/encode roundtrips for ops 10/11/tags 17..20/error13; malformed
  endpoint/backlog/flags/ids/family mismatch/trailing/error rejected; builder
  allowTcpInbound/static option forwarding; mock transport pump blocking listen/accept
  completions, accept error, close listener/child drain, missing network transport and
  missing optional listen/accept methods clear DinoeError; real `TcpTransport` loopback
  server tests: policy denial without host listener, wildcard/mapped/port0 rejection,
  listen/accept/data-plane echo v4, IPv6 ::1 when available, duplicate port
  `EADDRINUSE`->code13, queued accepted sockets bounded/excess destroyed, listener close
  with pending accept/queued sockets cleanup, active child survives listener close,
  immediate close/rebind same port, dispose cleanup, `openSockets`/listener diagnostics if
  added.
- [x] **Step 2: Run failing tests.** `cargo test -p dinoe-wasm` and, after rebuilding WASM
  if needed, `cd sdk/typescript && bun run typecheck && bun test test/network.test.ts`;
  expected compilation/test failures.
- [x] **Step 3: Implement WASM export, TS codec/types/router/transport/builder.**
  Keep root browser-safe (no `node:*` imports outside `network.ts`); follow UdpTransport
  pending-token/cancellation patterns to avoid open/close races; close listener does not
  await active child close callback; map Node error codes including EADDRINUSE 13.
- [x] **Step 4: Rebuild/embed WASM, run typecheck/tests/clippy.**
  Run `cd sdk/typescript && bun run scripts/build.ts` (rebuilds cargo wasm release and
  embeds), `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`,
  `bun run typecheck`, `bun test test/network.test.ts`; expected clean/pass and release
  WASM ABI8/0 imports/72 exports recorded for Task 7.
- [x] **Step 5: Commit.**
  `git add crates/dinoe-wasm/src/lib.rs sdk/typescript/src/network-types.ts sdk/typescript/src/network.ts sdk/typescript/src/index.ts sdk/typescript/test/network.test.ts && git commit -m "M3h2c: add WASM ABI 8 and TypeScript TCP listener transport"`

### Task 6: Guest server fixtures and real Linux differential verification

**Files:**
- Create: required fixtures `guest/programs/netserver.c`,
  `guest/programs/netserver6.c`, `guest/programs/netserverdeny.c`,
  `guest/programs/netservertimeout.c`, `guest/programs/netserverfork.c`; rebuild/commit
  `guest/fixtures/*.elf`
- Test: `crates/dinoe-net/tests/tcp_fixture_contract.rs` (new or extend),
  `crates/dinoe-cli/tests/network.rs`, `sdk/typescript/test/network.test.ts`
- Probe harness: add scripts/outputs under git-ignored `target/m3h2c-probe/`; update
  research doc verification §6 after runs.

**Interfaces:**
- Consumes: Task 2-5 guest syscall surface/transports/policy/CLI/WASM/TS.
- Produces: deterministic fixtures taking ports as argv (`netserver.elf <port>` IPv4,
  `netserver6.elf <port>` IPv6, `netserverdeny.elf <port>` default-deny,
  `netservertimeout.elf <port>` virtual accept timeout, `netserverfork.elf <port>` guest
  fork-shared listener); outputs only `check=1/0` lines so Linux/native/CLI/WASM outputs
  are byte-identical. IPv4 fixture
  covers: socket/bind/getsockname/bind-conflict; listener option get/set; SO_ACCEPTCONN;
  listen/repeat listen; poll empty; nonblocking accept EAGAIN; client connect + poll
  POLLIN; accept4 flags/fd flags/peer/local names/inherited options; bidirectional data;
  FIFO queued connections; accept address NULL/cap rules; accept invalid flags/fresh/
  bound/dgram errors; listener connect/send/recv/shutdown/getpeername errors; active
  accepted child survives listener close; accept timeout helper; default-deny separately.
  IPv6 fixture covers v6 bind ::1 forces v6only=1, setsockopt after bind EINVAL, v6
  listen/accept names, v4 refusal. `netserverdeny.elf` checks inbound-less bind `EACCES`,
  unbound listen `EINVAL`, UDP server ops unchanged and prints `deny=1`/`done=1`.
  `netservertimeout.elf` sets listener `SO_RCVTIMEO` and asserts deterministic `EAGAIN`
  through the pump; `netserverfork.elf` forks a guest process sharing the listener and
  verifies both processes accept queued connections/queue refcounts without corruption.
  Harness runs real Alpine root+uid65534 and Dinoe core/native transport, release CLI
  (`--net-allow 127.0.0.1:PORT --net-allow-tcp-inbound 127.0.0.1:PORT`; IPv6 equivalent
  `[::1]:PORT`), and WASM/Bun `TcpTransport` with `allowed` + `allowedInbound`.
- [x] **Step 1: Write fixtures and failing fixture tests.**
  Build with `cd guest && ./build.sh` (zig); add Rust tests invoking fixtures under
  core+`NetworkPump(TcpTransport)`/native/CLI and TS tests under Bun `TcpTransport`; add
  default-deny assertions (zero pending requests for empty policy and outbound-only
  rule). For `netserverdeny` with empty policy, assert `deny=1`/`done=1` and no
  unsupported syscalls.
- [x] **Step 2: Fix issues found by fixtures; rerun native/CLI/WASM tests.**
  Run `cargo test -p dinoe-net -p dinoe-cli` and `cd sdk/typescript && bun test`; expected
  PASS. Confirm existing `net.elf`/`netudp.elf` differential/fixture tests remain green.
- [x] **Step 3: Run real Linux Alpine differential.**
  In Docker arm64 `python:3.11-alpine3.22` with `--security-opt apparmor=unconfined`
  (root and uid 65534), run `netserver.elf` and `netserver6.elf` with free loopback ports
  and compare exact stdout with release CLI and WASM/Bun outputs; `diff` must be empty and
  exit code 0. Record outputs under `target/m3h2c-probe/`.
- [x] **Step 4: Update fixture/research notes and commit.**
  Commit new sources/ELFs and tests:
  `git add guest/programs/netserver*.c guest/fixtures/netserver*.elf crates/dinoe-net/tests/tcp_fixture_contract.rs sdk/typescript/test/network.test.ts crates/dinoe-cli/tests/network.rs && git commit -m "M3h2c: add TCP server fixtures and Linux differential coverage"`

### Task 7: Version 0.16.0, docs/spec finalization, release gates, reviews, push/CI

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `sdk/typescript/package.json`, version assertions in
  CLI/MCP/WASM tests, `README.md`, `sdk/typescript/README.md`,
  `docs/research/2026-12-25-m3h2c-host-mediated-tcp-server.md`,
  `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§23/status/roadmap), this plan.

**Interfaces:**
- Consumes all prior tasks; produces final 0.16.0/snapshot v14/ABI 8 docs and evidence.
- [x] **Step 1: Bump workspace/SDK 0.16.0 and version assertions.**
  Update Cargo versions/dependency versions, lockfile, package.json, CLI/MCP/WASM version
  tests, snapshot/ABI references; keep 128 syscalls and DINOEFS v3/manifest 2.
- [x] **Step 2: Rebuild release artifacts and run release smokes.**
  `cargo build --release -p dinoe-cli`, `cd sdk/typescript && bun run scripts/build.ts`;
  record release WASM bytes/imports/exports/ABI, CLI `--version`, fixture output for
  native/core/CLI/WASM and Alpine root/uid65534; inspect wasm imports via `wasm-tools`
  or existing count method (0 imports, 72 exports, ABI 8).
- [x] **Step 3: Run complete gates.**
  `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`;
  `cargo test --workspace`; `cd sdk/typescript && bun run typecheck && bun test`;
  release CLI/WASM fixture smokes; Alpine differential root+uid65534 byte-identical;
  `git status --short` clean after commit. Fix any failure before proceeding.
- [x] **Step 4: Update docs/research/spec §23 verification and plan checkboxes.**
  Replace planned counts/verification language with exact measured test totals, WASM
  bytes, exports, release CLI version, snapshot/ABI, fixture outputs, review findings/fixes
  and CI run references; mark §23 implemented (0.16.0) and roadmap/status lines current;
  update README/SDK README flags/API/examples/deviations; tick this plan's checkboxes.
- [x] **Step 5: Independent read-only reviews.**
  Dispatch two fresh read-only subagents: (1) kernel/policy/state machine/refcounts/
  cleanup/snapshot; (2) native/TS/CLI/WASM/ABI/fixtures/docs. For every concrete finding,
  fix with a regression test, rerun all gates, record finding/severity/fix in research §7
  and spec §23.3, commit.
- [x] **Step 6: Push main and verify CI.**
  Commit docs/review fixes, push `main`, watch GitHub Actions CI to green (record run id/
  time in docs), update plan delivery checkboxes/final commit/push if docs changed, then
  report concise Indonesian summary with evidence and no unaddressed findings.
  - Review-fix commit pushed to `main`: `7ae56fe1070bbc982d339363adae0d9a8324c774`.
  - GitHub Actions CI run `51663031208` (push of `7ae56fe`) completed success at
    `2026-12-24T20:42:25Z` (2026-12-25 03:42 +07:00):
    https://github.com/mavec-ai/dinoe/actions/runs/51663031208 — `rust-and-sdk` passed all
    steps (fmt, native+wasm clippy, workspace tests, release WASM/CLI builds, CLI smoke,
    Bun typecheck, SDK tests).
  - This docs-only follow-up commit records the CI run and is pushed to `main`; its CI run
    is verified green before final delivery.
