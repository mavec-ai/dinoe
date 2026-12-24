# M3h2d: Host-Mediated UDP Server Sockets and Explicit Inbound UDP Policy — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: follow the plan task-by-task with checkboxes
> and independent review before push/CI. Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan.

**Goal:** Add guest-visible `AF_INET`/`AF_INET6` `SOCK_DGRAM` UDP server sockets (`bind`) on
Dinoe's deterministic host-mediated seam, with explicit default-deny exact-literal inbound
UDP policy, bounded learned-peer reply semantics, synchronous host bind error reporting,
bounded deterministic queues/validation, native/CLI/TS/WASM integration, snapshot v15
live-state rejection, fixtures and real Linux differential verification.

**Architecture:** `dinoe-kernel` extends the existing `NetSocket`/UDP table with explicit
`inbound_bound`/`bind_request`/`learned_peers`/`udp_bind_error` state and a blocking host
`UdpBind` request (op 12, tags 21/22). `NetworkPolicy` gains inbound UDP rules sharing the
64-rule bound. Native `UdpTransport`/`HostTransport` and CLI `--net-allow-udp-inbound`
implement host bind + policy double-check + inbound source/reply filtering. WASM ABI 9 adds
`dinoe_sandbox_add_net_allow_udp_inbound`; TypeScript adds codec/pump/optional
`DatagramTransport.bind?`, built-in `UdpTransport` allowlist/bind/learned peers,
`allowUdpInbound`/`networkUdpInboundAllows`. Core bumps snapshot v15.

**Tech Stack:** Rust 1.96 (`#![forbid(unsafe_code)]` engine crates; existing WASM FFI
exception), AArch64 guest fixtures built with zig (`guest/build.sh`), TypeScript/Bun 1.3.14
(`node:dgram`), Docker arm64 Linux Alpine 3.22.4 probes/differential.

**Spec:** `docs/research/2026-12-25-m3h2d-host-mediated-udp-server.md` and design addendum
§24 in `docs/superpowers/specs/2026-12-23-dinoe-design.md`.

## Global Constraints

- Apache-2.0 clean-room; `#![forbid(unsafe_code)]` on engine crates except existing
  `dinoe-wasm` FFI; kernel never performs host socket/path/process/DNS calls; WASM stays
  0-import; MCP/named-store remain network-free/default-deny.
- Inbound UDP policy is explicit default-deny exact canonical concrete literal local IPv4/
  IPv6 `IP:PORT` + UDP, combined max 64 rules with outbound TCP/UDP and inbound TCP; no
  DNS/hostnames/wildcards/mapped/link-local/multicast/broadcast/CIDR/ranges/port-0/proxy/
  env; inbound/outbound rules never cross-authorize; kernel and host transports both check.
- UDP `listen`/`accept`/`accept4` remain `EOPNOTSUPP`; `accept4` invalid flags `EINVAL`
  precedence preserved. No UDP accept queue.
- UDP `bind` is synchronous host-mediated: shared parser with M3h2c + parser ordering fix;
  kernel-only parse/policy/conflict/reservation then blocking `UdpBind`; host
  `EADDRINUSE`/`EADDRNOTAVAIL` surface synchronously; IPv6 concrete success forces
  `IPV6_V6ONLY=1` (failed bind preserves prior value); live guest endpoint conflicts
  `EADDRINUSE` regardless of `SO_REUSEADDR`; host UDP bind never enables reuse sharing;
  `SO_REUSEPORT` unsupported; TCP/UDP endpoints independent.
- Source/reply semantics: inbound-bound sockets receive any valid canonical remote source
  (peer-filtered when connected); reply sends allowed for outbound-policy destinations or
  bounded learned peers (kernel 64, host 128, FIFO-unique); non-inbound auto-open clients
  retain M3h2b exact source policy; connect requires outbound policy; disconnect keeps
  bound local endpoint/port (documented M3h2b deviation).
- Deterministic bounds: socket count shared with pending attachments; request budget 4096
  using existing 3-slot host reservation and `net_can_attach_host_socket()` gates bind;
  close cancels pending bind + cleans up host; kernel UDP queues 32/64 KiB and payload
  limits unchanged; no unbounded allocations, malformed guest/host input errors without
  panics.
- Snapshot v15 rejects all live UDP bind/bound/learned/bind-error/request/blocked-`NetBind`
  state and v14/earlier; unconnected sockets + full 4-kind policy roundtrip/fork
  byte-identically; guest `fork(2)` shares bound descriptors/learned peers.
- Version matrix: workspace/SDK **0.17.0**, snapshot **v15**, WASM ABI **9** (0 imports,
  expected 73 exports measured), 128 syscalls, `DINOEFS` v3/manifest 2.
- Gates: fmt clean; workspace+wasm clippy `-D warnings`; workspace tests; Bun typecheck/
  tests; release WASM/CLI; Alpine 3.22.4 root+uid65534 byte-identical differential; two
  fresh independent read-only reviewers with all findings fixed + regression tests; push/
  CI green.

## Review Focus

1. **Policy/bind exposure bypass:** wildcard/mapped/link-local/multicast/broadcast/port-0
   bind policy denial, inbound/outbound cross-authorization, UDP-vs-TCP rule confusion,
   guest endpoint conflict bypass via reuseaddr, host reuse sharing cross-sandbox, IPv6
   dual-stack leak/v6only, host-accepted endpoint mismatch, TCP/UDP endpoint independence,
   parser length/family/copy-fault ordering.
2. **Bind lifecycle/budget/cleanup abuse:** blocking `UdpBind` retry/error/EINTR,/close
   cancellation, `udp_bind_error` one-shot state, request budget/pending host attachment
   reservation, stale completions/wrong socket/endpoint, close before late host bind
   completion, slot count, validation exhaustiveness, no panic paths.
3. **Source/reply/peer semantics abuse:** arbitrary source acceptance only for inbound-
   bound sockets, learned-peer bounds/unique/canonical/family/FIFO/validation, host-kernel
   learned mirroring, queued send/reply validation, connected peer filtering/sendto
   override/disconnect port preservation, recvfrom addr copy/fault, queue drop behavior,
   timeouts/poll/EINTR.
4. **Host/TS lifecycle races:** native/TS UdpBind exact bind/policy/allowlist/no-reuse/
   ipv6Only/error mapping, pending bind cancellation/replace/dispose, inbound source
   filtering and learned tracking, TS codec parity/op12/tags21-22/missing bind method/
   missing transport, close/rebind, wrong-protocol fail closed, browser-safe root.
5. **Snapshot/ABI/fixture/docs parity:** v15 rejection of every live state/crafted blob/v14
   rejection, full policy/unconnected roundtrip/fork, ABI 9 export phase/UTF-8/NULL/error/
   64-rule parity and 0 imports/73 exports, fixture reproducibility/Linux root+uid65534 CLI/
   native/WASM byte-identical output, exact counts/size/hash/version docs, existing M3h2c/
   M3h2b tests updated correctly.

---

### Task 1: Inbound UDP policy, shared bind parser fix, `UdpBind` types and codec

**Files:**
- Modify: `crates/dinoe-kernel/src/net.rs`
- Modify: `crates/dinoe-kernel/src/net_codec.rs`
- Modify: `crates/dinoe-kernel/src/net_server.rs` (extract/fix shared parser)
- Modify: `crates/dinoe-kernel/src/lib.rs` / `crates/dinoe-core/src/lib.rs` re-exports as
  needed (core re-exports UdpBind type)
- Test: unit tests in `net.rs`/`net_codec.rs`/`net_server_contract.rs`

**Interfaces:**
- `NetworkPolicy::allow_udp_inbound(self, ip: IpAddr, port: u16) -> Result<Self, NetworkPolicyError>`
- `NetworkPolicy::allows_udp_inbound(&self, endpoint: NetworkEndpoint) -> bool`
- `NetworkPolicy::validate` accepts inbound TCP/UDP only; outbound/inbound/64-rule shared.
- Shared `pub(crate) fn parse_bind_sockaddr(mem, addr, addrlen, domain) -> Result<NetworkEndpoint, Errno>`
  with IPv4 length-before-family fix.
- `NetworkRequest::UdpBind { request_id: u64, socket_id: u64, endpoint: NetworkEndpoint }`
  op 12; `NetworkCompletion::UdpBind { request_id: u64, result: Result<(), NetError> }`
  tags 21/22; request_id/socket_id helper arms; `NetError` unchanged.
- Codec: strict endpoint validation/canonical/remote-valid; no flags; tests malformed/
  roundtrip/max batch unchanged.

**Steps:**
- [x] **Step 1:** Add failing tests: policy UDP inbound/validate/64/dedupe/no cross-auth;
  codec UdpBind encode/decode/malformed/trailing; shared parser TCP+v4 wrong-family short
  len `EINVAL` regression.
- [x] **Step 2:** Implement policy methods/validate, shared parser extraction+fix, new
  request/completion enum variants/op/tag/codec/re-exports.
- [x] **Step 3:** Run `cargo test -p dinoe-kernel --lib` and `net_server_contract`; clippy
  targeted. **Commit.**

### Task 2: Kernel UDP bind state machine, source/reply policy, validation

**Files:**
- Modify: `crates/dinoe-kernel/src/net_udp.rs`
- Modify: `crates/dinoe-kernel/src/net.rs`, `net_server.rs`, `socket.rs`, `lib.rs`,
  `process.rs` as needed (fields/block reason/wake refs/thread marker)
- Test: new `crates/dinoe-kernel/tests/net_udp_server_contract.rs`; update
  `net_udp_contract.rs`/`net_server_contract.rs` old UDP-bind-unsupported expectations.
- Constants: `NET_UDP_MAX_LEARNED_PEERS = 64`.

**Interfaces:**
- `NetSocket` fields `bind_request: Option<u64>`, `inbound_bound: bool`,
  `learned_peers: VecDeque<NetworkEndpoint>`, `udp_bind_error: Option<NetError>`.
- `BlockReason::NetBind { sock: u64 }`; thread `net_bind_completed` marker;
  `net_bind_wake_ready`.
- `bind` UDP path: parse/policy/conflict/budget -> emit `UdpBind`, reserve state, block;
  completion Ok/Err transitions as spec §24.1; close cancels; I/O while pending `EINVAL`;
  IPv6 v6only forcing on success/preserve on failure.
- Receive: inbound source acceptance, peer filter, learned peer FIFO (cap 64), replies
  allowed outbound-or-learned; validation/request validation/queued datagram checks.
- `listen`/`accept4` UDP remain `EOPNOTSUPP` with invalid flags `EINVAL`.

**Steps:**
- [x] **Step 1:** Write failing kernel contract tests covering all spec §24.1 scenarios
  (bind success/failure/retry/close/EINTR-like retry/double bind/after connect/conflicts/
  reuse/ TCP-UDP independent/budget ENOTSUP variants; v6only; arbitrary-source receive/
  replies/learned cap/eviction/unconnected vs connected/peer filter/sendto override/
  disconnect keep-port; recvfrom copies/faults/cap/zero; poll/epoll/timeout; validation
  corruption cases).
- [x] **Step 2:** Implement fields/block reason/thread marker/wake refs/socket dispatch,
  bind/complete/operations/validation/request helpers. Keep AF_UNIX/TCP/M3h2b regressions
  green; update old UDP-bind-unsupported test expectations (TCP-only inbound policy
  does not authorize UDP bind).
- [x] **Step 3:** Run kernel tests + clippy; `validate_network_state`/snapshotless checks.
  **Commit.**

### Task 3: Snapshot v15 and core validation/fork tests

**Files:** `crates/dinoe-core/src/lib.rs`, `crates/dinoe-core/tests/fsimage_contract.rs`
(version pin), relevant existing test updates.
- [x] `SNAPSHOT_VERSION=15`; postcard fields serialize; reject v14/earlier; `validate_machine`
  validates `NetBind` targets; core snapshot tests for full 4-kind policy + unconnected
  sockets roundtrip/fork; live bind-pending/bound/learned/queued/bind_error/blocked-NetBind
  rejection; crafted dirty v15 rejection; guest fork(2) shared bound UDP descriptors/
  learned peers; existing M3h2c snapshot tests updated v15.
- [x] Tests + clippy; **Commit.**

### Task 4: Native `UdpTransport`/`HostTransport` bind and CLI inbound UDP flag

**Files:** `crates/dinoe-net/src/udp.rs`, `lib.rs`, `tcp.rs` (wrong-protocol UdpBind),
`crates/dinoe-net/tests/udp_transport_contract.rs` (+ new tests), `crates/dinoe-cli/src/main.rs`,
`crates/dinoe-cli/tests/network.rs`.
- [x] Native `UdpBind` handling (policy/allows_udp_inbound/concrete endpoint/v6only/no reuse/
  exact bind/local verify/inbound flag/learned 128/source filter/reply check/error map/
  close; HostTransport route; TcpTransport fail-closed).
- [x] CLI `--net-allow-udp-inbound` + `policy_from_allow_literals_with_udp_inbound` helper +
  help/error/combined-64 tests/default deny (TCP/outbound-only UDP rules do not authorize
  UDP bind).
- [x] Real loopback native fixture test wired in Task 6.
- [x] Tests + clippy; **Commit.**

### Task 5: WASM ABI 9 and TypeScript codec/pump/UdpTransport bind + learned peers

**Files:** `crates/dinoe-wasm/src/lib.rs` (ABI 9 + export + tests),
`sdk/typescript/src/network-types.ts`, `network.ts`, `index.ts`,
`sdk/typescript/test/network.test.ts`.
- [x] WASM ABI 9 `dinoe_sandbox_add_net_allow_udp_inbound` semantics/tests/docs; TS
  `EXPECTED_ABI=9`, builder/static allowUdpInbound, DinoeExports export.
- [x] TS codec UdpBind request/udp_bind_ok/udp_bind_error; `DatagramTransport.bind?`;
  pump dispatch `udp_bind`, missing bind/transport errors; UdpTransport `allowedInbound`/
  bind exact/no reuse/ipv6Only/address verify/pending cancellation/close/dispose/inbound
  source/learned 128/reply checks; mock `udpserverwait.elf` pump tests deferred/wired in
  Task 6 if fixture absent.
- [x] Rebuild WASM embed via `bun run scripts/build.ts`; typecheck/tests; **Commit.**

### Task 6: Guest UDP server fixtures and real Linux differential

**Files:** Create `guest/programs/udpserver.c`, `udpserver6.c`, `udpserverdeny.c`,
`udpserverwait.c`; update `guest/programs/netserverdeny.c` (UDP bind now EACCES);
rebuild/commit ELFs; add `crates/dinoe-net/tests/udp_fixture_contract.rs` (or extend
udp_fixture_contract), CLI `tests/network.rs` fixtures, TS fixture tests + mock pump tests;
probe scripts/outputs under git-ignored `target/m3h2d-probe/`.
- [x] Fixtures cover comprehensive IPv4 bind/options/names/conflicts/source/reply/zero-length/
  poll/epoll/timeout/cap/close/rebind; IPv6 bind ::1/v6only/EINVAL/source/reply; deny
  empty/TCP-inbound/outbound-UDP `EACCES` + listen/accept EOPNOTSUPP; wait pump bind +
  recv + reply.
- [x] Real Alpine 3.22.4 arm64 root+uid65534 outputs byte-identical to release CLI/native/
  WASM-Bun outputs for positive fixtures; record outputs/scripts.
- [x] Rerun native/CLI/TS; **Commit.**

### Task 7: Version 0.17.0, docs/spec §24 final, release gates, reviews, push/CI

- [x] Bump workspace/SDK 0.17.0, CLI/MCP version assertions, snapshot v15/ABI 9/73 exports
  docs/assertions; rebuild release WASM/embed + CLI; measure bytes/sha/hash/exports/ABI;
  update README/SDK README/spec top status+§24 implemented+verification/research
  verification+§7 review table/plan checkboxes.
- [x] Run full gates (fmt, clippy workspace+wasm, cargo test workspace, bun typecheck/test,
  release CLI/WASM fixture smokes, Alpine differential, git status clean).
- [x] Dispatch two fresh read-only reviewers (kernel/policy/snapshot; native/TS/WASM/CLI/
  fixtures/docs); fix every concrete finding with regression tests; rerun all gates;
  record findings/fixes in research §7/spec §24.3/plan.
- [x] Commit, push `main`, watch GitHub Actions CI green, record run id/time in docs/plan,
  push docs update and verify its CI green; final Indonesian report with evidence and no
  unaddressed findings.

**Task 7 execution record:** Version bumped to 0.17.0 (workspace/SDK) with snapshot v15,
ABI 9 / 73 exports, 128 syscalls, CLI/MCP version assertions updated; release WASM
1,567,328 bytes sha256 `11eb98781661a3e528143bcbf380ec164e38716d9e24a04d29d13b935d439ec6`
and release CLI built; final gates green: cargo fmt, workspace+wasm clippy, cargo test
workspace 518 passed / 66 suites, bun typecheck + 92 tests, Alpine 3.22.4 root+uid65534
differential byte-identical (`udpserver.elf` 121 bytes `8a518c47…`, `udpserver6.elf` 72
bytes `ee62790b…`). Two fresh read-only reviews found 1 high, 2 medium and 11 low concrete
issues (K1-K6, H1-H8 in research §7.3/spec §24.3), all fixed with regression tests and
confirmed in read-only follow-ups. Review-fix commit `196fe79d08faf68ea17a052c84d8693c035d10d0`
was pushed to `main`; GitHub Actions CI run `51689210624` completed success at
`2026-12-24T23:54:15Z` (2026-12-25 06:54:15 +07:00):
https://github.com/mavec-ai/dinoe/actions/runs/51689210624. This docs-only follow-up
records the run and is pushed to `main`; its CI run is verified green before final
delivery.
