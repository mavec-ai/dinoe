# M3h2b: Host-Mediated UDP Datagram Client, UDP Policy and Transport — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: follow the plan task-by-task with checkboxes
> and independent review before push/CI.

**Goal:** Add outbound `AF_INET`/`AF_INET6` `SOCK_DGRAM` UDP client sockets to Dinoe's
deterministic kernel on the M3h2a host-mediated seam: explicit default-deny TCP+UDP
`NetworkPolicy`, bounded datagram state/queues, `UdpOpen`/`UdpSend`/`UdpRecv`/`UdpClose`
pump protocol, CLI `--net-allow-udp`, native `UdpTransport`/`HostTransport`, WASM ABI 7 /
TypeScript `UdpTransport`, snapshot v13 live-state rejection, fixtures, real Linux
differential verification and docs.

**Architecture:** `dinoe-kernel::net` adds `NetworkProtocol::Udp`, UDP request/completion
types + codec ops/tags, `NetSocketKind::{Stream,Datagram}`/`NetState::Datagram` and bounded
UDP queues/state on the existing `NetSocket` table; `dinoe-core` bumps snapshot v13 and
exposes the same pump APIs; `dinoe-net` adds `UdpTransport` + `HostTransport` composite;
CLI parses `--net-allow-udp` and uses `HostTransport`; `dinoe-wasm` ABI 7 exports UDP allow
configuration; TypeScript SDK adds UDP types/codec, `DatagramTransport`/`UdpTransport`, and
routes `udp_*` requests via `Sandbox.run({ networkTransport?, datagramTransport? })`. No
WASM imports, no kernel host I/O, named-store/MCP stay network-free/default-deny.

**Spec:** `docs/research/2026-12-24-m3h2b-host-mediated-udp.md` and design addendum §22 in
`docs/superpowers/specs/2026-12-23-dinoe-design.md`.

## Global Constraints

- Apache-2.0 clean-room; `#![forbid(unsafe_code)]` on engine crates except existing FFI
  boundary; kernel never performs host socket/path/process/DNS calls; MCP unchanged
  network/path-free.
- Default-deny explicit exact literal IP+port+protocol policy (combined TCP+UDP max 64);
  no DNS/hostname/CIDR/wildcard/proxy/env; loopback/private/link-local/metadata only when
  listed. Policy enforced in kernel before request and independently in host transports;
  received UDP sources must be allowed UDP endpoints and equal peer when connected.
- Bounded deterministic UDP state: shared `max_sockets`; 32 datagrams/64 KiB send and recv
  queues; max payload 65507 (v4)/65527 (v6); zero-length datagrams; one in-flight
  UdpOpen/UdpSend/UdpRecv per socket; pending request budget 4096 with host-attached socket
  reservations; no unbounded allocations; malformed guest/host input errors without panics.
- UDP client only: no guest `bind`/`listen`/`accept` (`EOPNOTSUPP`), no UDP server/listener,
  no DNS/raw/ICMP/ancillary/sendmsg/recvmsg; host auto-binds wildcard ephemeral; snapshot/
  fork reject live UDP state; unconnected option sockets/policy roundtrip.
- Snapshot v13; WASM ABI 7 (0 imports); 128 syscalls unchanged; `DINOEFS` v3/manifest 2
  unchanged; workspace/SDK 0.15.0; final gates fmt/clippy native+wasm/tests/Bun/release
  WASM/CLI/Alpine differential all green; two independent reviewers findings fixed with
  regression tests before push/CI.

## Review Focus

- **UDP address/error/policy bypass:** AF_INET6 dual-stack AF_INET sockaddr + mapped
  canonicalization, v6only error matrix, short/wrong-family lengths, null/len combos,
  unnamed/specified destination rules, broadcast/multicast/unspecified/port0, policy
  source filter/peer filter disagreement, IPv4/v6 payload EMSGSIZE boundaries.
- **Datagram state machine abuse:** zero-length vs empty queue, MSG_PEEK/TRUNC/WAITALL/count0,
  EFAULT consume ordering, readv/writev truncation/gather/empty, queue 32/64KiB bounds,
  send queue backpressure/timeouts, open pending/failure, close cancellation, async
  `udp_error` one-shot, shutdown RD/WR/RDWR/poll masks, option matrix, v6only after open,
  pending request budget/Close tombstones.
- **Completions/snapshot/fork/ABI:** malformed/noncanonical/oversized UDP request/completion
  codec data, wrong request/completion kind, stale/unknown ids, source policy drop/re-arm,
  wrong-family local endpoint, live UDP snapshot/fork/crafted v13 rejection, unconnected
  roundtrip, v12 rejection, WASM ABI 7 export/phase/error/codec parity with TS.
- **Host transport hygiene:** native `UdpTransport`/`HostTransport` and TS `UdpTransport`
  allowlist/policy double-check, mapped destinations on udp6, source filtering, wildcard
  bind/reopen/close/dispose, pending recv/send cancellation, fd leaks, open/close races,
  malformed requests, timeout/deadline progress, Node/Bun runtime caveats.
- **Fixtures/docs/version parity:** real Linux 6.8 arm64/Alpine 3.22.4 differential output
  identical, default-deny fixture, no unsupported syscalls, named-store/MCP unchanged,
  exact test counts/WASM size/exports/snapshot/ABI/version references across README,
  SDK README, research, spec §22 and plan.

---

### Task 1: ABI UDP constants and tests

**Files:** Modify `crates/dinoe-abi/src/socket.rs`, `crates/dinoe-abi/tests/abi_contract.rs`

- Add/pin `IPPROTO_UDP=17`, `SO_BROADCAST=6`, `MSG_ERRQUEUE=0x2000` (and confirm existing
  `SO_RCVLOWAT/SNDLOWAT`, `EDESTADDRREQ/EMSGSIZE/EADDRINUSE/EADDRNOTAVAIL/ENOBUFS`,
  `IPPROTO_UDP`, max payload/queue constants if placed in ABI or kernel).
- [x] Step 1: add failing ABI assertions.
- [x] Step 2: implement constants.
- [x] Step 3: `cargo test -p dinoe-abi` + clippy clean.
- [x] Step 4: Commit `M3h2b: add UDP socket constants`.

### Task 2: Network protocol/policy/codec UDP extensions

**Files:** Modify `crates/dinoe-kernel/src/net.rs`, `net_codec.rs`, `lib.rs` exports, tests.

- Interfaces:
  - `NetworkProtocol::{Tcp,Udp}`; `NetworkPolicy::allow_udp(ip,port)` plus existing
    `allow_tcp`; combined max 64/dedup/order/validate; `allows(endpoint,Udp)`.
  - `UdpDatagram { source: NetworkEndpoint, data: Vec<u8> }`, `UdpOutbound` internal.
  - `NetError::MessageTooLarge = 12` (`EMSGSIZE`); codes stable 1..=12.
  - `NetworkRequest` add `UdpOpen{request_id,socket_id,family:NetDomain,v6only:bool}`,
    `UdpSend{request_id,socket_id,endpoint,data:Vec<u8>}`, `UdpRecv{request_id,socket_id,
    max_len:u32}`, `UdpClose{request_id,socket_id}`; accessors updated.
  - `NetworkCompletion` add `UdpOpen{request_id,result:Result<NetworkEndpoint,NetError>}`,
    `UdpSend{request_id,result:Result<(),NetError>}`, `UdpRecv{request_id,
    result:Result<UdpDatagram,NetError>}`; `Close` acks UdpClose too.
  - Codec ops 6=UdpOpen (family u8 4|6, v6only u8 0|1), 7=UdpSend (endpoint + u32 len
    0..=65536 + bytes), 8=UdpRecv (u32 max_len 1..=65536), 9=UdpClose; completion tags
    11/12 UdpOpen done/error, 13/14 UdpSend done/error, 15/16 UdpRecv data/error with
    endpoint + u32 len 0..=max_len + bytes. Strict decode canonical/noncanonical rejection,
    remote validation, UDP local validation (unspecified wildcard allowed, port nonzero),
    endpoint family payload limits (65507 v4/65527 v6), error code bounds 1..=12,
    zero-length data allowed for UDP; exact bytes/roundtrip/oversize/malformed tests.
- [x] Step 1: failing policy/codec tests (both protocols, canonicalization, caps, tags,
  zero-length, invalid endpoints/errors/trailing/oversized/wrong kinds).
- [x] Step 2: implement types/policy/codec.
- [x] Step 3: kernel unit tests + clippy clean.
- [x] Step 4: Commit `M3h2b: add UDP policy, request/completion types and codec`.

### Task 3: Kernel UDP sockets, syscalls, queues, poll, options, blocking and validation

**Files:** Modify `crates/dinoe-kernel/src/net.rs`, `process.rs`, `lib.rs`, `sys.rs`,
`sys_poll.rs`, `sys_event.rs`, tests; create/extend `net_contract.rs` / UDP tests.

- Interfaces:
  - `NetSocketKind::{Stream,Datagram}`; `NetState::Datagram`; `NetSocket` adds `kind`,
    `broadcast`, `open_request`, `udp_send_queue`, `udp_recv_queue`, `udp_error`; reuse
    `local`/`peer`/`host_attached`/`send_request`/`recv_request`/shutdown/timeout/options;
    `NetSocket::new(domain, kind, nonblock)`; `is_snapshotable` strict per kind.
  - Syscalls: `socket(DGRAM,0|17)`, UDP `connect` (peer state, lazy `UdpOpen`, AF_UNSPEC
    disconnect keeps binding, v4-on-v6 dual-stack/v6only matrix, reject remote/policy),
    `sendto`/`send`/`write`/`writev` (dest resolution, policy, max payload EMSGSIZE,
    zero-length datagram, 32/64KiB send queue, blocking NetWrite with SO_SNDTIMEO,
    `MSG_OOB` EOPNOTSUPP, `write_shutdown` EPIPE/SIGPIPE), `recvfrom`/`recv`/`read`/
    `readv` (standing UdpRecv, peer+policy source filter drop/re-arm, zero-length, PEEK/
    TRUNC/count0/WAITALL, EFAULT consumption, readv scatter, read_shutdown empty-source
    0), `shutdown` connected RD/WR/RDWR poll semantics + unconnected ENOTCONN side-effect-
    free, `getsockname`/`getpeername` UDP wildcard/peer/mapped formatting, options matrix
    (SO_TYPE=2, PROTOCOL=17, DOMAIN, ACCEPTCONN=0, ERROR one-shot, REUSEADDR/BROADCAST/
    KEEPALIVE, SNDBUF/RCVBUF fixed, RCV/SNDTIMEO virtual, IPV6_V6ONLY before open/set
    after EINVAL; TCP_NODELAY/unsupported options errors), poll/epoll UDP masks, `bind`/
    `listen`/`accept` EOPNOTSUPP.
  - `UdpOpen`/`UdpSend`/`UdpRecv`/`UdpClose` request allocation/reservation/cancellation,
    `net_enqueue_due_requests` per kind, `complete_network_request` validation/state
    transitions/source filtering/rescan, `udp_error` one-shot, `BlockReason::NetRead/
    NetWrite` datagram wakes (zero-length NetWrite needed 0), `has_network_waiter`,
    capacity/request budget, exhaustive `validate_network_state` UDP invariants.
- [x] Step 1: contract tests covering creation/options/names/address matrix, connect/
  disconnect/dual-stack/v6only, sendto/recvfrom zero/trunc/peek/sefault/readv/writev/max,
  queues/backpressure/timeouts, shutdown/poll/epoll, source/peer policy filtering,
  async open/send/recv errors, completions malformed/stale/mismatch, validation corruption
  and blocked waits, capacity/Close loop, guest fork/dup.
- [x] Step 2: implement kernel changes; keep TCP/AF_UNIX tests green.
- [x] Step 3: full kernel tests + clippy; fix regressions.
- [x] Step 4: Commit `M3h2b: add bounded host-mediated UDP datagram sockets and syscalls`.

### Task 4: Core snapshot v13 and UDP pump/run behavior

**Files:** Modify `crates/dinoe-core/src/lib.rs` tests/exports.

- Interfaces: `SNAPSHOT_VERSION=13`; re-export UDP types; validation of UDP sockets,
  policy rules, queues, pending requests, blocked NetRead/NetWrite (Datagram needed bounds),
  source/peer/local invariants; snapshot/fork reject live UDP state; unconnected UDP
  options/policy roundtrip; v12 rejection; `NetworkWait`/deadline/pump APIs unchanged;
  guest fork shares UDP descriptors/queues.
- [x] Step 1: core tests (policy/UDP option snapshot fork roundtrip, live open/send/recv/
  peer/queue/error/blocked states rejected, crafted v13 dirty blob, v12 rejection,
  NetworkWait for UDP recv/connect/send/queue, deadline EAGAIN, waitall/zero datagrams).
- [x] Step 2: implement core changes; update snapshot version pins/callers.
- [x] Step 3: core + workspace tests/clippy clean.
- [x] Step 4: Commit `M3h2b: expose UDP network state in snapshot v13`.

### Task 5: Native UdpTransport, HostTransport composite and CLI flags

**Files:** Create `crates/dinoe-net/src/udp.rs`; modify `crates/dinoe-net/src/lib.rs`,
`tcp.rs`, `crates/dinoe-cli/src/main.rs`, tests (`tcp_transport_contract.rs`,
`udp_transport_contract.rs`, `udp_fixture_contract.rs`, CLI network tests).

- Interfaces: `UdpTransport::new(policy) -> Self` implements `NetworkTransport`; wildcard
  bind, v6only, mapped destinations, pending send/recv retry, source policy filter,
  policy double-check, close/drop cleanup, MessageTooLarge/error mapping; `HostTransport::
  new(policy, connect_timeout)` routes request kinds and combines polls; wrong-protocol
  requests fail closed; `TcpTransport` updated exhaustive matches; CLI add
  `--net-allow-udp IP:PORT` (validated separately from `--net-allow` TCP, combined max 64)
  and use `HostTransport`; default deny unchanged; named store/MCP untouched.
- [x] Step 1: failing tests for UDP policy denial/mapped/v6only/send/recv/source filter/
  close/error mapping, HostTransport routing/TCP+UDP coexistence, CLI flag parse/help/
  validation/default deny/real UDP fixture.
- [x] Step 2: implement UdpTransport/HostTransport/CLI.
- [x] Step 3: dinoe-net + CLI + workspace tests/clippy.
- [x] Step 4: Commit `M3h2b: add native UDP transport, composite pump and CLI allowlist`.

### Task 6: WASM ABI 7 and TypeScript SDK UDP transport/pump

**Files:** Modify `crates/dinoe-wasm/src/lib.rs` tests; `sdk/typescript/src/index.ts`,
`network-types.ts`, `network.ts`; create `udp.ts`, tests `sdk/typescript/test/network.test.ts`
(or udp test), `package.json` version later.

- Interfaces: ABI version 7; export `dinoe_sandbox_add_net_allow_udp(handle,host_ptr,
  host_len,port)` with phase/UTF-8/null/error semantics, existing exports preserved,
  zero imports, 71 exports; TS `allowUdp`, static `networkUdpAllows`, UDP request/completion
  parser/encoder with canonical/wildcard/local/zero-length/error12 parity; `DatagramTransport`
  interface + `UdpTransport` (`node:dgram`, options `allowed`, bounded persistent message
  queue, mapped v4 destinations on udp6, source allowlist, close/dispose, open/close race
  safety); SDK pump `datagramTransport` option routing `udp_open/udp_send/udp_recv/udp_close`,
  clear missing-transport errors, deadline progress tracking, Close drain including
  udp_close; static Sandbox.run option forwarding; docs example.
- [x] Step 1: WASM unit tests + Bun mock/real UdpTransport fixture tests + codec/ABI tests.
- [x] Step 2: implement WASM ABI 7 + TS SDK/UdpTransport.
- [x] Step 3: rebuild/embed WASM, wasm clippy, typecheck, Bun tests.
- [x] Step 4: Commit `M3h2b: add WASM ABI 7 UDP pump and TypeScript transport`.

### Task 7: UDP guest fixtures and real Linux differential verification

**Files:** Create `guest/programs/netudp.c` -> `netudp.elf`, `netudpdeny.c` ->
`netudpdeny.elf`, helper `netudpwait.c`/`netudpchunks.c`/`netudpdeadlock.c` as needed;
tests in Rust/SDK; probes/harness under target/m3h2b-probe; research verification.

- Fixtures: `netudp.elf <echo_port> <other_port>` checks creation/options/names/malformed
  sockaddr, unconnected sendto/recvfrom with source, zero-length datagram, PEEK/TRUNC/
  count0/WAITALL, readv/writev, max payload/EMSGSIZE, poll/epoll masks, timeout EAGAIN,
  connect/reconnect/peer filter/sendto override/disconnect, SHUT_WR EPIPE, refusal/closed
  port sendto behavior; identical stdout Linux Alpine 3.22.4 root+uid65534 and Dinoe CLI/
  core/WASM. `netudpdeny.elf` default-deny EACCES/no requests. Helper fixtures for SDK
  low-level wait/timeout/deadlock/queue tests.
- [x] Step 1: write/compile fixtures + failing fixture tests.
- [x] Step 2: fix issues found by fixtures.
- [x] Step 3: run real Linux Alpine 3.22.4 root+uid65534, compare exact output.
- [x] Step 4: run CLI/core/UdpTransport/WASM/Bun/UdpTransport paths + full tests.
- [x] Step 5: Commit `M3h2b: add UDP datagram fixtures and differential coverage`.

### Task 8: Version 0.15.0, docs/spec §22, release gates, independent review, push/CI

**Files:** Modify `Cargo.toml`, `Cargo.lock`, `sdk/typescript/package.json`, version
assertions/tests, `README.md`, `sdk/typescript/README.md`,
`docs/research/2026-12-24-m3h2b-host-mediated-udp.md`,
`docs/superpowers/specs/2026-12-23-dinoe-design.md` (§22 + status/roadmap),
plan checkboxes.

- [x] Step 1: bump workspace/SDK 0.15.0 and assertions/docs snapshot v13 ABI 7.
- [x] Step 2: rebuild release WASM/embed/release CLI; record exact size/imports/exports/
  ABI and release CLI fixture smoke.
- [x] Step 3: full gates fmt/clippy native+wasm/workspace tests/Bun typecheck+tests/release
  CLI/WASM/core/CLI smoke/Alpine root+uid65534 UDP fixture/default deny/git diff check.
- [ ] Step 4: update research verification/deviations/final counts, README/SDK README,
  spec §22 verification/status/roadmap, plan checkboxes.
- [ ] Step 5: independent review with 2 fresh read-only subagents (kernel/security/
  transport/snapshot; ABI/TS/fixtures/docs); fix every finding with regression tests,
  rerun gates, final clean status, commit review/docs fixes.
- [ ] Step 6: push `main`, watch GitHub Actions CI green, update plan delivery checkboxes,
  final commit/push/CI if needed, report concise Indonesian summary with evidence.
