# M3h1: Deterministic AF_UNIX Sockets and Local IPC — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a bounded, deterministic, guest-visible `AF_UNIX` socket surface (`socket`/`socketpair`, pathname/abstract bindings, stream/datagram/seqpacket queues, listen/accept/connect, blocking/readiness, shutdown, socket options) to Dinoe's user-space kernel with snapshot v11 validation, no host network/path access, and full Rust/WASM/SDK verification.

**Architecture:** `crates/dinoe-kernel/src/socket.rs` owns socket constants, address encoding, `Socket` endpoints and syscalls; `FdEntry::Socket{id}` integrates with the existing fd/epoll/ppoll/block-ref machinery; `MemFs` gains a `Node::Socket(owner)` inode for pathname bindings; `Kernel` holds a bounded socket table serialized in snapshot v11; abstract names and autobind are resolved deterministically from that table. No WASM ABI or control-plane API changes.

**Tech Stack:** Rust 2024 workspace crates (`dinoe-abi`, `dinoe-kernel`, `dinoe-core`, `dinoe-wasm`, `dinoe-cli`), guest freestanding AArch64 C fixtures built with zig, TypeScript/Bun SDK tests using the generated WASM module, Docker arm64 Alpine smoke.

**Spec:** `docs/research/2026-12-24-m3h1-unix-sockets-ipc.md` (authoritative design, probes, deviations, bounds); design spec addendum §20 to be added in Task 7.

## Global Constraints

- Apache-2.0 clean-room; no upstream code copied; `#![forbid(unsafe_code)]` on all engine crates (`dinoe-wasm` existing FFI exception stays unchanged).
- Host-free deterministic kernel: guests never access host filesystem, host sockets, host network, host processes or host env; no host syscalls on behalf of guests. MCP tools stay path/network-free.
- Version matrix target: workspace/SDK **0.13.0**; snapshot **v11**; implemented syscalls **128**; WASM ABI **5** (`DINOEFS` v3, manifest format 2, 114->128 ABI growth only).
- Only `AF_UNIX`; `SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_SEQPACKET`; protocol 0/1 accepted, others `EPROTONOSUPPORT`; no raw/inet/netlink/sendmsg/ancillary/network.
- Explicit bounds: `max_sockets=64`; stream receive 64 KiB; packet max 32 KiB; packet queue 32 packets/64 KiB; backlog cap 127 (+1 effective); pathname ≤107 UTF-8 bytes+NUL; abstract ≤107 bytes; one socket table entry per descriptor/queue/pin; fixed `SO_SNDBUF`/`SO_RCVBUF` 64 KiB.
- No host socket use in tests; deterministic fake data only. Native/wasm clippy `-D warnings`; fmt clean; all Rust/Bun/SDK/Alpine smoke gates green; independent review all findings fixed with regressions.

## Review Focus

- Hostile address parsing: `addrlen` 0/1/2/>110, missing NUL/108-byte unterminated path, non-UTF-8 bytes, embedded NUL abstract names, empty abstract vs autobind, trailing bytes after NUL, relative vs absolute bound names, symlink following on connect vs not on bind, path permissions/traversal.
- Socket lifecycle/refcounts: dup/fork/CLOEXEC/exec, close while blocked peer/reader/listener, listener close with queued clients (reset), unlink/rename/hardlink/rebind path, stale node after close, peer close/shutdown combinations, abstract name reuse.
- Queue/packet semantics: zero-length stream/dgram/seqpacket messages, MSG_PEEK/TRUNC, exact queue byte/packet caps, `EMSGSIZE`, nonblocking partial writes vs atomic blocking writes, EAGAIN/EPIPE/ECONNRESET/ECONNREFUSED, SIGPIPE with MSG_NOSIGNAL.
- Readiness/blocking: poll/epoll masks for listener, unconnected, data, full buffer, half/full peer close, reset, shutdown; wake conditions for connect backlog full/closed listener, accept, read, write; signal EINTR; snapshot of blocked states.
- Snapshot/serialization: v10 rejection, corrupt/malformed socket graphs/queues/peer asymmetry/dangling bindings/double refs/DgramPeer tests, max_sockets exploit, oversized queue payloads, deterministic roundtrip; DINOEFS export rejects socket nodes; no silent fallback in unsupported options/levels.

---

### Task 1: ABI constants, errno values and syscall numbers

**Files:**
- Modify: `crates/dinoe-abi/src/errno.rs`, `crates/dinoe-abi/src/lib.rs`, `crates/dinoe-abi/src/sysno.rs`
- Create: `crates/dinoe-abi/src/socket.rs` (and `pub mod socket;` in lib.rs)
- Test: `crates/dinoe-abi/tests/abi_contract.rs`

**Interfaces:**
- Consumes: existing `Sysno` enum/from_u64/name, `Errno` enum/from_return_value/name.
- Produces:
  - `Sysno::{Socket=198, Socketpair=199, Bind=200, Listen=201, Accept=202, Connect=203, Getsockname=204, Getpeername=205, Sendto=206, Recvfrom=207, Setsockopt=208, Getsockopt=209, Shutdown=210, Accept4=242}`.
  - `Errno` variants/values: `Proto=71`, `NotSock=88`, `DestAddrReq=89`, `MsgSize=90`, `ProtoType=91`, `NoProtoOpt=92`, `ProtoNoSupport=93`, `SockTypeNoSupport=94`, `NotSup=95`, `AddrFamilySupport=97`, `AddrInUse=98`, `AddrNotAvail=99`, `ConnReset=104`, `NoBufs=105`, `IsConn=106`, `NotConn=107`, `ConnRefused=111`, `Already=114`, `InProgress=115` with Linux names and decode coverage.
  - `socket` module constants: `AF_UNIX`, `SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`, `SOCK_NONBLOCK`, `SOCK_CLOEXEC`, `SOL_SOCKET`, `SO_*` (2,3,4,7,8,16,17,30,38,39), `SHUT_*`, `MSG_*` (PEEK/TRUNC/DONTWAIT/NOSIGNAL/OOB/WAITALL), `UNIX_SOCKADDR_MAX=110`, `SUN_PATH_MAX=108`, `SOCKET_PACKET_MAX_BYTES=32*1024`, etc.

**Steps:**
- [x] **Step 1: Write failing ABI tests** adding the 14 syscall number/name cases, count **128**, errno value/name/from_return_value cases, and socket constants described above.
- [x] **Step 2: Run `cargo test -p dinoe-abi`** verify failures (missing enum variants/constants/count 114).
- [x] **Step 3: Implement** errno variants, sysno variants/match arms/names, `socket.rs`, lib module export; keep existing names/values unchanged.
- [x] **Step 4: Run `cargo test -p dinoe-abi` and `cargo clippy -p dinoe-abi --all-targets -- -D warnings`**; expect pass/clean.
- [x] **Step 5: Commit** `M3h1: add AF_UNIX ABI constants and syscall numbers`.

### Task 2: VFS socket node and limits

**Files:**
- Modify: `crates/dinoe-kernel/src/vfs.rs`, `crates/dinoe-kernel/src/lib.rs`, `crates/dinoe-core/src/fsimage.rs` (collect match), `crates/dinoe-kernel/src/procfs.rs`? (no Node match expected; FileKind matches), `crates/dinoe-kernel/tests/vfs tests` (inline tests)
- Test: inline `vfs.rs` unit tests, `crates/dinoe-core/tests/fsimage_contract.rs` or kernel integration tests.

**Interfaces:**
- Consumes: `NodeMeta`, `FsError`, `InodeId`.
- Produces:
  - `Node::Socket(Option<u64>)`, `FileKind::Socket`, `NodeInfo` (`kind=Socket`, size 0, device None).
  - `MemFs::create_socket_at(&mut self, path: &str, meta: NodeMeta, now: Timestamp, owner: Option<u64>) -> Result<InodeId, FsError>`;
    `MemFs::socket_owner_by_inode(&self, id: InodeId) -> Option<Option<u64>>`;
    `MemFs::socket_owner(&self, path: &str) -> Option<Option<u64>>`;
    `MemFs::set_socket_owner_by_inode(&mut self, id: InodeId, owner: Option<u64>, now: Timestamp) -> bool` (only mutates Node::Socket; returns whether changed).
  - `Limits.max_sockets: usize` default 64.
  - FileKind::Socket maps stat `S_IFSOCK=0o140000`, d_type DT_SOCK=12, getdents; fd image export rejects socket nodes.

**Steps:**
- [x] **Step 1: Write failing tests** for `create_socket_at` metadata/nlink/stat kind S_IFSOCK, d_type/DT_SOCK in getdents, owner get/set, hardlink/rename/unlink owner semantics, validation of Socket node, `Limits::default().max_sockets == 64`, DINOEFS export error containing socket node (construct via core API? use memfs create and FilesystemImage encode if exposed; else defer export test to core contract).
- [x] **Step 2: Run targeted tests** `cargo test -p dinoe-kernel vfs` verify fail.
- [x] **Step 3: Implement** Node/FileKind variants, node_kind, node_info, create_socket_at, owner helpers, validate arm, stat/d_type maps, fsimage collect error `FilesystemImage("socket node ... cannot be encoded")`, Limits field/default.
- [x] **Step 4: Run `cargo test -p dinoe-kernel` and `cargo test -p dinoe-core`** (fix exhaustiveness compile errors in kernel/core tests/sys temporarily only where needed; sys matches can temporarily return errors until Task 3/4); expect no failure other than planned later work.
- [x] **Step 5: Commit** `M3h1: add MemFs socket nodes and max_sockets limit`.

### Task 3: Socket table, fd integration, control plane syscalls

**Files:**
- Create: `crates/dinoe-kernel/src/socket.rs`
- Modify: `crates/dinoe-kernel/src/lib.rs` (`mod socket;` exports, `FdEntry::Socket{id}`, Kernel fields `sockets/next_socket_id/next_autobind_id`, release/clone/ref/block/validate helpers, `Limits`), `crates/dinoe-kernel/src/sys.rs` (dispatch, fd matches, fcntl, fstat, lseek, sendfile, mmap, fchdir, close, proc fd info), `crates/dinoe-kernel/src/procfs.rs`, `crates/dinoe-kernel/src/sys_process.rs`, `crates/dinoe-kernel/src/sys_event.rs`, `crates/dinoe-kernel/src/sys_poll.rs`, `crates/dinoe-kernel/src/sys_timer.rs` as needed for exhaustive FdEntry matches.
- Test: create `crates/dinoe-kernel/tests/socket_contract.rs` (own `H` harness using raw `Sysno`/`GuestMemory`, like proc_device_contract).

**Interfaces:**
- Consumes: ABI constants Task 1, `MemFs` socket methods Task 2, existing `CloneOutcome`, fd allocation/close, `resolve_at`, DAC helpers, `BlockReason`.
- Produces:
  - `SocketKind`, `UnixAddress`, `PeerCred`, `Socket`, `SocketState`, `DgramPeer`, `Packet`, `Datagram` exported (snapshot/serialization).
  - `FdEntry::Socket { id: u64 }`; Kernel fields/methods `sockets()`, `next_socket_id()`, `next_autobind_id()`.
  - Syscall handlers exported internally: `sys_socket`, `sys_socketpair`, `sys_bind`, `sys_listen`, `sys_accept`/`sys_accept4`, `sys_connect`, `sys_getsockname`, `sys_getpeername`, `sys_shutdown`, `sys_setsockopt`, `sys_getsockopt` (data-plane send/recv in Task 4, but `sys_getsockopt` needs socket fields).
  - Basic fd operations: socket creation/socketpair flags, close/release, dup/clone refcounts, fcntl F_GETFL/F_SETFL O_NONBLOCK, fstat S_IFSOCK, lseek ESPIPE, proc fd link socket:[id].
  - `Socket` initial placeholder state with fields per research §4.2; no send/recv yet (Task 4).

**Steps:**
- [x] **Step 1: Write failing socket_contract tests** for:
  - `socket(AF_UNIX, STREAM/DGRAM/SEQPACKET, 0/1)` returns fd with `fcntl F_GETFL==O_RDWR`, CLOEXEC; proto 2 -> EPROTONOSUPPORT; AF_INET -> EAFNOSUPPORT; raw -> ESOCKTNOSUPPORT; invalid flags EINVAL; `max_sockets=2` -> third ENFILE; socketpair both fds/flags/proto errors, AF_INET -> ENOTSUP, fault on sv pointer cleans up.
  - bind/getsockname pathname in MemFs: creates S_IFSOCK mode 0777&~umask/owner, relative path raw in getsockname while node absolute; bind existing -> EADDRINUSE; missing parent ENOENT; trailing/too-long/no-NUL/non-UTF8 errors; bind twice EINVAL; `addrlen` truncation output/outlen; NULL pointers EFAULT; permission checks (`require_dir_modify` EACCES), umask.
  - abstract bind/duplicate/close reuse, empty abstract len3, autobind len2 -> len8 with deterministic 00001 pattern, invalid input lengths/family.
  - unlink/rename/hardlink path behavior, stale connect ECONNREFUSED, unlink listener ENOENT for new connect, close clears owner, getsockname raw name after unlink, symlink connect follows/bind symlink EADDRINUSE.
  - listen errors/types/backlog/listen twice; accept nonblocking EAGAIN, accept4 flags validation/CLOEXEC/NONBLOCK, accept on bound-not-listening/dgram errors, accepted names, queue transfer; connect stream success/client+accepted names, type mismatch EPROTOTYPE, connected EISCONN, listener self EINVAL, dgram connect/reconnect/getpeer; path permission EACCES, abstract permission-free, missing/regular/stale errors.
  - descriptor ops: dup/fork clone refs, close last frees, O_NONBLOCK shared across dup, fstat synthetic S_IFSOCK, lseek ESPIPE, read/write on non-socket vs socket ops on file ENOTSOCK/EBADF; epoll add socket acceptance? (Task 4 readiness; can test epoll_ctl add succeeds and coil release ref).
  - shutdown validation/state flags and peer_cred semantics across socketpair/listen/connect (using active root/uid creds via `new_with_credentials` and fork if needed).
- [x] **Step 2: Run tests** verify compile/fail (new variants missing).
- [x] **Step 3: Implement** socket structs/table, id allocation, fd entry integration across exhaustive matches, syscalls above, helper address read/write, fs binding/lifecycle, fcntl/fstat/procfs, snapshot validation basic refs/invariants; temporary stubs for send/recv/sendto/recvfrom returning `ENOSYS`/not dispatched (Task 4).
- [x] **Step 4: Run `cargo test -p dinoe-kernel --test socket_contract`, then full `cargo test -p dinoe-kernel`; fix all regressions/exhaustive matches; `cargo clippy -p dinoe-kernel --all-targets -- -D warnings`.**
- [x] **Step 5: Commit** `M3h1: add AF_UNIX socket objects and control syscalls`.

### Task 4: Data plane, readiness, blocking and epoll integration

**Files:**
- Modify: `crates/dinoe-kernel/src/socket.rs`, `crates/dinoe-kernel/src/sys.rs` (do_read/do_write/readv/writev/send/recv dispatch, read_path), `crates/dinoe-kernel/src/process.rs` (BlockReason variants), `crates/dinoe-kernel/src/lib.rs` (dispatch, wake/acquire/release refs), `crates/dinoe-kernel/src/sys_poll.rs` (POLLRDHUP + socket readiness), `crates/dinoe-kernel/src/sys_event.rs` (epoll add/compare/mapping), `crates/dinoe-kernel/src/sys_timer.rs` validation if BlockReason exhaustive.
- Test: extend `crates/dinoe-kernel/tests/socket_contract.rs` and `thread_event_contract.rs` if needed.

**Interfaces:**
- Consumes: socket state Task 3, `IoOutcome`, `BlockReason`, `PollWatch`, `epoll_*`.
- Produces:
  - `sys_sendto`, `sys_recvfrom`; generic read/write/readv/writev on sockets.
  - `BlockReason::{SocketRead{sock}, SocketAccept{sock}, SocketWrite{sock,peer,needed}, SocketConnect{listener}}` with pin/wake/release logic.
  - `poll_revents_entry` socket arms + `POLLRDHUP=0x2000`; epoll socket add/compare/clone mapping including EPOLLRDHUP/ERR/HUP.
  - Blocking connect full backlog, accept, stream read/write atomic small send, dgram/seqpacket queue-full send, wake conditions; signal interruption via existing mechanism.

**Steps:**
- [x] **Step 1: Write failing tests** covering:
  - stream pair send/recv/read/write/readv/writev, peek, trunc, zero send/recv, flags DONTWAIT/NOSIGNAL/unknown/OOB; unconnected send ENOTCONN/recv EINVAL/sendto dest ENOTSUP/EISCONN; sendto on connected stream EISCONN; shutdown WR/RD/RDWR/peer close/reset states, EPIPE + SIGPIPE queueing vs MSG_NOSIGNAL, EOF and HUP/ERR masks; blocking send atomic small write with partial free and wake on drain; blocking recv wake on send; close fd-blocked validation (pin).
  - seqpacket pair/pathname: message boundaries, zero-length packet, PEEK/TRUNC full len, atomic blocking when queue full, max payload EMSGSIZE, peer close EOF/poll.
  - dgram socketpair/path/abstract: boundaries, zero-length, unbound source len0, explicit destination resolution, connected default send, reconnect, peer close ECONNREFUSED then ENOTCONN, self-send, sendto self/other, PEEK/TRUNC, max payload EMSGSIZE, queue max 32 packets/64KiB, nonblock EAGAIN, blocking send wake on drain, recvfrom source addr/trunc/null addr behavior, unconnected recv block/EAGAIN, Dgram shutdown WR/RD.
  - poll masks: fresh stream 0x14 unconnected, connected 4, data 5, full peer 0 when unsupported IN/OUT requested, half-close 0x2005, full close 0x2015, reset 0x201d, listener 0/1, dgram queue 4/5, RDHUP gated by request; ppoll blocking wake with timeout/deadline and signal EINTR; epoll add socket, EPOLLIN/OUT/ET/RDHUP/ERR/HUP mapping and wake.
  - blocking connect full backlog nonblock EAGAIN/blocking wake after accept, close listener wake ECONNREFUSED/ENOENT, accept blocking wake on connect, listener pin close-while-accept behavior consistent with existing retry (EBADF).
  - socket options: getsockopt all matrix optlen trunc/outlen/null/EFAULT, unsupported opt/level, SO_PEERCRED values socketpair/listen/connect/accepted/dgram/unconnected/effective creds, setsockopt matrix incl optlen<4/optval null/readonly/levels, SO_REUSEADDR/PASSCRED get/set, SNDBUF/RCVBUF fixed 65536.
- [x] **Step 2: Run targeted tests** verify failures (unimplemented dispatch/variants).
- [x] **Step 3: Implement** queues/data paths, blocking reasons/wake/pin, poll/epoll arms, socket options, SIGPIPE handling, validation; update all exhaustive matches.
- [x] **Step 4: Run full `cargo test -p dinoe-kernel`, `cargo test -p dinoe-core`, fmt/clippy native+wasm; fix.**
- [x] **Step 5: Commit** `M3h1: add socket data plane, readiness and blocking`.

### Task 5: Snapshot v11 and validation hardening

**Files:**
- Modify: `crates/dinoe-core/src/lib.rs` (`SNAPSHOT_VERSION=11`, `validate_machine` socket checks, snapshot tests), `crates/dinoe-kernel/src/socket.rs` (validation helper), `crates/dinoe-kernel/src/lib.rs`, tests `crates/dinoe-core/tests/timer_contract.rs` (rename/update expectation v11), new `crates/dinoe-core/tests/socket_snapshot_contract.rs` or inline core tests.
- Test: core snapshot/restore/fork tests, kernel validation tests.

**Interfaces:**
- Consumes: socket table serializable fields, Kernel snapshot.
- Produces: `SNAPSHOT_VERSION=11`; exact validation invariants §4.6; restore rejects v10/corrupt; snapshot/fork deterministic roundtrip of connected/blocked/listening/queued/dgram states.

**Steps:**
- [x] **Step 1: Write failing tests** in core: fresh socket state snapshot/restore/fork byte-identical; stream connected + unread data, listener with queued pending child, dgram queued packets, blocked SocketRead/Accept/Write/Connect states all validate/roundtrip; malformed states rejected (max_sockets exceed, refs mismatch, missing socket fd/peer/queue child, asymmetric peer, missing peer_addr, invalid address/backlog/queue caps/packet caps, stale abstract duplicates, binding owner mismatch, DgramPeer Connected missing/non-dgram, bound path socket node owner mismatch, next_ids zero/behind, v10 blob rejected); fsimage export of socket node error; `socket.elf` fixture snapshot split (added Task 6 maybe).
- [x] **Step 2: Run failing tests** verify v10/validation missing failures.
- [x] **Step 3: Implement** v11 bump, core validation for sockets/bindings/ref counts/queues/invariants, update snapshot version test names/comments.
- [x] **Step 4: Run `cargo test --workspace` (expect existing tests all green after version updates) + fmt/clippy.**
- [x] **Step 5: Commit** `M3h1: validate and serialize sockets in snapshot v11`.

### Task 6: Guest fixture, core/CLI/SDK smoke, real Alpine verification

**Files:**
- Create: `guest/programs/socket.c`; build `guest/fixtures/socket.elf`
- Modify: `guest/build.sh` if needed (auto loops programs; no change), `crates/dinoe-core/src/lib.rs` tests include fixture run/snapshot split, `crates/dinoe-cli/tests/cli.rs` (run socket fixture), `sdk/typescript/test/sdk.test.ts` (run socket fixture through WASM engine if deterministic/one test), `docs/research/...` verification notes.
- Test: fixture default/args/cli/wasm.

**Interfaces:**
- Consumes: all syscalls/constants; guest `common.h`.
- Produces: self-contained freestanding AArch64 ELF exercising pathname stream server/client in process via nonblocking/poll, abstract bind/listen/connect/accept, autobind, socketpair stream/dgram/seqpacket, blocking helper thread/fork? (single-thread deterministic with nonblocking poll plus fork/block? Use clone thread or fork; simplest poll/nonblock and full blocking using fork child? Fixture can do nonblocking loop deterministic plus blocking handshake with child process via fork if convenient; ensure prints deterministic result), shutdown/half-close, peercred, fcntl/dup/CLOEXEC, getsockopt/setsockopt, SO_PEERCRED, seqpacket/dgram zero & trunc, EPIPE/SIGPIPE maybe ignore signal masked, error checks; prints `OK` summary lines; exit 0 only if all pass.

**Steps:**
- [x] **Step 1: Write fixture `socket.c`** with checks above and expected stdout format; compile via `zig` (guest/build.sh) and add failing core/CLI/SDK tests expecting it to run with zero unsupported syscalls.
- [x] **Step 2: Run newly added tests** verify fail until fixture/core integration works; debug kernel behavior against expectations.
- [x] **Step 3: Fix kernel issues found; rebuild fixture; run core fixture tests, CLI test, Bun SDK tests.**
- [x] **Step 4: Real Alpine 3.22 arm64 smoke:** copy compiled static `socket.elf` (or compile fixture for Alpine? guest binary is static musl freestanding, should run in Alpine? It's nostdlib no libc, uses raw syscalls → runs on Linux arm64 directly! We can run `docker run --rm -v fixture:/socket.elf alpine:3.22 /socket.elf` to validate fixture against real Linux kernel too; and use Alpine BusyBox local IPC under Dinoe if helpful). Run fixture natively on Linux arm64 container to confirm expected output matches real kernel (proves fixture expectations), and under Dinoe CLI/WASM.
- [x] **Step 5: Commit** `M3h1: add AF_UNIX guest fixture and end-to-end coverage`.

### Task 7: Versions 0.13.0, docs/spec §20, WASM rebuild and full gates

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `sdk/typescript/package.json`, `crates/dinoe-cli/tests/cli.rs` version, `crates/dinoe-mcp/tests/mcp_contract.rs`, `README.md`, `sdk/typescript/README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§ status, roadmap M3h1 done, add §20 authoritative addendum; §19 historical ref), research doc verification section, plan checkboxes.
- Rebuild WASM (`cargo build -p dinoe-wasm --target wasm32-unknown-unknown --release`), embed (`bun run scripts/build.ts --skip-cargo`), release CLI.

**Interfaces:**
- Consumes: all tasks, exact test counts/sizes.
- Produces: version 0.13.0, system syscall count 128, snapshot v11, docs consistent; WASM size/imports/ABI 5 recorded; Bun tests counts recorded.

**Steps:**
- [x] **Step 1: Bump version to 0.13.0** in workspace/lock/SDK/version tests and update syscall/snapshot references in docs/spec (status/roadmap).
- [x] **Step 2: Rebuild** release WASM/embed/release CLI; verify size/imports/ABI 5, `dinoe --version`, fixture output via CLI/WASM.
- [x] **Step 3: Run full gates** fmt check, clippy native+wasm `-D warnings`, workspace tests, Bun typecheck/test, Docker Alpine fixture and smoke, record exact counts/size.
- [x] **Step 4: Update docs** README status/features/limits/deviations/verified counts, SDK README notes, spec §20 authoritative (delivered/deviations/verification/historical reference), research verification, plan checkboxes; re-run fmt/tests if touched docs only no code changes.
- [x] **Step 5: Commit** `M3h1: document AF_UNIX sockets and bump to 0.13.0`.

### Task 8: Independent review, fixes, final gates, push/CI

**Files:** all M3h1 changes.

**Steps:**
- [x] **Step 1: Dispatch two fresh independent reviewers** (Rust kernel/security/snapshot; integration/docs/ABI/parity/fixture) with time-box; collect findings severity/file/line/fix.
- [x] **Step 2: Fix every finding with regression tests**, rerun targeted + full gates, reverify high/medium with reviewer.
- [x] **Step 3: Final clean git status/diff check**, fmt/clippy native+wasm, full tests, Bun, WASM embed, release CLI, real Alpine/WASM smoke; record final counts; commit reviewed tree.
- [ ] **Step 4: Push `main`, watch GitHub Actions CI green**, update plan final delivery checkbox if needed (tiny docs commit + watch CI), report concise Indonesian summary with evidence.


## Independent review fixes

- **Integration/QA review:** fixed all findings — documented Linux dgram `SHUT_RD` empty-recv
  `EAGAIN` + 0x2005 poll quirk (code already matched the real probe; docs contradicted
  themselves), added empty-recv assertion; added `maxSockets: 64` to SDK `DEFAULT_LIMITS`
  with test; corrected README/SDK README/research doc stale WASM size, known-gaps wording,
  design links §19 history/§20 authoritative, AF_INET M3h2 framing, MCP/guest/registry
  policy scope, poll writable/shutdown wording and fixture coverage claims; aligned
  dgram/seqpacket poll writability with a 1-byte minimum at queue byte cap (test added);
  required `peer_full_close` when stream/seqpacket peer is detached (unit test added);
  fixed `write_inode_existing_at` socket-node error mapping; added targeted fork refcounts,
  exec CLOEXEC close, `/proc/self/fd`/`fdinfo`, and blocked SocketRead/Write/Connect
  snapshot roundtrip tests.
- **Rust/security review:** fixed all findings — stream `writev` now returns bytes already
  written if a later iovec fails/blocks/EAGAINs (test added); snapshot validation allows an
  unpinned `SocketWrite` peer to disappear before `poll_wakeups` (core + kernel validation
  update, unit test); `listen` backlog may shrink below queued connections without failing
  restore (validation uses the hard queue cap; core snapshot test now covers lowered backlog
  with queued clients); local `shutdown(SHUT_RDWR)` poll returns `POLLHUP` for stream/
  seqpacket/dgram (tests added); `EPOLLRDHUP` still maps `POLLHUP` for non-socket targets
  (pipe epoll test added); pathname locals require a binding inode except accepted stream/
  seqpacket children, queued children are validated globally unique across listeners (unit
  test), and `bind("path/")` on an existing node returns `EADDRINUSE` (contract test).
