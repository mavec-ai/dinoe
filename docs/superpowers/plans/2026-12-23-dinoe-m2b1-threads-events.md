# M2b1 — Guest threads, futex, eventfd and epoll Implementation Plan

> **For agentic workers:** follow task-by-task, keep tests failing-then-passing where practical, and verify with the full gates at the end.

**Goal:** Extend Dinoe's deterministic user-space kernel from one task per process to real
AArch64 Linux threads plus the core synchronization/event surface used by real runtimes:
`clone` thread creation (shared VM/files/fs/signals), `futex`, `eventfd2`,
`epoll_create1`/`epoll_ctl`/`epoll_pwait`/`epoll_pwait2`, and the thread-aware signal,
exit, wait, exec and snapshot semantics that make those safe.

**Scope split:** M2b has two independent subsystems. This plan is **M2b1 — runtime
completeness (threads + synchronization/event multiplexing)**. **M2b2 — control protocol**
(named persistent sandboxes, CLI `create/exec/fork/snap/ls/rm`, SDK control parity, MCP
server) remains separate and must not be advertised until implemented.

**Spec/research:** design §11 (M2a addendum references §10), `docs/research/2026-12-23-m2b1-abi-facts.md`.

## Global constraints

- Apache-2.0 clean-room only; no GPL/Linux/upstream source copied; engine crates remain
  `#![forbid(unsafe_code)]` (only `dinoe-wasm` FFI has `unsafe`).
- Determinism: no host clock/RNG/threads/fs at runtime; BTreeMap ordering everywhere;
  snapshot format bumps to version 5; byte-identical round-trips for untouched state.
- Explicit semantics: every implemented syscall has documented errors/limits; unsupported
  subfeatures return `-ENOSYS`/documented errno and are recorded; no silent fallbacks.
- Bounded resources: `Limits` adds `max_threads` (default 256), `max_eventfds` (64),
  `max_epolls` (64); epoll interests capped at 1024 per instance; epoll wait events bounded
  by interests (max 1024 * 16 bytes per write); futex waiters are tasks bounded by
  `max_threads`.
- Zero fmt/clippy warnings native+wasm; all tests pass; CI green; no unrelated project mentions.

## Review focus

- **Thread identity and lifecycle:** `getpid`=TGID, `gettid`=TID; `exit` removes only the
  calling thread, `exit_group` and fatal signals remove the whole group; parent notified only
  when the last thread dies; leader exit while siblings live keeps the group Running; wait4
  sees only groups; child `clear_child_tid`/`set_tid_address` clears 32-bit word and wakes
  futex; exec kills siblings and makes the caller TID == TGID with reset signal state.
- **Address spaces and shared state:** all threads in a group share one `asid` and one
  address space; fork creates a new address space; no partial copy; page budget counts
  shared space once; snapshot validation requires tasks ↔ live threads bijection and one
  address space referenced by all group tasks.
- **Signals:** shared actions and process-directed pending vs per-thread masks/private
  pending/altstacks; process signals select a deliverable thread; thread-directed
  (tkill/tgkill) target exactly one thread; default fatal kills group; blocked syscalls
  interrupted with EINTR only for the affected thread; ignored/default-ignored signals do not
  wake blocked syscalls; SIGCHLD only on group termination.
- **Futex atomicity:** value compare + block is atomic in the cooperative model; wake wakes
  exact number deterministically by TID; requeue/compare-requeue counts and key changes;
  bitsets; relative vs absolute timeouts; timeout/ETIMEDOUT vs wake/0 vs signal/EINTR;
  no lost wakeups when value changes/wake races.
- **Event/epoll semantics:** eventfd read/write size validation, semaphore mode, overflow,
  shared object refcounts across dup/fork/close/exec/epoll-interest; epoll 16-byte AArch64
  event layout, ADD/MOD/DEL errors, level vs edge vs oneshot, EFAULT does not consume events
  or disarm, blocked epoll waiter wakes when another thread registers/changes readiness, and
  timeout/sigmask behavior matches ppoll.
- **Snapshot/validation:** every new object/refcount/block reason validated; state snapshot
  at multi-thread + blocked futex/epoll + eventfd + epoll interest round-trips and forks.

## Tasks

### Task 1: ABI constants and limits

- Modify `crates/dinoe-abi/src/sysno.rs`: add `Eventfd2=19`, `EpollCreate1=20`,
  `EpollCtl=21`, `EpollPwait=22`, `Futex=98`, `EpollPwait2=441`; names/from_u64 tests.
- Add errno values needed (`Again` exists? verify; `TimedOut=110` maybe missing, `DeadLk=35`?,
  `NotTy` exists, `Overflow`?); add only actually used errnos with tests.
- Modify `crates/dinoe-kernel/src/lib.rs` `Limits`: `max_threads=256`, `max_eventfds=64`,
  `max_epolls=64`; defaults and docs; builder validation maybe ensures `max_threads>=1`.
- Modify `crates/dinoe-abi/src/fcntl.rs` or local kernel constants for `EFD_*`, epoll flags
  (documented from research note; no new ABI module needed unless cleaner).
- Tests: ABI numbers/errno names; kernel limits defaults.

### Task 2: Thread/process kernel data model refactor

- Refactor `process.rs` into `Process` (thread group shared state: tgid/ppid/pgid/sid/
  exit_signal, fds/cloexec/cwd/umask/heap bounds, signal actions + shared_pending,
  Running/Zombie status + leader_exit_status) and `Thread` (tid/tgid, per-thread SignalState
  {pending, blocked, altstack}, blocked reason, retry_syscall, timeout/futex flags,
  clear_child_tid). Add `CloneOutcome`, `FutexKey`, new `BlockReason` variants:
  `EventFdRead { eventfd }`, `EventFdWrite { eventfd, value }`,
  `FutexWait { key, bitset, deadline }`,
  `EpollWait { epoll, deadline, old_mask }`.
- `Kernel` state: `processes: BTreeMap<tgid, Process>`, `threads: BTreeMap<tid, Thread>`,
  `active_tid`, `next_tid`, plus pipes/eventfds/epolls tables and next ids.
  Helpers: active thread/process, thread/tgid lookup, process count/thread count, pids/tids,
  switch_thread, alloc_tid, release fd entry/clone fd entry updated for new FdEntry variants.
- Core `MachineState`: `Task { tid, asid, cpu }`, scheduler `current_tid`; initial task tid 1.
  Update run loop, `is_runnable`, task drop/reconcile, signal delivery, fork/exec/fault
  paths for threads; add kernel-core reconciliation that drops tasks whose live kernel
  thread disappeared (group exit/exec sibling termination).
- Update all M2a kernel/core tests for the new split (`process()` vs `thread()`); preserve
  single-thread behavior and exact existing M2a shell/fixture outputs.
- Tests: process/thread table creation, switch, ownership reqs; core single-task regressions.

### Task 3: `clone` threads, identity, lifecycle and exec interaction

- `clone` flags validation (`CLONE_SIGHAND` requires VM; `THREAD` requires SIGHAND;
  AArch64 stack 16-byte alignment; thread requires VM/SIGHAND/FILES/FS since shared model;
  unsupported flags ENOSYS recorded; process fork shape accepts low signal + stack +
  ancillary SETTLS/SETTID/CLEARTID flags, rejects VM/FS/FILES/SIGHAND without THREAD).
- Allocate TID/TGID; create Thread and new Process/new ThreadGroup; copy/inherit state
  (workers inherit blocked mask, no pending; child altstack cleared if CLONE_VM; actions
  shared for thread / cloned for fork; fds shared by Process refs / cloned for fork with
  pipe/eventfd/epoll ref increments; heap/cwd/umask; jobs).
- Write `PARENT_SETTID` in parent memory; return `child_set_tid` in CloneOutcome for core
  to write in child memory; validate writable and rollback on EFAULT; `child_stack`,
  `child_tls` applied by core; core sets child CPU SP/TLS/x0=0/PC after svc; shared VM no
  memory clone; fork clones memory and enforces page budget; thread limit/process limit.
- `clear_child_tid`: `CLONE_CHILD_CLEARTID` and `set_tid_address(ptr)` set per-thread;
  on thread exit/group exit/exec sibling termination write 0 to 4-byte word and futex-wake
  that address; invalid address ignored at exit (no crash).
- Identity: `getpid`=tgid, `gettid`=tid, `getppid`=group ppid, `set_tid_address` returns
  tid; `tgkill`/`tkill` validate thread/group membership; process groups resolve by PID
  (group leader) or live TID as documented.
- `exit`/`exit_group`: thread exit removes only caller (leader status remembered; group
  zombie only when last thread exits and only then SIGCHLD/exit_code); exit_group/fatal
  signal terminates all threads and sets zombie status; release group fds/pipe/eventfd/epoll
  refs; reparent children; wait4 reaps group once. Core drops tasks via reconciliation.
- `execve` success from any thread kills siblings, resets signal state like M2a, closes
  CLOEXEC fds, clears old altstack/child_tid of siblings, and runner becomes TID==TGID
  (core rekeys task map/scheduler when non-leader calls exec); failure stays transactional.
- Signals on threads: refactor `sys_signal.rs` for shared actions/pending and per-thread
  masks/altstack/frames; process-directed signal delivery picks a deterministic deliverable
  thread; thread-directed delivery targets one; fatal kills group; faults deliver to faulting
  thread or kill group; blocked syscall EINTR and ppoll/epoll/sigsuspend temporary masks
  restore per-thread; SIGCHLD only on group death.
- Tests: all kernel thread lifecycle/identity/tls/stack/settid/cleartid/exec/exit_group/
  wait/reparent/signal tests; core fixture testing threads; no regressions in M2a.

### Task 4: `futex`

- Implement `sys_futex` with op validation and `FutexKey { tgid, uaddr }`, 4-byte alignment,
  checked read of guest word, expected value compare atomically.
- `FUTEX_WAIT`/`FUTEX_WAKE` and `FUTEX_WAIT_BITSET`/`FUTEX_WAKE_BITSET`: bitsets; timeout
  relative (WAIT) or absolute monotonic/realtime (WAIT_BITSET) with FUTEX_CLOCK_REALTIME
  only allowed for WAIT_BITSET; zero/past timeout immediate ETIMEDOUT; NULL infinite;
  per-thread `retry_timed_out` and `futex_woken` flags so wake returns 0 and timeout
  ETIMEDOUT without rechecking word; blocked reason participates in scheduler deadlines.
- `FUTEX_REQUEUE`/`FUTEX_CMP_REQUEUE`: deterministic wake `val` waiters by TID and requeue
  up to `val2` to `uaddr2`; compare val3 for CMP -> EAGAIN; return woken+requeued; validate
  uaddr2 alignment/writable; handle requeue with waiters bitsets.
- PI/WAKE_OP/FD/time64 unneeded on AArch64 -> ENOSYS recorded; robust list is
  length-validated (`len == 24`) with owner-death cleanup documented as absent.
- `clear_child_tid` wake integrated; signal interrupts futex with EINTR; deadlock detector
  sees futex waiters with/without deadline.
- Tests: kernel futex contract (wait/wake counts, EAGAIN, bitsets, timeout virtual clock,
  requeue/cmp, errors/alignment, wake race, EINTR, private/shared same process, deadlock);
  core scheduler/futex wake/timeout fixture; musl pthread mutex/condvar/join validation.

### Task 5: `eventfd2` and `poll` integration

- FdEntry `EventFd { id }`; `EventFd { counter, semaphore, nonblock, refs }`; flags
  validation, object/fd limits, rollback; clone/release refs across dup/dup3/F_DUPFD/fork/
  exec/close; remove object at refs 0.
- `read`/`write` eventfd: exact Linux size/value/semaphore/overflow/nonblock/blocking
  semantics; EFAULT before state change; blocking reasons/wakeups; close ignored pending.
- `fcntl F_GETFL/F_SETFL` shared eventfd nonblock; `fstat` synthetic anon inode; `lseek`
  ESPIPE; reject invalid read/write ends; validate_fd/readv/writev.
- Readiness in ppoll: POLLIN counter>0, POLLOUT writable >=1; epoll integration.
- Tests: kernel eventfd contract (read/write, semaphore, overflow block/EAGAIN, nonblock,
  zero length/size errors, blocking wake, dup/fork refs, close cleanup, ppoll readiness);
  core fixture; limits snapshot validation.

### Task 6: `epoll`

- FdEntry `Epoll { id }`; `EpollInstance { interests: BTreeMap<u32, EpollInterest>, refs }`;
  `EpollInterest { target: FdEntry, events: u32, data: u64, last_ready: u32, armed: bool,
  exclusive: bool }`; limits max_epolls/max_epoll_interests; ref increments for target
  pipes/eventfd and epoll fd refs; cleanup releases targets/interests; snapshot validation.
- `epoll_create1(flags)` O_CLOEXEC only; `epoll_ctl` ADD/DEL/MOD with all error cases,
  AArch64 16-byte event layout (events u32, data u64), target restrictions (pipes, eventfd,
  stdio; File/Dir EPERM; nested epoll ENOSYS documented), one interest per fd, EPOLLEXCLUSIVE/
  WAKEUP/ET/ONESHOT rules.
- Readiness helper reusable across ppoll and epoll for pipes/eventfd/stdio; `epoll_scan`
  deterministic BTreeMap order, level/ET/ONESHOT state updates only committed after a
  successful guest copy (EFAULT no consume/disarm); maxevents handling; round-robin/remaining
  ready interests.
- `epoll_pwait` (ms timeout) and `epoll_pwait2` (relative timespec) with temporary sigmask
  semantics, blocked EpollWait reason, wakeups when readiness changes, virtual deadline
  advancement; timeout retry returns 0; signal EINTR; maxevents validation; event write
  layout/EFAULT.
- Tests: kernel epoll contract (create/ctl errors, level/ET/oneshot, MOD rearm, DEL,
  eventfd/pipe readiness, blocking wake across thread/fork, timeout/sigmask, EFAULT, limits,
  epoll_event layout bytes); core fixture with threads/eventfd/epoll; musl/libuv-like local
  program if feasible.

### Task 7: Fixtures, core/CLI/WASM/SDK integration, docs, gates

- New committed freestanding fixture(s): `m2b1.elf` (raw clone thread, shared memory, futex
  wait/wake/requeue, clear_child_tid/join, exit_group, shared signal handling/tgkill,
  eventfd semaphore/nonblock, epoll level/ET/oneshot/sigmask/timeout) plus small support
  files if needed; update `guest/build.sh` (script auto builds).
- Core tests run fixture and verify deterministic output, unsupported empty; snapshot/fork
  round-trip at multi-thread/futex/epoll/eventfd state; validation unit tests for bad refs/
  shared asids/blocked reasons/stop. CLI rootfs test maybe run m2b1 fixture; WASM/SDK test
  run fixture over WASM and limits docs. Keep existing M2a tests green.
- Docs: README status M2b1 (0.4.0), syscall count (92 + 7 = 99? eventfd2, epoll_create1,
  epoll_ctl, epoll_pwait, epoll_pwait2, futex = 6 new -> 98 syscalls; verify count), limits,
  snapshot v5, architecture, security/known gaps; design §11 M2b1 addendum with exact
  semantics/deviations; SDK README/test; plan checklist/implementation notes.
- Real userland verification: compile local musl pthread programs (mutex/condvar/join/TLS/
  exit, futex/epoll/eventfd test) using zig cc static and dynamic with Alpine ld-musl and
  run with zero unsupported syscalls on exercised paths; re-run BusyBox M2a shell battery.
- Gates: `cargo fmt --all --check`; clippy native/wasm `-D warnings`; `cargo test --workspace`;
  wasm release + SDK build/typecheck/bun test; release CLI smoke; grep no unrelated project
  names; commit/push; CI green.

## Verification commands

```sh
export DEVELOPER_DIR=/Library/Developer/CommandLineTools
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
cargo build -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)
cargo build --release -p dinoe-cli
```


## Implementation notes (final)

- Scope delivered as M2b1 (threads/futex/eventfd/epoll); M2b2 control protocol remains
  unimplemented and unadvertised.
- ABI additions: `eventfd2(19)`, `epoll_create1(20)`, `epoll_ctl(21)`, `epoll_pwait(22)`,
  `futex(98)`, `epoll_pwait2(441)`, `ETIMEDOUT=110`; 98 syscalls total. `Limits` adds
  `max_threads=256`, `max_eventfds=64`, `max_epolls=64`; builder rejects zero
  `max_processes`/`max_threads`.
- Kernel state split into `Process` (thread group: shared fds/cwd/umask/heap/signal actions/
  shared pending/status) and `Thread` (TID, per-thread signal state, blocked reason, retry
  flags, clear_child_tid), with `processes`/`threads` maps and `active_tid`. Core tasks are
  keyed by TID and share an address-space id for threads; snapshot version is 5.
- Clone supports process fork plus thread shape requiring
  `CLONE_THREAD|CLONE_SIGHAND|CLONE_VM|CLONE_FILES|CLONE_FS`; ancillary TLS/SETTID/CLEARTID
  flags and `CLONE_SYSVSEM`/`CLONE_DETACHED` no-ops are supported. Other sharing shapes and
  clone3/vfork/PIDFD/namespaces return ENOSYS and are recorded. `execve` from a non-leader
  kills siblings and rekeys the caller to TGID (core task/scheduler rekey).
- Futex implements WAIT/WAKE/WAIT_BITSET/WAKE_BITSET/REQUEUE/CMP_REQUEUE with per-tgid keys,
  bitsets, relative/absolute virtual deadlines, deterministic TID wake order, EAGAIN/
  ETIMEDOUT/EINTR/EFAULT/EACCES/EINVAL and ENOSYS for PI/WAKE_OP/FD. Robust-list cleanup is
  a validated stub. `FUTEX_REQUEUE` returns woken+requeued per kernel API docs.
- Eventfd2 implements counter/semaphore/nonblock/overflow/refcounts/poll readiness; epoll
  implements create1/ctl/pwait/pwait2 with AArch64 16-byte event layout, level/edge/oneshot,
  deterministic round-robin ready delivery (`last_fd`), temporary sigmask, EFAULT without
  consuming events, interest refcounts and limits. Nested epoll returns ENOSYS; regular
  files/dirs return EPERM; interests are keyed by fd number per instance.
- New fixtures: `m2b1.elf`, `thread_exec.elf`, `retry_signal.elf`, `mmap_budget.elf`,
  `close_blocked.elf`, `futex_deadlock.elf`, `epoll_deadlock.elf`, `eventfd_deadlock.elf`.
  Final tests: 155 Rust tests (kernel 51, core 38, CLI 12, etc.) and 13 Bun SDK tests; wasm
  release 512,332 bytes with zero imports; clean fmt/clippy native+wasm.
- Real musl static+dynamic pthread/eventfd/epoll programs and BusyBox shell regression run
  with zero unsupported syscalls on exercised paths. Known limits (nanosleep non-blocking,
  pselect6/select/timers absent, futex PI/robust gaps, epoll nested/fd-key/edge-sampling
  simplifications, blocked syscall retry-by-fd and retry re-read behavior, pid/TID lookup
  simplification, M2b2 not implemented) are documented in design §11.2 and README.
- Independent review fixes applied after initial implementation: woken syscall retries
  complete before signal delivery (fixture `retry_signal.elf`); blocked pipe/eventfd/epoll
  waits pin object references with snapshot refcount validation (fixture `close_blocked.elf`);
  snapshot validation enforces one address space per thread group plus epoll interest and
  retry-flag invariants; `ppoll` on epoll descriptors refreshes edge state; plain
  `FUTEX_WAIT | FUTEX_CLOCK_REALTIME` returns ENOSYS with absolute realtime WAIT_BITSET
  coverage and writable `uaddr2`/32-bit `val2` requeue checks; global page caps apply to
  `brk`/`mmap` across all address spaces (fixture `mmap_budget.elf`); `epoll_ctl` validates
  the event before ADD/MOD target checks and returns ENOENT on unregistered DEL/MOD targets.
