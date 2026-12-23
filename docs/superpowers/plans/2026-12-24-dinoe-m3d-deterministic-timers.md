# M3d — Deterministic timers Implementation Plan

> **For agentic workers:** follow task-by-task with tests-first where practical. Steps use
> checkbox (`- [x]`) syntax for tracking.

**Goal:** Implement deterministic virtual timers — `timerfd_create/settime/gettime`, POSIX
timers (`timer_create/gettime/getoverrun/settime/delete`), interval timers
(`getitimer/setitimer`), deterministic CPU clocks, blocking signal-interruptible sleeps —
with full poll/epoll/signal/fork/exec/snapshot integration.

**Architecture:** New `dinoe-kernel::timer` module owns `TimerClock`, `TimerFd`,
`PosixTimer`/`PosixNotify`, `IntervalTimer`, pure expiry/overrun helpers. `Kernel` gains
timerfd table/refs and wall expiry; `Process`/`Thread` gain per-process POSIX timers,
interval timers, CPU time counters, and pending `SignalInfo`; `BlockReason` gains
blocking `Sleep` and `TimerFdRead`; core scheduler advances the virtual clock to
wake-capable deadlines and expires due wall/CPU timers; core validation and snapshot v8
cover all new state. ABI gains 10 syscalls and timer/clock constants; WASM ABI stays 4;
version `0.9.0`.

**Tech Stack:** Rust workspace (serde/postcard/thiserror/clap), zero-import
`wasm32-unknown-unknown`, TypeScript/Bun SDK, freestanding zig AArch64 guest fixtures.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 and §16 (to add);
research in `docs/research/2026-12-24-m3d-deterministic-timers.md`.

## Global Constraints

- Apache-2.0 clean-room; no upstream code copied; all crates except `dinoe-wasm` FFI stay
  `#![forbid(unsafe_code)]`.
- Deterministic plain serializable state; bounded allocations/objects (max 64 timerfds,
  64 POSIX timers/process); explicit typed errors; no panics on guest input; documented
  deviations; no silent gaps.
- Virtual monotonic clock only; CPU time = 1ns per retired guest instruction; wall time
  advances only when all tasks block/deadlines require (busy loops do not advance wall
  time; CPU timers fire during loops). Blocking sleeps yield/interrupt/snapshot.
- Snapshot v8 rejects v7 and earlier; `DINOEFS` v2 and manifest format 2 unchanged; WASM
  ABI 4 unchanged (no new exports); workspace/CLI/package version `0.9.0`; syscall count
  112.
- Zero fmt/clippy warnings native+wasm; all Rust/Bun tests pass; release smoke and CI
  green; docs counts/sizes only after final rebuild.

## Review Focus

- `timerfd`: validation order (new EFAULT -> flags/spec EINVAL -> fd EBADF/EINVAL), old
  pointer EFAULT after update, disarm retains interval, absolute-zero disarm, absolute
  past immediate, tick counts for periodic jumps, read 8-byte EINVAL/nonblock/blocking/
  readv scatter, poll/epoll only POLLIN when ticks>0, dup/fork/refcount/close-last,
  fcntl/lseek/fstat/write/limit/blocked-wait pin, snapshot validation.
- POSIX timers: per-process IDs/start 0/next counter across exec/fork child 0; exact
  validation order + ID consumption + alarm ID copy then EPERM; sigevent validation
  (NULL/SIGNAL/NONE/THREAD/THREAD_ID, signo 1..64, same-group target); settime unknown
  flags ignored, invalid spec before lookup, old write after update, disarm clears
  interval; gettime states (armed/pending one-shot/pending periodic/ignored/NONE);
  overrun formula and si_overrun/timer_getoverrun; periodic rearm on dequeue; ignored
  signals; delete with pending signal; target exit; CPU clocks/thread target; limit.
- itimer/nanosleep: timeval validation/order/NULL disarm/bad old ptr; real periodic
  pending/rearm/ignored; virtual/prof CPU expiry; fork/exec; sleep blocking/deadline/
  EINTR rem write/EFAULT/success untouched/ABSTIME ignored/zero/unknown flags/CPU sleep;
  signal delivery preempts timeout; snapshot mid-sleep.
- Signals/CPU: SignalInfo pending maps + cleanup on clear/ignore/exec/exit; frame
  si_code/timer fields; coalescing; CPU accounting per retired instruction; process vs
  thread CPU sleeps/timers; scheduler idle deadline selection excludes non-waking
  periodic sources (no infinite time-jump loop) but includes observed timerfds/signals/
  sleeps/poll deadlines.
- Persistence/parity: snapshot v8 canonical/validation/rejection of malformed refs,
  timers, pending info, sleeps; fork/exec/process teardown timer cleanup; Limits/TS
  defaults; WASM zero imports; guest fixture deterministic output/steps; docs.

---

### Task 1: ABI facts, timer module types and kernel state scaffolding

**Files:**
- Modify: `crates/dinoe-abi/src/{sysno.rs,time.rs,lib.rs}`; Create
  `crates/dinoe-abi/src/timerfd.rs`
- Create: `crates/dinoe-kernel/src/timer.rs`
- Modify: `crates/dinoe-kernel/src/{lib.rs,process.rs,sys.rs}` (types/state, dispatch
  stubs), `crates/dinoe-kernel/tests/thread_event_contract.rs` (unreachable arms
  compile), `crates/dinoe-abi/tests/abi_contract.rs`
- Modify: `crates/dinoe-core/src/lib.rs` (Limits mirror/version compile in later task)

**Interfaces:**
- `Sysno`: `TimerfdCreate=85`, `TimerfdSettime=86`, `TimerfdGettime=87`,
  `Getitimer=102`, `Setitimer=103`, `TimerCreate=107`, `TimerGettime=108`,
  `TimerGetoverrun=109`, `TimerSettime=110`, `TimerDelete=111`; names mapping.
- `dinoe_abi::time`: `CLOCK_PROCESS_CPUTIME_ID=2`, `CLOCK_THREAD_CPUTIME_ID=3`,
  `TIMER_ABSTIME=1`; `timerfd` constants (`TFD_TIMER_ABSTIME`,
  `TFD_TIMER_CANCEL_ON_SET`, `TFD_NONBLOCK`, `TFD_CLOEXEC`).
- `timer.rs` pure types/methods: `TimerClock`, `TimerFd`, `PosixNotify`, `PosixTimer`,
  `IntervalTimer`, `advance_periodic`, `MAX_TIMER_*` constants; `SignalInfo` in
  `process.rs`; `BlockReason::{TimerFdRead,Sleep}`; `FdEntry::TimerFd`; `Limits`
  `max_timerfds/max_posix_timers = 64`; `Process`/`Thread` timer/CPU/info fields.
- `Kernel`: `timerfds`, `next_timerfd_id`, `account_guest_instruction`, expiry helpers,
  timer clock helpers.

- [x] Step 1: Add ABI constants/syscall numbers + ABI tests (failing where behavior
  absent).
- [x] Step 2: Implement pure timer module with unit tests for periodic/overrun math,
  timerfd tick accumulation, POSIX state transitions, interval timers.
- [x] Step 3: Wire state fields, Limits, FdEntry/BlockReason variants, fd clone/release/
  refs, dispatch stubs, CPU accounting hook; fix compiler exhaustiveness; fmt/clippy.

### Task 2: Timerfd syscalls, fd semantics, poll/epoll integration

**Files:**
- Create: `crates/dinoe-kernel/src/sys_timer.rs` (timerfd + POSIX + itimer + sleep
  handlers; or split timer/timerfd modules if clearer)
- Modify: `crates/dinoe-kernel/src/{sys.rs,sys_event.rs,sys_poll.rs,lib.rs}`
- Create: `crates/dinoe-kernel/tests/timer_contract.rs` (timerfd sections)
- Modify: `crates/dinoe-core/src/lib.rs` (core validation/handlers later; compile)

**Interfaces:**
- `timerfd_create` clock/flags/perm/limit/fd; `timerfd_settime` exact order/old side
  effect; `timerfd_gettime`; timerfd `read`/`readv`/`write`/`lseek`/`fstat`/`fcntl`;
  `TimerFdRead` blocking + pin; poll/epoll readiness and observed deadline; wall expiry
  loop.

- [x] Step 1: Write failing kernel tests for timerfd create/flags/clocks/errors,
  validation order, disarm/interval, abs past/zero, periodic ticks, read/readv/nonblock/
  blocking, fcntl/lseek/fstat/write, poll/ppoll/epoll, dup/refs/limits/pin.
- [x] Step 2: Implement timerfd syscalls, fd operations, wall expiry and poll/epoll
  integration; pass tests; fmt/clippy.

### Task 3: Signal metadata, POSIX timers and interval timers

**Files:**
- Modify: `crates/dinoe-kernel/src/{timer.rs,sys_timer.rs,process.rs,sys_signal.rs,lib.rs,sys_process.rs}`
- Modify: `crates/dinoe-kernel/tests/timer_contract.rs`

**Interfaces:**
- `SignalInfo` pending maps + frame fields; queue helpers; finalize/rearm on dequeue;
  ignored disposition/flush cleanup; process/thread teardown.
- POSIX timers full API + validation order/ID consumption/alarm write+EPERM/limits/
  SIGEV modes/overrun/pending/gettime/target exit/CPU clocks; getitimer/setitimer all
  three timers + timeval validation/order/NULL/exec/fork; alarm via setitimer.
- `rt_sigaction` ignored cleanup; `raise_signal`/`raise_thread_signal` info hygiene;
  `deliver_pending_signal` timer siginfo/finalization.

- [x] Step 1: Write failing tests for POSIX create/ID/errors/sigevent, settime/gettime/
  getoverrun states, pending/overrun formula/rearm, ignored/NONE/target/delete/limits,
  itimer validation/periodic/pending/ignored/CPU, signal frame fields/coalescing/
  ignored cleanup/exec/fork.
- [x] Step 2: Implement signal metadata, POSIX/interval timer handlers and expiry
  integration; pass tests; fmt/clippy.

### Task 4: Blocking sleeps, CPU clocks and scheduler deadline integration

**Files:**
- Modify: `crates/dinoe-kernel/src/{sys_timer.rs,sys.rs,lib.rs,process.rs}`
- Modify: `crates/dinoe-core/src/lib.rs` (account instruction, scheduler/retry)
- Modify: `crates/dinoe-core/src/lib.rs` validation for timers/sleeps/signal info;
  snapshot version 8
- Modify: `crates/dinoe-kernel/tests/kernel_contract.rs` (nanosleep blocking helper),
  `crates/dinoe-kernel/tests/timer_contract.rs`

**Interfaces:**
- `clock_gettime/getres` clocks 0,1,2,3,7; `nanosleep`/`clock_nanosleep` blocking with
  Sleep reason; unknown flags only ABSTIME; EINTR rem/EFAULT rules; success rem
  untouched; CPU sleep deadlines; `retry_timed_out`; CPU timer expiry during
  accounting; scheduler `advance_next_deadline` wake-capable events + wall expiry;
  snapshot v8 validation/refcounts.

- [x] Step 1: Write failing tests for clock CPU values/resolution, blocking sleep
  deadlines/EINTR/rem/EFAULT/ABSTIME/zero/flags/CPU, CPU POSIX/itimer expiry during
  accounting, scheduler deadlock vs advance (observed/unobserved timers), snapshot v8
  roundtrip/rejection/validation unit tests.
- [x] Step 2: Implement sleep/clock handlers, CPU accounting and scheduler/validation/
  snapshot v8 changes; update existing nanosleep/snapshot tests; pass workspace tests;
  fmt/clippy.

### Task 5: Guest fixture and core end-to-end timer contract tests

**Files:**
- Create: `guest/programs/timer.c`; build `guest/fixtures/timer.elf`
- Create: `crates/dinoe-core/tests/timer_contract.rs`
- Modify: `guest/programs/common.h` if needed (syscall numbers/helpers), `guest/build.sh`
  if flags needed

**Interfaces:**
- Freestanding guest fixture modes (default timerfd/posix/itimer/sleep/signal tests;
  optional `cpu` mode for CPU timers) printing deterministic pass lines.
- Core tests: run fixture, no unsupported syscalls; snapshot/fork at checkpoints during
  blocked sleep/timer waits/pending POSIX signal/epoll; restored canonical bytes and
  identical results/steps; default SIGALRM termination; v8 version rejection.

- [x] Step 1: Write guest `timer.c` fixture and compile deterministically with
  `guest/build.sh`; create failing core contract tests.
- [x] Step 2: Run fixture through core/WASM to verify; add checkpoint snapshot/fork
  tests; pass tests; fmt/clippy.

### Task 6: SDK parity, docs, spec §16, version 0.9.0, full gates and smoke

**Files:**
- Modify: `sdk/typescript/src/index.ts` (DEFAULT_LIMITS maxTimerfds/maxPosixTimers),
  `sdk/typescript/test/sdk.test.ts` (run timer fixture via WASM), `sdk/typescript/README.md`
  if limits documented
- Modify: `README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§16 addendum,
  roadmap/known gaps), `Cargo.toml`/`Cargo.lock`, `sdk/typescript/package.json`, version
  assertions (MCP/CLI tests)
- Modify: `crates/dinoe-core/src/lib.rs` validation constants/tests for snapshot v8 as
  needed; `crates/dinoe-wasm/src/lib.rs` comments if ABI docs mention limits

**Interfaces:**
- TS `DEFAULT_LIMITS` mirrors `maxTimerfds/maxPosixTimers`; SDK test embeds/runs
  `timer.elf` through WASM; version 0.9.0; docs accurate delivered features/syscalls
  (112), snapshot v8, clock/timer deviations, test counts/WASM size.

- [x] Step 1: Update TS limits and SDK test; embed/typecheck/Bun tests.
- [x] Step 2: Bump versions; write spec §16 and README/SDK docs; roadmap remaining M3
  slices updated.
- [x] Step 3: Run full gates: fmt, native+wasm clippy `-D warnings`, workspace tests,
  WASM release imports/size, SDK embed/typecheck/Bun, release CLI `--version`/fixture and
  Alpine smoke, `git diff --check`; record counts/size in plan/spec/README.
- [x] Step 4: Independent review of full diff; fix all findings, add regressions, rerun
  gates; commit/push; watch CI green.

---

## Verification Record

- `cargo fmt --all -- --check` clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` clean.
- `cargo test --workspace`: **281 tests pass** — 4 ABI, 10 memory, 12 ELF, 28 CPU
  interpreter, 107 kernel (24 `timer_contract` + 16 unit including timer arithmetic/validation
  and credentials + 11 credential/DAC contract + 25 syscall/VFS/inode-metadata + 18
  process/signal/pipe + 13 thread/futex/event/epoll), 66 core (13 unit including blocked/
  pending and dead-target timer-state snapshot/fork capture + 7 `timer_contract` end-to-end/
  snapshot/fork + 18 M0/M1 + 7 credential/exec + 7 filesystem-image + 6 process + 6
  thread/event + 2 structural-image), 20 CLI, 8 control, 11 MCP, 14 `dinoe-oci`, 1 WASM ABI
  v4 unit.
- WASM release: **1,111,902 bytes**, zero imports, ABI version 4.
- SDK: `bun run scripts/build.ts --skip-cargo` embed succeeded, `bun run typecheck` clean,
  `bun test`: **29 tests pass** (20 engine SDK including `timer.elf` timerfd/posix/itimer/
  sleep/fork default mode and exec mode over WASM, 9 control; 417 expect calls).
- Guest fixture: `guest/build.sh` deterministically rebuilt all fixtures with only the new
  `timer.elf` added; `timer.elf` default/cpu/exec modes print expected deterministic output
  with zero unsupported syscalls.
- Release CLI: version `0.9.0`, 112 syscalls; `dinoe run guest/fixtures/timer.elf` default,
  `-- cpu`, and `--file /bin/timer=... -- exec` pass; real Alpine 3.22 OCI layout smoke
  verified root/non-root DAC plus BusyBox `sleep` and exec identity override.
- Independent review (no Critical findings; 1 High, 1 Medium, 3 Low — all fixed with
  RED→GREEN regression tests): (High) timerfd wake-capability predicate now checks
  `POLLIN`/armed/`EPOLLIN`/`EPOLLET`/`EPOLLONESHOT` state so `POLLOUT`/zero-event/
  disarmed-oneshot/unread-edge observers yield deterministic `Deadlock` instead of an
  infinite scheduler loop; (Medium) `SIGEV_THREAD_ID` wall timers can be re-armed after target
  exit and snapshot/restore/fork round-trip (`timer.elf target-rearm` + core unit capture);
  (Low) `timerfd_settime` relative overflow returns `EINVAL` before fd lookup; (Low)
  `Process.has_active_cpu_timers` cache gates instruction-accounting CPU-timer scans and is
  validated; (Low) extra regressions for unwakeable observers, fork-shared timerfd ticks/
  refcounts, exec POSIX timer-ID counter continuation, dead-target rearm, and overflow order.
  Post-fix gates: fmt/clippy native+wasm clean, 281 Rust tests, 29 Bun tests, WASM 1,111,902
  bytes zero imports.
- CI: fmt/clippy/tests/WASM/CLI/SDK gates run on pushed `main`; pinned CI workflow green after push.
