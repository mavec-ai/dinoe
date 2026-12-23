# M3d research: deterministic timers and signal-driven time

**Date:** 2026-12-24
**Scope:** after M3c DAC/credentials, the next roadmap slice from
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8: deterministic virtual timers
(`timerfd`, POSIX timers, interval timers, CPU clocks) integrated with blocking sleeps,
signals, poll/epoll, fork/snapshot, and the existing zero-import WASM engine.

No upstream source code was copied. Linux syscall numbers, structure layouts, flags and
observable rules below are ABI/behavior facts; the implementation is clean-room
Apache-2.0.

## 1. Inputs reviewed

- Design spec §8 roadmap and §13–§15 addenda; README/SDK limitations and documented
  deviations after M3c (`0.8.0`, snapshot v7, WASM ABI 4, 102 syscalls).
- Existing kernel event/blocking architecture: `BlockReason`, `Kernel::poll_wakeups`,
  `Kernel::advance_next_deadline`, `sys_poll.rs`, `sys_event.rs`, `process.rs`,
  `sys_signal.rs`, `sys_process.rs`, and core scheduler/validation in `dinoe-core`.
- Local zig 0.17.1 Linux/musl headers: `asm-generic/unistd.h`, `linux/timerfd.h`,
  `linux/time.h`, `asm-generic/siginfo.h`, `generic-musl/signal.h`, `sys/time.h`,
  `musl` `time.h`/`sys/timerfd.h`; man-pages 6.20 for `timerfd_create(2)`,
  `timer_create(2)`, `timer_getoverrun(2)`, `getitimer(2)`.
- Linux v6.12 source (fetched read-only for behavior verification):
  `fs/timerfd.c`, `kernel/time/posix-timers.c`, `kernel/time/posix-cpu-timers.c`,
  `kernel/time/itimer.c`, `kernel/time/hrtimer.c`, `kernel/signal.c`,
  `include/linux/ktime.h`, `include/linux/time64.h`, UAPI signal/time headers.
- **Real AArch64 behavior probes** (research-only, not committed): small static
  AArch64 musl C programs compiled with zig 0.17.1 and run in an Alpine 3.22
  `linux/arm64` container (kernel `6.8.0-117-generic`, default capability set). Probe
  sources/results live under ignored `target/m3d-probe/`.

## 2. Verified Linux ABI and behavior

### 2.1 Syscall numbers (asm-generic / AArch64)

`timerfd_create=85`, `timerfd_settime=86`, `timerfd_gettime=87`; `getitimer=102`,
`setitimer=103`; `timer_create=107`, `timer_gettime=108`, `timer_getoverrun=109`,
`timer_settime=110`, `timer_delete=111`. There is no `alarm(2)` syscall in asm-generic;
libc implements `alarm(2)` through `setitimer(ITIMER_REAL)`.

### 2.2 Structures and layouts (AArch64)

- `struct timespec` = `{ i64 tv_sec; i64 tv_nsec; }` (16 bytes).
- `struct itimerspec` = `{ timespec it_interval; timespec it_value; }` (32 bytes,
  interval first, value second).
- `struct timeval` = `{ i64 tv_sec; i64 tv_usec; }`; `struct itimerval` =
  `{ timeval it_interval; timeval it_value; }` (32 bytes). `ITIMER_REAL=0`,
  `ITIMER_VIRTUAL=1`, `ITIMER_PROF=2`; signals `SIGALRM=14`, `SIGVTALRM=26`,
  `SIGPROF=27`.
- `struct sigevent` (64 bytes): `sigval`/`sigev_value` 8 bytes at offset 0;
  `i32 sigev_signo` at 8; `i32 sigev_notify` at 12; union at 16. For
  `SIGEV_THREAD_ID` the thread id (`i32`) is at offset 16. `SIGEV_SIGNAL=0`,
  `SIGEV_NONE=1`, `SIGEV_THREAD=2`, `SIGEV_THREAD_ID=4`.
- `siginfo_t` (128 bytes): `si_signo` at 0, `si_errno` at 4, `si_code` at 8, fields at
  16. `SI_USER=0`, `SI_KERNEL=0x80`, `SI_TIMER=-2`. Timer layout: `si_timerid`/`_tid`
  (`i32`) at 16, `si_overrun` (`i32`) at 20, `si_value` (`sigval`, 8 bytes) at 24.
- `struct itimerspec` validity: both `tv_sec >= 0` and `0 <= tv_nsec < 1e9`.
  Linux clamps huge values to `KTIME_MAX`; Dinoe keeps its existing explicit representable
  bound (`u64` nanoseconds) and rejects durations that overflow (documented deviation).
- `timerfd` flags: `TFD_TIMER_ABSTIME=1`, `TFD_TIMER_CANCEL_ON_SET=2`,
  `TFD_CLOEXEC=O_CLOEXEC`, `TFD_NONBLOCK=O_NONBLOCK`.
- `TIMER_ABSTIME=1` for POSIX timers / `clock_nanosleep`.
- Clock IDs: `REALTIME=0`, `MONOTONIC=1`, `PROCESS_CPUTIME_ID=2`,
  `THREAD_CPUTIME_ID=3`, `MONOTONIC_RAW=4`, `REALTIME_COARSE=5`,
  `MONOTONIC_COARSE=6`, `BOOTTIME=7`, `REALTIME_ALARM=8`, `BOOTTIME_ALARM=9`,
  `SIGI_CYCLE=10`, `TAI=11`.

### 2.3 `timerfd` observed semantics

- **`timerfd_create(clockid, flags)`** accepts `CLOCK_REALTIME`, `CLOCK_MONOTONIC`,
  `CLOCK_BOOTTIME`, plus alarm clocks when CAP_WAKE_ALARM is held. Probe (no
  CAP_WAKE_ALARM): `REALTIME/MONOTONIC/BOOTTIME` succeed; `REALTIME_ALARM/BOOTTIME_ALARM`
  return `EPERM`; CPU/raw/coarse/TAI/invalid clocks return `EINVAL`. Flags accept only
  `TFD_CLOEXEC|TFD_NONBLOCK`; any other bit returns `EINVAL` before fd allocation. New fd
  is `O_RDWR` with `FD_CLOEXEC`/`O_NONBLOCK` as requested.
- **`timerfd_settime(fd, flags, new, old)` validation order:** `new` is copied from user
  (`EFAULT` if unreadable/null), flags and timespec are validated (`EINVAL` for unknown
  flag bits or invalid value/interval), then fd lookup (`EBADF` if closed, `EINVAL` if
  open but not a timerfd). `old` is written only after the timer is reprogrammed; a bad
  `old` pointer returns `EFAULT` **after** the timer changed. `flags` accepts only
  `ABSTIME|CANCEL_ON_SET`; `CANCEL_ON_SET` without `ABSTIME` is accepted.
- **Disarm/value semantics:** `it_value == 0` (both fields zero, including absolute
  timestamp 0) disarms; `it_interval` is still stored and reported by
  `timerfd_gettime` even while disarmed (probe: disarm with interval 70ms ->
  `gettime` value 0, interval 70ms). A nonzero absolute value in the past arms and
  expires immediately (readable/`ticks=1` observed without an explicit sleep).
  `settime` always clears unread `ticks` and replaces the previous schedule.
- **`timerfd_gettime`:** returns relative `it_value` (0 if disarmed/expired one-shot,
  remaining to next expiry otherwise; for a periodic timer whose expiry passed but was
  not read, it advances the schedule and accumulates missed ticks) and stored interval.
- **`read`:** length < 8 -> `EINVAL`; otherwise reads one native little-endian `u64`
  count of expirations since last successful read or `settime`, consuming it. Empty
  + nonblock -> `EAGAIN`; empty + blocking -> sleeps until expiry. `readv` succeeds when
  total bytes >= 8 and scatters the single 8-byte value across iovecs; `read` with a
  buffer > 8 returns 8 bytes. Periodic 100ms initial / 50ms interval after 260ms ->
  read returned 4 ticks (expirations at 100, 150, 200, 250ms).
- **`poll`/`epoll`:** `POLLIN`/`EPOLLIN` iff `ticks > 0`; never `POLLOUT`/HUP/ERR;
  `poll` reports only requested events (expired with only `POLLOUT` -> 0). Works with
  `ppoll`/`epoll_ctl`/`epoll_pwait`.
- **Other fd operations (probed):** `write`/`writev` -> `EINVAL`; `lseek` (noop_llseek)
  returns 0 without changing state for `SEEK_SET/CUR/END`; `fstat` is a synthetic
  regular anon inode with mode `0600`, size 0; `fcntl(F_SETFL, O_NONBLOCK)` changes the
  shared open-file-description flag (visible through `dup`); `dup`/`fork` share the same
  timer object and ticks. Closing the last reference frees/disarms it.
- `timerfd` has no `timer_getoverrun` analog; overruns are returned in the `read`
  count. `TFD_IOC_SET_TICKS` exists only with CONFIG_CHECKPOINT_RESTORE (not modeled).

### 2.4 POSIX timers (`timer_create`/`settime`/`gettime`/`getoverrun`/`delete`)

- **Per-process timers, IDs:** timers are process-wide (shared by threads), not inherited
  across `fork(2)`, and disarmed/deleted across `execve(2)`. IDs are per-process `i32`
  starting at 0 and incrementing modulo `INT_MAX` (`next_posix_timer_id =
  (id + 1) & INT_MAX`), skipping live IDs. Probe: child after fork creates timer ID 0;
  parent IDs continue; after exec next ID continues from the pre-exec counter; failed
  `timer_create` calls still consume an ID when they pass clock-class validation.
- **`timer_create` validation order (probed/source):**
  1. If `sevp != NULL`, copy 64 bytes from user (`EFAULT` before clock validation).
  2. Resolve clock class: unsupported/invalid -> `EINVAL`; clocks with no timer-create
     method (`MONOTONIC_RAW`/coarse) -> `EOPNOTSUPP`; `REALTIME_ALARM`/`BOOTTIME_ALARM`
     are valid classes but require CAP_WAKE_ALARM.
  3. Allocate timer ID and advance the counter.
  4. Validate `sigevent`: `NULL` means process-directed `SIGALRM`, value `sival_int =
     timer_id`. With non-NULL event: `notify` must be 0, 1, 2, or 4; notify 0 and 2
     require `1 <= signo <= 64`; notify 4 requires `signo` in range and
     `sigev_notify_thread_id` a live thread in the caller's thread group;
     `SIGEV_NONE` does not validate `signo`. Unknown notify / bad signo / bad tid ->
     `EINVAL` (ID already consumed, output not written).
  5. Copy 4-byte timer ID to user (`EFAULT` if unwritable; ID consumed, no timer).
  6. Clock-specific create; alarm clocks without capability return `EPERM` **after** the
     ID was written to user (probed: id variable changed to 2 on EPERM; ID consumed).
  - Probe result for `CLOCK_REALTIME/MONOTONIC/BOOTTIME/PROCESS_CPUTIME_ID/
    THREAD_CPUTIME_ID`: success. Raw/coarse: `EOPNOTSUPP`. Alarm: `EPERM`.
    TAI succeeds on Linux; Dinoe does not model TAI (documented `EINVAL` class).
  - `SIGEV_THREAD` is accepted by the raw kernel syscall and behaves as process-directed
    signal delivery; creating a userspace notification thread is a libc responsibility.
  - Default `sigevent=NULL` delivered `SIGALRM` with `si_code=SI_TIMER`, `si_timerid`,
    `si_overrun=0`, `si_value.sival_int=timer_id` (probed).
  - Reference handler delivery for SIGEV_SIGNAL with value `0x1122...`:
    `si_signo=10`, `si_code=-2`, `si_timerid=id`, `si_overrun`, `si_value` preserved.
- **`timer_settime(id, flags, new, old)`:**
  - Validation order: `new == NULL` -> `EINVAL`; bad `new` pointer -> `EFAULT`; invalid
    timespec (either value or interval) -> `EINVAL` **before** timer lookup; invalid
    timer -> `EINVAL`. Linux ignores unknown flag bits and only tests `TIMER_ABSTIME`;
    probed `flags=2` succeeded. `old` is copied out after update; bad `old` pointer
    returns `EFAULT` with the new setting already applied (probed).
  - `it_value == 0` (even under `TIMER_ABSTIME`) disarms and clears `it_interval` to 0.
    Nonzero arm stores interval, resets pending/overrun accounting, computes relative
    deadline from the timer's clock or uses absolute value converted to that clock.
  - Nonzero absolute value already in the past fires immediately (queued signal if
    deliverable); absolute zero disarms.
- **`timer_gettime`:** invalid timer -> `EINVAL` before copying output; null/bad output
  -> `EFAULT`. Reports relative remaining time + interval:
  - armed one-shot: remaining, interval 0;
  - armed periodic: remaining, interval;
  - one-shot whose signal is queued/pending: value 0, interval 0 (probed);
  - periodic while signal is pending: next future expiration remaining (computed by
    advancing the stored first expiry past `now`), interval retained; overrun not yet
    applied (probed);
  - `SIGEV_NONE` periodic: lazily advances to the next future expiry and reports it;
    one-shot expired/disarmed reports 0; overrun API always 0.
  - Linux's disarmed `SIGEV_NONE` stale hrtimer-expiry field is an implementation
    quirk; Dinoe reports strict zero for disarmed timers (documented).
- **Overrun and rearm:** at most one signal is queued per timer; while that signal is
  pending the periodic timer is inactive. On signal dequeue, missed periods are counted:
  with first expiry `E` and `now >= E`, missed overruns =
  `floor((now - E) / interval)`, next expiry = `E + (missed + 1) * interval`, clamped to
  `INT_MAX` for `timer_getoverrun`/`si_overrun`. Probe: 100ms period, signal blocked,
  sleep 350ms, unblock -> handler `si_overrun=2`, `timer_getoverrun()==2`; repeated
  `timer_gettime` while pending left overrun 0 until delivery. `timer_settime` resets
  `overrun_last` to 0. One-shot pending overrun = 0.
- **Ignored signal:** if the disposition is `SIG_IGN` (or default-ignored), expiry does
  not queue; periodic timers keep advancing (> now at access), one-shot finishes;
  `timer_getoverrun` remains 0 (probed). `SIGEV_NONE` behaves similarly with no signal.
- **`timer_delete`:** invalid ID -> `EINVAL`; removes/disarms the timer. Pending signal
  already queued may still be delivered (timer lookup then fails EINVAL).
- **Thread-targeted timers (`SIGEV_THREAD_ID`):** target tid must belong to the same
  thread group at create; signal is delivered to that thread's private pending set;
  probe delivered `si_code=SI_TIMER`/`si_timerid`. If the target thread is gone at
  expiry, Linux `send_sigqueue` fails and the periodic timer is not rearmed; Dinoe
  follows the stop rule.
- **CPU clocks:** `timer_create` accepts `CLOCK_PROCESS_CPUTIME_ID` and
  `CLOCK_THREAD_CPUTIME_ID`; expiry is measured against process/thread CPU time;
  thread CPU timer is bound to the creating thread. Linux quantizes CPU timer expiry to
  clock ticks and adds one tick on arm; Dinoe uses exact nanoseconds from deterministic
  CPU accounting (documented).
- **Explicit Linux `siginfo` details:** timer-generated signals use `SI_TIMER (-2)`;
  interval-timer `SIGALRM` from `ITIMER_REAL` uses `si_code=SI_KERNEL (128)` with
  zero sender/timer fields (probed).

### 2.5 Interval timers (`getitimer`/`setitimer`)

- `getitimer(which, value)`: invalid `which` -> `EINVAL` (checked before pointer);
  null/bad pointer -> `EFAULT`; returns `timeval` seconds + microseconds (nanoseconds
  truncated to microseconds) and configured interval.
- `setitimer(which, new, old)`: if `new != NULL`, copy/validate timeval structure first
  (`EFAULT` on bad pointer, `EINVAL` if `tv_sec < 0`, `tv_usec` outside `0..=999999`);
  then validate `which` (`EINVAL`); `old` pointer is copied after update (bad pointer
  `EFAULT` with timer updated, probed). `new == NULL` disarms (Linux quirk; probed old
  value returned, timer zero).
- `ITIMER_REAL`: microsecond-resolution wall timer on the virtual monotonic clock,
  emits `SIGALRM` to the process. A nonzero value arms and sets interval; zero value
  disarms and clears interval. Periodic restart is tied to signal dequeue (like POSIX
  timer): while `SIGALRM` pending the hrtimer is inactive; on dequeue a nonzero interval
  forwards to the next future expiration. Probe: 10ms periodic with 55ms sleep and
  handler yielded 1 hit per sleep window (coalesced legacy signal), timer retained
  interval and next future expiry. Ignored `SIGALRM` stops at first expiry (no rearm).
- `ITIMER_VIRTUAL` / `ITIMER_PROF`: process-wide CPU-time timers emitting `SIGVTALRM` /
  `SIGPROF`. Linux includes all threads' user CPU time (VIRTUAL) or user+system CPU time
  (PROF) and uses tick-granular CPU accounting. Probe showed CPU timers advance busy
  loops and are delivered at syscall/signal boundaries; `clock_gettime(2/3)` reports
  process/thread CPU clocks. Dinoe models user+system identically as retired guest
  instruction nanoseconds (documented).
- `fork`: interval timers are not inherited by the child. `execve`: interval timers are
  preserved across exec (probed: parent armed 5s real timer, direct exec child
  `getitimer` reported ~4.995s remaining / 1s interval). POSIX timers are deleted on
  exec and absent in fork child.

### 2.6 `nanosleep`, `clock_nanosleep`, clocks

- Clocks probed on Linux: `CLOCK_REALTIME` = fixed epoch + elapsed; `MONOTONIC` and
  `BOOTTIME` elapsed; CPU clocks `2`/`3` process/thread CPU nanoseconds; raw/coarse/alarm
  and TAI also readable on Linux. Resolution reported 1ns for high-res clocks (or tick
  for coarse/CPU on Linux).
- `clock_nanosleep(clockid, flags, req, rem)`:
  - validates clock first (`EINVAL`), then copies/validates `req` (`EFAULT`/`EINVAL`);
  - Linux ignores unknown flag bits and only tests `TIMER_ABSTIME` (probed flags `2`,
    `3`, `0xffffffff` all accepted as expected: relative sleep / absolute-past instant);
  - relative sleep on `REALTIME/MONOTONIC/BOOTTIME` blocks; relative CPU-clock sleeps are
    supported by Linux CPU timers (a thread sleeping on its own CPU clock cannot make
    progress without another thread/signal).
  - absolute timeout already passed returns 0 immediately without blocking.
  - `rem` (`rmtp`) is only meaningful for relative sleeps interrupted by a signal;
    with `TIMER_ABSTIME` the kernel ignores `rmtp` (probed bad pointer + absolute success
    returns 0). On successful relative sleep `rem` is untouched (probed sentinel 777
    remained 777); on zero duration untouched.
  - On signal interruption raw syscall returned `-EINTR` (`e=4`) and wrote remaining
    time to a valid `rem`. With an invalid `rem` pointer and EINTR, kernel returned
    `-EFAULT` (`e=14`), not `-EINTR` (probed). With invalid `rem` and no signal, return
    was success (pointer not touched, probed).
  - `nanosleep(req, rem)` is `clock_nanosleep(CLOCK_MONOTONIC, 0, req, rem)` with the
    same rem rules; null `req` -> `EFAULT`.
- `clock_gettime`/`clock_getres` for CPU clocks provide deterministic basis for CPU
  timers; Dinoe adds clocks 2 and 3 to its existing 0/1/7 surface with 1ns resolution.

## 3. Candidate slices compared

| Option | What it unlocks | Risk / gaps | Verdict |
|---|---|---|---|
| **A. `timerfd` only** | epoll/ppoll event loops, libuv-style timeouts, blocking reads with deadlines | Leaves `alarm`/`setitimer`, POSIX timers, signal-driven timeouts and sleep interruption absent; half of roadmap "deterministic timers" | Rejected (not complete) |
| **B. Full timer suite with blocking sleeps + deterministic CPU clocks** (`timerfd`, POSIX timers, interval timers, CPU clocks, signal siginfo/overrun, snapshot v8) | Real userland timer APIs; epoll loop deadlines; `alarm`/`SIGALRM`; POSIX periodic overrun; interruptible sleeps; deterministic CPU clocks; fork/exec/snapshot semantics | More state/validation/signals work; must integrate scheduler deadlines, signal metadata, snapshot and limits | **Chosen** |
| C. Full suite plus wall-clock `clock_settime`, `signalfd`, `pselect`/`select`, `SIGEV_THREAD` helper threads, `timerfd` checkpoint ioctl | Kernel timer breadth | Clock changes need cancellation/offset semantics; signalfd/select are separate syscall surfaces; libc owns `SIGEV_THREAD`; not needed to close timer slice | Deferred/documented |
| D. Atomic clock jumps only (existing `nanosleep`, no blocking sleep) | Smaller change | Keeps known sleep deviations: no EINTR/rem/EFAULT behavior, no sibling scheduling/snapshot mid-sleep, timers can fire during sleep but sleep cannot be interrupted at expiry; poor Linux fidelity | Rejected |

## 4. Chosen design

### 4.1 Deterministic time model

- Keep one virtual monotonic clock `clock_ns`; `REALTIME = REALTIME_EPOCH_NS +
  clock_ns`; `BOOTTIME = MONOTONIC = clock_ns`. CPU time is deterministic:
  **1 retired guest instruction = 1 ns** of CPU time. `Process.cpu_time_ns` accumulates
  all executed instructions in the process (including exited threads); each `Thread`
  has its own `cpu_time_ns`. Kernel syscall work does not add CPU time; sleeping/blocked
  time advances wall clocks only.
- `nanosleep`/`clock_nanosleep` now block via `BlockReason::Sleep { clock, deadline,
  remaining_ptr, write_remaining }`; scheduler advances virtual time to the earliest
  **wake-capable** event when every task is blocked. A sleeping thread yields to sibling
  threads; snapshots can capture blocked sleeps; deadlines wake via `retry_timed_out`;
  signals interrupt with `-EINTR` and write remaining time to `rem` (converting write
  failure to `-EFAULT` per probe; success leaves `rem` untouched; `TIMER_ABSTIME`
  ignores `rem`).
- Wall-clock timers store deadlines in the monotonic clock domain (absolute
  `CLOCK_REALTIME` timestamps convert by subtracting the fixed epoch). CPU timers store
  deadlines in process/thread CPU nanoseconds. Time conversions reject negative/invalid
  `timespec` fields and durations overflowing `u64` ns (`EINVAL`; documented bound).
- Idle advancement (`Kernel::advance_next_deadline`) considers blocked poll/epoll/futex
  deadlines, wall sleep deadlines, observed timerfd expirations (blocked `read`,
  `ppoll` watch, `epoll` interest), and wall POSIX/interval timers that can queue a
  non-ignored signal. `advance_next_deadline` sets `clock_ns` to the earliest such
  deadline and immediately expires all wall timers/queues due signals before wakeups.
  Timers that cannot make a task runnable (e.g. unobserved periodic timerfds,
  `SIGEV_NONE`, ignored signals, CPU timers while idle) do not keep the scheduler
  spinning; they are expired lazily/at any later time advance, and all-blocked with no
  wake-capable event remains deterministic `Deadlock`.

### 4.2 Timer objects and expiry model

- **Shared timer state (`dinoe-kernel::timer`)**:
  - `TimerClock { Realtime, Monotonic, Boottime, ProcessCpu, ThreadCpu }` with
    conversion/validation helpers and `TIMER_ABSTIME`/clock constants in `dinoe-abi`.
  - `TimerFd { clock, nonblock, interval_ns, next_expiry_ns: Option<u64>, ticks: u64,
    refs: u32 }` in `Kernel.timerfds` keyed by id, `next_timerfd_id`; `FdEntry::TimerFd
    { id }`. Eager deterministic expiry: when `clock_ns` reaches `next_expiry`,
    `ticks += missed_count`, periodic next strictly > now computed in O(1) with
    saturating arithmetic; `settime` replaces/clears ticks; disarm keeps interval;
    `read` consumes ticks (8-byte LE), blocking read pins object via `BlockReason::
    TimerFdRead { timer }`, nonblock `EAGAIN`; poll/epoll report `POLLIN`/`EPOLLIN`
    iff ticks > 0; fcntl/lseek/fstat/readv/write semantics per probes.
  - `PosixTimer { id, clock, notify, interval_ns, active, pending, next_expiry_ns,
    overrun_last, thread_cpu_target }` stored per `Process` in `posix_timers`
    (`BTreeMap<i32, PosixTimer>`) with `next_posix_timer_id`. `PosixNotify { None,
    Signal { signal, value, target_tid: Option<u64> } }`. Validation/order/ID
    consumption/alarm-ID-write behavior matches §2.4; per-process limit
    `max_posix_timers` (default 64) returns `EAGAIN`.
  - `IntervalTimer { active, pending, next_expiry_ns, interval_ns }` fields for
    `itimer_real`, `itimer_virtual`, `itimer_prof` on `Process`. Real uses wall
    monotonic deadline and `SIGALRM`; virtual/prof use process CPU time and
    `SIGVTALRM`/`SIGPROF`. Same pending/rearm-on-dequeue model as POSIX timers;
    ignored signal stops; `setitimer(NULL)` disarms; `getitimer`/`setitimer`
    microsecond conversions and validation order per probes.
- **Signal delivery metadata:** add `SignalInfo { code: i32, timer_id: Option<i32>,
  overrun: i32, value: i64 }` (`SI_USER=0` default, `SI_KERNEL=128` itimers,
  `SI_TIMER=-2` POSIX timers) stored in `Process.shared_signal_info` and
  `SignalState.pending_info` keyed by pending signal. Delivery builds timer `siginfo`
  (si_code, si_timerid, si_overrun, si_value); on dequeue finalizes all pending timers
  for that signal (computing overrun, rearming periodic, disarming one-shot) before
  building the frame. Signals still coalesce by number (existing model): two timers
  with the same pending signal produce one delivery, both timers finalize/rearm; this
  is documented. Ignored-disposition changes flush pending signal bits and finalize
  matching timers as ignored.
- **Immediate expiry and ordering:** arming a nonzero absolute deadline `<= now` (and
  zero-duration timer expiries) queues/expires immediately before syscall return; armed
  relative timers with zero duration are disarms for `timerfd`/POSIX and instant
  success for sleeps. `expire_wall_timers` processes timerfds by id then processes by
  pid then timer ids; CPU expiry runs inside `account_guest_instruction`. Deterministic
  order is independent of host timing.
- **Fork/exec/clone:** `fork` copies timerfd fds sharing objects via refcounts, gives
  child empty POSIX timer table/next-id 0 and disarmed interval timers; `execve`
  preserves non-CLOEXEC timerfds and interval timers, deletes POSIX timers, preserves
  the next POSIX ID counter (probed); `exit_group` clears all process timers; target
  thread exit stops/cleans thread-directed/CPU timers.

### 4.3 Process/thread signals and CPU timers

- Extend `SignalState`/`Process` with pending info maps; validate keys against pending
  bits on snapshot restore. `raise_signal`/`raise_thread_signal` keep default SI_USER
  and clear stale info on fresh queueing.
- CPU time increments in `Kernel::account_guest_instruction` called by core after each
  retired guest instruction; CPU-timer expiry checks only scan POSIX/interval timers
  when armed CPU timers exist. Thread-CPU POSIX timer targets the creating thread;
  missing target stops it without firing. Process-CPU sleep wakes as other threads
  execute; thread-CPU sleep cannot self-advance (deadlock if no other event).
- `clock_gettime`/`clock_getres` support clocks 0,1,2,3,7; alarm clock IDs 8/9 are
  rejected `EPERM` for timer creation/`timerfd_create` (Dinoe's simplified root
  capabilities do not include `CAP_WAKE_ALARM`); raw/coarse/TAI clocks are not modeled
  (`timer_create` returns `EOPNOTSUPP` for raw/coarse per Linux, TAI/invalid `EINVAL`;
  all other clock APIs `EINVAL` for unsupported IDs). Unknown flag bits for
  `timer_settime`/`clock_nanosleep` are ignored except `TIMER_ABSTIME` (verified
  kernel behavior); `timerfd` flags are strictly validated.
- Limit additions: `Limits.max_timerfds = 64`, `Limits.max_posix_timers = 64`;
  snapshot **v8** serializes timerfds, POSIX timers, interval timers, CPU counters,
  signal info and push/poll deadlines; restore validates limits/refcounts/invariants
  and rejects v7 and earlier. WASM ABI stays 4 (no new exports); TS `DEFAULT_LIMITS`
  mirrors the two fields; workspace/CLI version bumps to `0.9.0`; syscall surface
  grows from 102 to 112.

### 4.4 Explicit deviations / limits (documented)

- Deterministic CPU time = 1ns per retired guest instruction; no user/system split, no
  host CPU sampling or tick quantization; Linux's +1 tick CPU timer arming offset is
  not reproduced.
- Standard signals coalesce by number and timer `siginfo` metadata is single-entry per
  pending signal; multiple timers with the same pending signal deliver one handler
  frame (all timers finalize/rearm, overrun for the delivered timer is in frame; other
  timers report via `timer_getoverrun`). No realtime signal queue payloads (existing
  limitation); `SA_RESTART` remains unhonored (blocked sleeps/polls return `EINTR` on
  caught signal).
- `SIGEV_THREAD` raw syscall accepted as process signal delivery (libc normally
  emulates notification threads with `SIGEV_THREAD_ID`; Dinoe does not spawn helper
  threads). `SIGEV_THREAD_ID` target must be a live thread in the same process.
- `TFD_TIMER_CANCEL_ON_SET` accepted but never cancels because there is no guest
  `clock_settime`/wall-clock discontinuity; `TFD_IOC_SET_TICKS` absent (`ioctl` ->
  `ENOTTY`). Alarm clock IDs require CAP_WAKE_ALARM, unavailable in the simplified
  capability model (`EPERM`). TAI/raw/coarse clocks are not modeled.
- `nanosleep`/`clock_nanosleep`/timer timespec durations must fit `u64` ns (overflow
  `EINVAL`; Linux clamps to KTIME_MAX). Disarmed `SIGEV_NONE` timers report strict zero
  remaining (Linux has a stale hrtimer expiry quirk). CPU `ITIMER_PROF` uses the same
  deterministic CPU counter as `ITIMER_VIRTUAL`. Timerfds/blocked syscalls retain
  existing blocked-retry-by-fd-number and open-file-offset deviations.
- Blocking sleep now yields to sibling threads and is snapshotable; virtual time advances
  only when all tasks block or sleeps/deadlines require it, not while a guest busy-loops
  (Linux wall timers can fire during CPU loops; deterministic virtualization needs this
  fundamental deviation; CPU timers do fire during loops because CPU time advances per
  instruction).
- No wall-clock eager cancellation, no host timers; snapshots remain trusted artifacts
  and v8 is intentionally incompatible with v7 and earlier.

## 5. Verification strategy

- ABI tests: syscall numbers 85–87, 102–103, 107–111; clock IDs, timerfd flags,
  `TIMER_ABSTIME`, `sigevent`/`siginfo` offset facts via guest fixture/unit constants.
- Kernel `timer_contract` tests: full validation/order/error matrices for `timerfd`
  (create/flags/clocks/settime/gettime/read/readv/poll/epoll/fcntl/lseek/fstat/dup/limits/
  blocking/periodic/absolute), POSIX timers (IDs/error order/sigevent/alarm ID write/
  settime/gettime/overrun pending+delivery/SIGEV_NONE/ignored/thread-id/delete/fork/exec/
  CPU clock/limit), `getitimer`/`setitimer` (validation/NULL/periodic/pending/ignored/
  fork/exec/CPU), blocking sleeps (deadline, EINTR rem/EFAULT, success rem untouched,
  ABSTIME rem ignored, unknown flag bits, CPU sleep), `clock_gettime/getres` CPU clocks,
  snapshot validation rejects malformed timer state/refcounts/pending info.
- Core `timer_contract` tests: guest fixture `timer.elf` output; snapshot/fork at
  checkpoints (during sleep, timerfd wait, POSIX pending, epoll wait); deterministic
  replay; timerfd epoll/ppoll; POSIX signal siginfo/overrun; default SIGALRM termination;
  CPU timer fixture; snapshot v8 roundtrip/version rejection; canonical bytes.
- SDK/CLI smoke: run `timer.elf` through WASM/TS SDK (`bun test`), release CLI fixture
  smoke; real Alpine BusyBox `sleep`/`timeout`/shell `trap`/timer scenarios as host
  verification where supported (no device nodes/`/proc` assumptions).
- Final gates: fmt, native+wasm clippy `-D warnings`, workspace tests, WASM release
  size/zero imports, embed/typecheck/Bun tests, release CLI/WASM/control smoke, docs
  counts/version sync, independent diff review, commit/push, CI watch.


## 6. Post-implementation review corrections

A fresh independent review of the full diff found no Critical issues and these corrected
points (all covered by new regression tests):

- **Wakeable timerfd observation:** the scheduler idle-deadline predicate previously counted
  any blocked reader/ppoll/epoll reference to a timerfd. It now requires an actual wake path:
  `TimerFdRead`, a `ppoll` watch requesting `POLLIN` (direct timerfd or epoll fd), and an
  armed epoll interest requesting `EPOLLIN` and able to become ready under `EPOLLET`/
  `EPOLLONESHOT` state. A periodic timerfd observed only via `POLLOUT`/zero events,
  `EPOLLOUT`-only/zero-event/disarmed `EPOLLONESHOT` interests, or an `EPOLLET` interest whose
  unread ticks were already delivered now yields deterministic `Deadlock` rather than an
  infinite scheduler leap.
- **Dead thread-targeted timer rearm:** a `SIGEV_THREAD_ID` wall timer may be re-armed after
  its target thread exits (Linux arms it and stops when expiry cannot queue); snapshot
  validation now permits active/inactive such timers with a missing positive target while
  still rejecting pending timers with missing targets, target 0, other-process targets, and
  missing targets for active `CLOCK_THREAD_CPUTIME_ID` timers. A new `timer.elf
  target-rearm` mode covers the post-exit rearm and snapshot/restore/fork roundtrip; expiry
  observes the missing target and stops without firing.
- **`timerfd_settime` overflow ordering:** relative deadline overflow (`u64` ns) is validated
  with timespec/flags before fd lookup, so a closed fd plus overflowing relative duration
  returns `EINVAL` rather than `EBADF`.
- **CPU-timer scan gate:** `Process.has_active_cpu_timers` caches whether any
  `ITIMER_VIRTUAL`/`ITIMER_PROF` or POSIX CPU timer is active; `account_guest_instruction`
  increments CPU counters every instruction but only scans CPU timers when the flag is set.
  Every timer mutation refreshes the cache and snapshot validation rejects a stale flag.
- **Extra regression coverage:** fork-shared timerfd ticks/refcounts, exec preserving the
  POSIX timer-ID counter while deleting timers, and the observer/dead-target/overflow cases
  above.
