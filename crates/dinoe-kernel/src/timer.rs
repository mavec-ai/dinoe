//! Deterministic virtual timer state and pure expiry arithmetic.
//!
//! Wall-clock timers store deadlines in the kernel's monotonic virtual clock
//! domain (`TimerClock::Realtime` absolute timestamps are converted by the
//! syscall layer before reaching these types). CPU timers store deadlines in
//! deterministic per-process or per-thread CPU nanoseconds.

use dinoe_abi::errno::Errno;
use serde::{Deserialize, Serialize};

use crate::process::NSIG;

/// Highest clock id accepted by `timerfd_create` / `timer_create` helpers in Dinoe.
pub const CLOCK_REALTIME_ID: i32 = 0;
/// Monotonic clock id.
pub const CLOCK_MONOTONIC_ID: i32 = 1;
/// Process CPU clock id.
pub const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
/// Thread CPU clock id.
pub const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
/// Raw monotonic clock id (Linux timer_create returns `EOPNOTSUPP`).
pub const CLOCK_MONOTONIC_RAW_ID: i32 = 4;
/// Coarse realtime clock id.
pub const CLOCK_REALTIME_COARSE_ID: i32 = 5;
/// Coarse monotonic clock id.
pub const CLOCK_MONOTONIC_COARSE_ID: i32 = 6;
/// Boottime clock id.
pub const CLOCK_BOOTTIME_ID: i32 = 7;
/// Realtime alarm clock id (requires `CAP_WAKE_ALARM`).
pub const CLOCK_REALTIME_ALARM_ID: i32 = 8;
/// Boottime alarm clock id (requires `CAP_WAKE_ALARM`).
pub const CLOCK_BOOTTIME_ALARM_ID: i32 = 9;

/// `SIGEV_SIGNAL` notification kind.
pub const SIGEV_SIGNAL: i32 = 0;
/// `SIGEV_NONE` notification kind.
pub const SIGEV_NONE: i32 = 1;
/// `SIGEV_THREAD` raw kernel notification kind (process-directed signal).
pub const SIGEV_THREAD: i32 = 2;
/// `SIGEV_THREAD_ID` notification kind (thread-directed signal).
pub const SIGEV_THREAD_ID: i32 = 4;

/// `ITIMER_REAL` selector.
pub const ITIMER_REAL: u64 = 0;
/// `ITIMER_VIRTUAL` selector.
pub const ITIMER_VIRTUAL: u64 = 1;
/// `ITIMER_PROF` selector.
pub const ITIMER_PROF: u64 = 2;

/// Valid clock domains for Dinoe timers and CPU accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimerClock {
    /// Wall clock with fixed deterministic epoch; deadlines are monotonic ns.
    Realtime,
    /// Monotonic elapsed virtual nanoseconds.
    Monotonic,
    /// Boottime elapsed virtual nanoseconds (same rate as monotonic).
    Boottime,
    /// Process-wide deterministic CPU nanoseconds.
    ProcessCpu,
    /// Per-thread deterministic CPU nanoseconds.
    ThreadCpu,
}

impl TimerClock {
    /// True for process/thread CPU clocks.
    #[must_use]
    pub const fn is_cpu(self) -> bool {
        matches!(self, Self::ProcessCpu | Self::ThreadCpu)
    }

    /// True for wall clocks (`REALTIME`, `MONOTONIC`, `BOOTTIME`).
    #[must_use]
    pub const fn is_wall(self) -> bool {
        !self.is_cpu()
    }

    /// Decode a clock id for `clock_gettime`/`clock_getres`/`clock_nanosleep`.
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` for unsupported or invalid clock ids.
    pub const fn from_clockid(id: u64) -> Result<Self, Errno> {
        match id {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            2 => Ok(Self::ProcessCpu),
            3 => Ok(Self::ThreadCpu),
            7 => Ok(Self::Boottime),
            _ => Err(Errno::Inval),
        }
    }

    /// Decode a `timerfd_create` clock id.
    ///
    /// # Errors
    ///
    /// Alarm clocks return `EPERM` because Dinoe's simplified root capability
    /// model does not include `CAP_WAKE_ALARM`; all other unsupported clocks
    /// return `EINVAL`.
    pub const fn from_timerfd_clockid(id: i32) -> Result<Self, Errno> {
        match id {
            CLOCK_REALTIME_ID => Ok(Self::Realtime),
            CLOCK_MONOTONIC_ID => Ok(Self::Monotonic),
            CLOCK_BOOTTIME_ID => Ok(Self::Boottime),
            CLOCK_REALTIME_ALARM_ID | CLOCK_BOOTTIME_ALARM_ID => Err(Errno::Perm),
            _ => Err(Errno::Inval),
        }
    }

    /// Decode a `timer_create` clock id.
    ///
    /// # Errors
    ///
    /// Raw/coarse clocks return `EOPNOTSUPP` (like Linux's missing
    /// `timer_create` method), alarm clocks return `EPERM`, and invalid or
    /// unsupported clocks return `EINVAL`.
    pub const fn from_posix_clockid(id: i32) -> Result<Self, Errno> {
        match id {
            CLOCK_REALTIME_ID => Ok(Self::Realtime),
            CLOCK_MONOTONIC_ID => Ok(Self::Monotonic),
            CLOCK_PROCESS_CPUTIME_ID => Ok(Self::ProcessCpu),
            CLOCK_THREAD_CPUTIME_ID => Ok(Self::ThreadCpu),
            CLOCK_BOOTTIME_ID => Ok(Self::Boottime),
            CLOCK_MONOTONIC_RAW_ID | CLOCK_REALTIME_COARSE_ID | CLOCK_MONOTONIC_COARSE_ID => {
                Err(Errno::NotSup)
            }
            CLOCK_REALTIME_ALARM_ID | CLOCK_BOOTTIME_ALARM_ID => Err(Errno::Perm),
            _ => Err(Errno::Inval),
        }
    }

    /// Numeric clock id (for diagnostics/tests).
    #[must_use]
    pub const fn id(self) -> i32 {
        match self {
            Self::Realtime => CLOCK_REALTIME_ID,
            Self::Monotonic => CLOCK_MONOTONIC_ID,
            Self::ProcessCpu => CLOCK_PROCESS_CPUTIME_ID,
            Self::ThreadCpu => CLOCK_THREAD_CPUTIME_ID,
            Self::Boottime => CLOCK_BOOTTIME_ID,
        }
    }
}

/// Compute the next expiration strictly after `now` for a periodic schedule
/// and the number of missed expirations in `[expiry, now]` (including an
/// expiration exactly at `now`). `interval` must be nonzero.
#[must_use]
pub fn advance_periodic(expiry: u64, interval: u64, now: u64) -> (u64, u64) {
    debug_assert!(interval > 0);
    let elapsed = now.saturating_sub(expiry);
    let missed = elapsed / interval;
    let periods = missed.saturating_add(1);
    let next = expiry.saturating_add(periods.saturating_mul(interval));
    (next, missed)
}

/// One `timerfd` kernel object shared by descriptors and epoll interests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerFd {
    /// Clock used to evaluate the timer.
    pub clock: TimerClock,
    /// Shared open-file-description `O_NONBLOCK` state.
    pub nonblock: bool,
    /// Stored period in nanoseconds (retained even while disarmed).
    pub interval_ns: u64,
    /// Absolute expiration in the timer's deadline domain, or `None` when disarmed.
    pub next_expiry_ns: Option<u64>,
    /// Expirations since the last read or `timerfd_settime`.
    pub ticks: u64,
    /// Live descriptor, epoll-interest, and blocked-wait references.
    pub refs: u32,
}

impl TimerFd {
    /// Create a disarmed timerfd with one descriptor reference.
    #[must_use]
    pub fn new(clock: TimerClock, nonblock: bool) -> Self {
        Self {
            clock,
            nonblock,
            interval_ns: 0,
            next_expiry_ns: None,
            ticks: 0,
            refs: 1,
        }
    }

    /// Reprogram the timer; clears unread ticks and replaces schedule/interval.
    pub fn reprogram(&mut self, next_expiry_ns: Option<u64>, interval_ns: u64) {
        self.ticks = 0;
        self.interval_ns = interval_ns;
        self.next_expiry_ns = next_expiry_ns;
    }

    /// Remaining time until the next expiration (0 when disarmed/expired).
    #[must_use]
    pub fn remaining_ns(&self, now: u64) -> u64 {
        self.next_expiry_ns
            .map_or(0, |expiry| expiry.saturating_sub(now))
    }

    /// True when this timer has an active schedule.
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.next_expiry_ns.is_some()
    }

    /// Advance an expired timer to `now`, accumulating missed periodic ticks.
    pub fn expire_at(&mut self, now: u64) {
        let Some(expiry) = self.next_expiry_ns else {
            return;
        };
        if now < expiry {
            return;
        }
        if self.interval_ns == 0 {
            self.ticks = self.ticks.saturating_add(1);
            self.next_expiry_ns = None;
        } else {
            let (next, missed) = advance_periodic(expiry, self.interval_ns, now);
            self.ticks = self.ticks.saturating_add(missed.saturating_add(1));
            self.next_expiry_ns = Some(next);
        }
    }

    /// Consume and return the accumulated ticks, resetting the counter to zero.
    pub fn take_ticks(&mut self) -> u64 {
        let ticks = self.ticks;
        self.ticks = 0;
        ticks
    }

    /// Snapshot invariant check.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.clock.is_wall() && self.refs > 0
    }
}

/// POSIX timer notification configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PosixNotify {
    /// `SIGEV_NONE`: progress observed only through `timer_gettime`.
    None,
    /// Signal notification (process-directed or thread-directed via `target_tid`).
    Signal {
        /// Signal number in `1..=NSIG`.
        signal: u8,
        /// `sigev_value` bits delivered as `si_value`.
        value: i64,
        /// `None` for process-directed (`SIGEV_SIGNAL`/`SIGEV_THREAD`);
        /// `Some(tid)` for `SIGEV_THREAD_ID`.
        target_tid: Option<u64>,
    },
}

/// One per-process POSIX timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PosixTimer {
    /// Per-process timer id (`0..=i32::MAX`).
    pub id: i32,
    /// Clock domain (wall deadlines in monotonic ns; CPU deadlines in CPU ns).
    pub clock: TimerClock,
    /// Notification configuration.
    pub notify: PosixNotify,
    /// Period in nanoseconds (0 for one-shot).
    pub interval_ns: u64,
    /// Armed and waiting for the next expiration.
    pub active: bool,
    /// A notification signal is queued and awaiting delivery; periodic rearm
    /// happens on signal dequeue using `next_expiry_ns` as the first missed expiry.
    pub pending: bool,
    /// Next expiration (or first missed expiration while `pending`).
    pub next_expiry_ns: u64,
    /// Last computed overrun reported by `timer_getoverrun`/`si_overrun`.
    pub overrun_last: i32,
    /// Creating thread id for `CLOCK_THREAD_CPUTIME_ID` timers.
    pub thread_cpu_target: Option<u64>,
}

impl PosixTimer {
    /// Create a disarmed POSIX timer with no overrun history.
    #[must_use]
    pub fn new(id: i32, clock: TimerClock, notify: PosixNotify) -> Self {
        Self {
            id,
            clock,
            notify,
            interval_ns: 0,
            active: false,
            pending: false,
            next_expiry_ns: 0,
            overrun_last: 0,
            thread_cpu_target: None,
        }
    }

    /// True for `SIGEV_NONE` timers.
    #[must_use]
    pub fn is_sigev_none(&self) -> bool {
        matches!(self.notify, PosixNotify::None)
    }

    /// Signal notification details, if any.
    #[must_use]
    pub fn signal(&self) -> Option<(u8, i64, Option<u64>)> {
        match &self.notify {
            PosixNotify::None => None,
            PosixNotify::Signal {
                signal,
                value,
                target_tid,
            } => Some((*signal, *value, *target_tid)),
        }
    }

    /// Arm the timer with a deadline and interval, resetting overrun history.
    pub fn arm(&mut self, next_expiry_ns: u64, interval_ns: u64) {
        self.interval_ns = interval_ns;
        self.active = true;
        self.pending = false;
        self.next_expiry_ns = next_expiry_ns;
        self.overrun_last = 0;
    }

    /// Disarm the timer (POSIX `it_value == 0` clears the interval).
    pub fn disarm(&mut self) {
        self.interval_ns = 0;
        self.active = false;
        self.pending = false;
        self.next_expiry_ns = 0;
        self.overrun_last = 0;
    }

    /// Stop a timer without changing its stored interval.
    pub fn stop(&mut self) {
        self.active = false;
        self.pending = false;
    }

    /// True when an armed timer's deadline is due at `now`.
    #[must_use]
    pub fn is_due(&self, now: u64) -> bool {
        self.active && !self.pending && now >= self.next_expiry_ns
    }

    /// Mark a fired timer as waiting for its queued notification signal.
    pub fn mark_pending(&mut self) {
        self.active = false;
        self.pending = true;
    }

    /// Advance a `SIGEV_NONE` or ignored-signal timer past `now`.
    pub fn expire_without_signal(&mut self, now: u64) {
        self.pending = false;
        if self.interval_ns > 0 {
            let (next, _) = advance_periodic(self.next_expiry_ns, self.interval_ns, now);
            self.next_expiry_ns = next;
            self.active = true;
        } else {
            self.active = false;
        }
    }

    /// Finalize a pending notification on signal dequeue: compute overrun,
    /// rearm periodic timers, and return the overrun count.
    pub fn finalize_dequeue(&mut self, now: u64) -> i32 {
        self.pending = false;
        if self.interval_ns > 0 {
            let (next, missed) = advance_periodic(self.next_expiry_ns, self.interval_ns, now);
            self.next_expiry_ns = next;
            self.active = true;
            let overrun = i32::try_from(missed).unwrap_or(i32::MAX);
            self.overrun_last = overrun;
            overrun
        } else {
            self.active = false;
            self.overrun_last = 0;
            0
        }
    }

    /// Remaining time and interval reported by `timer_gettime(2)` at `now`.
    #[must_use]
    pub fn gettime(&self, now: u64) -> (u64, u64) {
        if self.interval_ns > 0 {
            if self.pending {
                let (next, _) = advance_periodic(self.next_expiry_ns, self.interval_ns, now);
                return (next.saturating_sub(now), self.interval_ns);
            }
            if self.active {
                let remaining = if now >= self.next_expiry_ns {
                    if self.is_sigev_none() { 0 } else { 1 }
                } else {
                    self.next_expiry_ns - now
                };
                return (remaining, self.interval_ns);
            }
            return (0, self.interval_ns);
        }
        if self.active && !self.pending {
            return (self.next_expiry_ns.saturating_sub(now), 0);
        }
        (0, 0)
    }

    /// Snapshot invariant check (not including cross-table target existence).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.id < 0 || self.overrun_last < 0 {
            return false;
        }
        if let PosixNotify::Signal { signal, .. } = &self.notify {
            if *signal == 0 || *signal > NSIG {
                return false;
            }
        }
        if self.pending && (self.active || self.is_sigev_none()) {
            return false;
        }
        if self.clock == TimerClock::ThreadCpu {
            self.thread_cpu_target.is_some_and(|tid| tid > 0)
        } else {
            self.thread_cpu_target.is_none()
        }
    }
}

/// Per-process interval timer state (`ITIMER_REAL`/`VIRTUAL`/`PROF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IntervalTimer {
    /// Armed and counting down (not waiting for a pending signal).
    pub active: bool,
    /// A signal was queued and the periodic rearm waits for signal dequeue.
    pub pending: bool,
    /// Absolute deadline (or first missed expiry while pending).
    pub next_expiry_ns: u64,
    /// Periodic interval in nanoseconds (0 for one-shot).
    pub interval_ns: u64,
}

impl IntervalTimer {
    /// Arm the interval timer.
    pub fn arm(&mut self, next_expiry_ns: u64, interval_ns: u64) {
        self.active = true;
        self.pending = false;
        self.next_expiry_ns = next_expiry_ns;
        self.interval_ns = interval_ns;
    }

    /// Disarm and clear the interval (`ITIMER_REAL` `setitimer(0)` semantics).
    pub fn disarm_clear(&mut self) {
        self.active = false;
        self.pending = false;
        self.next_expiry_ns = 0;
        self.interval_ns = 0;
    }

    /// Disarm while storing a new interval (CPU timer `setitimer(0)` semantics).
    pub fn disarm_with_interval(&mut self, interval_ns: u64) {
        self.active = false;
        self.pending = false;
        self.next_expiry_ns = 0;
        self.interval_ns = interval_ns;
    }

    /// True when an armed timer is due at `now`.
    #[must_use]
    pub fn is_due(&self, now: u64) -> bool {
        self.active && !self.pending && now >= self.next_expiry_ns
    }

    /// Mark a fired timer as waiting for its signal.
    pub fn mark_pending(&mut self) {
        self.active = false;
        self.pending = true;
    }

    /// Stop the timer after an ignored-signal expiry (keeps interval).
    pub fn stop(&mut self) {
        self.active = false;
        self.pending = false;
    }

    /// Finalize a pending signal dequeue: rearm periodic timers past `now`.
    pub fn finalize_dequeue(&mut self, now: u64) {
        self.pending = false;
        if self.interval_ns > 0 {
            let (next, _) = advance_periodic(self.next_expiry_ns, self.interval_ns, now);
            self.next_expiry_ns = next;
            self.active = true;
        } else {
            self.active = false;
        }
    }

    /// Remaining time and interval reported by `getitimer` at `now`.
    #[must_use]
    pub fn get_remaining(&self, now: u64) -> (u64, u64) {
        if self.active && !self.pending {
            (self.next_expiry_ns.saturating_sub(now), self.interval_ns)
        } else {
            (0, self.interval_ns)
        }
    }

    /// True when there is nothing armed or pending.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        !self.active && !self.pending
    }

    /// Snapshot invariant check.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !(self.active && self.pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_ids_map_supported_linux_classes() {
        assert_eq!(TimerClock::from_clockid(0), Ok(TimerClock::Realtime));
        assert_eq!(TimerClock::from_clockid(1), Ok(TimerClock::Monotonic));
        assert_eq!(TimerClock::from_clockid(2), Ok(TimerClock::ProcessCpu));
        assert_eq!(TimerClock::from_clockid(3), Ok(TimerClock::ThreadCpu));
        assert_eq!(TimerClock::from_clockid(7), Ok(TimerClock::Boottime));
        assert_eq!(TimerClock::from_clockid(4), Err(Errno::Inval));
        assert_eq!(TimerClock::from_timerfd_clockid(8), Err(Errno::Perm));
        assert_eq!(TimerClock::from_timerfd_clockid(2), Err(Errno::Inval));
        assert_eq!(TimerClock::from_posix_clockid(4), Err(Errno::NotSup));
        assert_eq!(TimerClock::from_posix_clockid(9), Err(Errno::Perm));
        assert_eq!(TimerClock::from_posix_clockid(11), Err(Errno::Inval));
        assert!(TimerClock::ProcessCpu.is_cpu());
        assert!(TimerClock::Boottime.is_wall());
    }

    #[test]
    fn periodic_advance_reports_missed_expiries_and_next_future_deadline() {
        assert_eq!(advance_periodic(100, 50, 100), (150, 0));
        assert_eq!(advance_periodic(100, 50, 149), (150, 0));
        assert_eq!(advance_periodic(100, 50, 150), (200, 1));
        assert_eq!(advance_periodic(100, 50, 260), (300, 3));
        assert_eq!(advance_periodic(100, 100, 350), (400, 2));
    }

    #[test]
    fn timerfd_periodic_expiry_accumulates_ticks_and_read_consumes() {
        let mut fd = TimerFd::new(TimerClock::Monotonic, false);
        assert_eq!(fd.remaining_ns(0), 0);
        fd.reprogram(Some(100), 50);
        assert_eq!(fd.remaining_ns(40), 60);
        fd.expire_at(40);
        assert_eq!(fd.ticks, 0);
        fd.expire_at(100);
        assert_eq!(fd.ticks, 1);
        assert_eq!(fd.next_expiry_ns, Some(150));
        fd.expire_at(260);
        assert_eq!(fd.ticks, 4);
        assert_eq!(fd.next_expiry_ns, Some(300));
        assert_eq!(fd.take_ticks(), 4);
        assert_eq!(fd.ticks, 0);
        fd.expire_at(300);
        assert_eq!(fd.take_ticks(), 1);
        // Reprogramming clears unread ticks.
        fd.expire_at(350);
        assert_eq!(fd.ticks, 1);
        fd.reprogram(None, 70);
        assert_eq!(fd.ticks, 0);
        assert_eq!(fd.next_expiry_ns, None);
        assert_eq!(fd.interval_ns, 70);
    }

    #[test]
    fn timerfd_oneshot_expiry_and_disarm() {
        let mut fd = TimerFd::new(TimerClock::Realtime, true);
        fd.reprogram(Some(100), 0);
        fd.expire_at(99);
        assert_eq!(fd.ticks, 0);
        fd.expire_at(100);
        assert_eq!(fd.ticks, 1);
        assert_eq!(fd.next_expiry_ns, None);
        assert_eq!(fd.remaining_ns(1000), 0);
        fd.expire_at(200);
        assert_eq!(fd.ticks, 1);
    }

    #[test]
    fn posix_periodic_pending_overrun_and_rearm() {
        let mut timer = PosixTimer::new(
            7,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 10,
                value: 0x1234,
                target_tid: None,
            },
        );
        timer.arm(100, 100);
        assert!(timer.is_due(100));
        timer.mark_pending();
        assert!(!timer.active && timer.pending);
        // While pending gettime reports the next future expiry and interval.
        assert_eq!(timer.gettime(350), (50, 100));
        assert_eq!(timer.overrun_last, 0);
        let overrun = timer.finalize_dequeue(350);
        assert_eq!(overrun, 2);
        assert_eq!(timer.overrun_last, 2);
        assert!(timer.active && !timer.pending);
        assert_eq!(timer.next_expiry_ns, 400);
        assert_eq!(timer.gettime(350), (50, 100));
        // Next expiry at 400, no missed intervals at dequeue time.
        timer.mark_pending();
        assert_eq!(timer.finalize_dequeue(400), 0);
        assert_eq!(timer.next_expiry_ns, 500);
        // Disarming clears interval, pending and overrun.
        timer.mark_pending();
        timer.disarm();
        assert_eq!(timer.gettime(500), (0, 0));
        assert_eq!(timer.overrun_last, 0);
    }

    #[test]
    fn posix_oneshot_and_none_and_ignored_states() {
        let mut one = PosixTimer::new(
            1,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 14,
                value: 0,
                target_tid: None,
            },
        );
        one.arm(100, 0);
        assert_eq!(one.gettime(40), (60, 0));
        one.mark_pending();
        assert_eq!(one.gettime(200), (0, 0));
        assert_eq!(one.finalize_dequeue(200), 0);
        assert!(!one.active && !one.pending);

        let mut none = PosixTimer::new(2, TimerClock::Monotonic, PosixNotify::None);
        none.arm(100, 50);
        assert_eq!(none.gettime(40), (60, 50));
        none.expire_without_signal(260);
        assert_eq!(none.next_expiry_ns, 300);
        assert_eq!(none.gettime(260), (40, 50));
        assert_eq!(none.overrun_last, 0);
        none.arm(100, 0);
        none.expire_without_signal(100);
        assert!(!none.active);
        assert_eq!(none.gettime(100), (0, 0));

        let mut ignored = PosixTimer::new(
            3,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 10,
                value: 0,
                target_tid: None,
            },
        );
        ignored.arm(100, 100);
        ignored.expire_without_signal(350);
        assert!(ignored.active && !ignored.pending);
        assert_eq!(ignored.next_expiry_ns, 400);
        assert_eq!(ignored.overrun_last, 0);
    }

    #[test]
    fn interval_timer_periodic_pending_rearm_and_ignored_stop() {
        let mut it = IntervalTimer::default();
        assert!(it.is_idle());
        it.arm(100, 50);
        assert_eq!(it.get_remaining(40), (60, 50));
        assert!(it.is_due(100));
        it.mark_pending();
        assert_eq!(it.get_remaining(120), (0, 50));
        it.finalize_dequeue(210);
        assert!(it.active && !it.pending);
        assert_eq!(it.next_expiry_ns, 250);
        assert_eq!(it.get_remaining(210), (40, 50));
        it.mark_pending();
        it.finalize_dequeue(250);
        assert_eq!(it.next_expiry_ns, 300);
        it.stop();
        assert!(it.is_idle());
        assert_eq!(it.get_remaining(1000), (0, 50));
        it.disarm_clear();
        assert_eq!(it.interval_ns, 0);
        it.disarm_with_interval(70);
        assert_eq!(it.interval_ns, 70);
        assert!(!it.active);
    }

    #[test]
    fn invariant_validation_helpers_reject_bad_state() {
        let mut fd = TimerFd::new(TimerClock::Monotonic, false);
        assert!(fd.is_valid());
        fd.refs = 0;
        assert!(!fd.is_valid());
        fd.refs = 1;
        fd.clock = TimerClock::ProcessCpu;
        assert!(!fd.is_valid());

        let mut timer = PosixTimer::new(0, TimerClock::Monotonic, PosixNotify::None);
        assert!(timer.is_valid());
        timer.pending = true;
        assert!(!timer.is_valid(), "SIGEV_NONE cannot be pending");
        timer.pending = false;
        timer.active = true;
        timer.pending = true;
        assert!(!timer.is_valid(), "active and pending are exclusive");
        let mut bad_sig = PosixTimer::new(
            0,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 65,
                value: 0,
                target_tid: None,
            },
        );
        assert!(!bad_sig.is_valid());
        bad_sig.notify = PosixNotify::Signal {
            signal: 10,
            value: 0,
            target_tid: None,
        };
        bad_sig.clock = TimerClock::ThreadCpu;
        assert!(!bad_sig.is_valid());
        bad_sig.thread_cpu_target = Some(1);
        assert!(bad_sig.is_valid());
        let it = IntervalTimer {
            active: true,
            pending: true,
            ..IntervalTimer::default()
        };
        assert!(!it.is_valid());
    }
}
