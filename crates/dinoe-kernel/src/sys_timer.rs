//! Timer, clock-sleep, signal-queueing and CPU-accounting syscalls.

use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
use dinoe_abi::time::{NANOS_PER_SEC, REALTIME_EPOCH_NS, TIMER_ABSTIME};
use dinoe_abi::timerfd::{TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET};
use dinoe_mem::GuestMemory;

use crate::process::{
    BlockReason, NSIG, SIG_DFL, SIG_IGN, SIGALRM, SIGKILL, SIGPROF, SIGVTALRM, SignalInfo,
    default_ignored,
};
use crate::timer::{
    ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL, PosixNotify, PosixTimer, SIGEV_NONE, SIGEV_SIGNAL,
    SIGEV_THREAD, SIGEV_THREAD_ID, TimerClock, TimerFd,
};
use crate::{FdEntry, Kernel, SyscallReply};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalQueueOutcome {
    Queued,
    Ignored,
    TargetGone,
}

/// Parse a Linux `timespec` pair into checked nanoseconds.
fn decode_timespec(sec: i64, nsec: i64) -> Result<u64, Errno> {
    if sec < 0 || !(0..NANOS_PER_SEC as i64).contains(&nsec) {
        return Err(Errno::Inval);
    }
    (sec as u64)
        .checked_mul(NANOS_PER_SEC)
        .and_then(|value| value.checked_add(nsec as u64))
        .ok_or(Errno::Inval)
}

fn decode_timeval(sec: i64, usec: i64) -> Result<u64, Errno> {
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(Errno::Inval);
    }
    (sec as u64)
        .checked_mul(NANOS_PER_SEC)
        .and_then(|value| value.checked_add((usec as u64) * 1_000))
        .ok_or(Errno::Inval)
}

fn encode_timespec(ns: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&((ns / NANOS_PER_SEC) as i64).to_le_bytes());
    out[8..16].copy_from_slice(&((ns % NANOS_PER_SEC) as i64).to_le_bytes());
    out
}

fn encode_timeval(ns: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&((ns / NANOS_PER_SEC) as i64).to_le_bytes());
    out[8..16].copy_from_slice(&(((ns % NANOS_PER_SEC) / 1_000) as i64).to_le_bytes());
    out
}

fn decode_itimerspec(raw: &[u8]) -> Result<(u64, u64), Errno> {
    let interval = decode_timespec(
        i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8])),
        i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8])),
    )?;
    let value = decode_timespec(
        i64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8])),
        i64::from_le_bytes(raw[24..32].try_into().unwrap_or([0; 8])),
    )?;
    Ok((value, interval))
}

fn read_itimerspec(mem: &GuestMemory, ptr: u64) -> Result<(u64, u64), Errno> {
    let raw = mem.read(ptr, 32).map_err(|_| Errno::Fault)?;
    decode_itimerspec(&raw)
}

fn write_itimerspec(
    mem: &mut GuestMemory,
    ptr: u64,
    value_ns: u64,
    interval_ns: u64,
) -> Result<(), Errno> {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&encode_timespec(interval_ns));
    out[16..32].copy_from_slice(&encode_timespec(value_ns));
    mem.write(ptr, &out).map_err(|_| Errno::Fault)
}

fn decode_itimerval(raw: &[u8]) -> Result<(u64, u64), Errno> {
    let interval = decode_timeval(
        i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8])),
        i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8])),
    )?;
    let value = decode_timeval(
        i64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8])),
        i64::from_le_bytes(raw[24..32].try_into().unwrap_or([0; 8])),
    )?;
    Ok((value, interval))
}

fn read_itimerval(mem: &GuestMemory, ptr: u64) -> Result<(u64, u64), Errno> {
    let raw = mem.read(ptr, 32).map_err(|_| Errno::Fault)?;
    decode_itimerval(&raw)
}

fn write_itimerval(
    mem: &mut GuestMemory,
    ptr: u64,
    value_ns: u64,
    interval_ns: u64,
) -> Result<(), Errno> {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&encode_timeval(interval_ns));
    out[16..32].copy_from_slice(&encode_timeval(value_ns));
    mem.write(ptr, &out).map_err(|_| Errno::Fault)
}

struct SigeventRaw {
    value: i64,
    signo: i32,
    notify: i32,
    thread_id: i32,
}

fn decode_sigevent(raw: &[u8]) -> SigeventRaw {
    SigeventRaw {
        value: i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8])),
        signo: i32::from_le_bytes(raw[8..12].try_into().unwrap_or([0; 4])),
        notify: i32::from_le_bytes(raw[12..16].try_into().unwrap_or([0; 4])),
        thread_id: i32::from_le_bytes(raw[16..20].try_into().unwrap_or([0; 4])),
    }
}

fn valid_signal(signo: i32) -> bool {
    (1..=i32::from(NSIG)).contains(&signo)
}

impl Kernel {
    // -----------------------------------------------------------------
    // Clock/sleep helpers
    // -----------------------------------------------------------------

    /// Current value of a sleep/timer clock deadline domain for `(tgid, tid)`.
    pub(crate) fn sleep_clock_now(&self, clock: TimerClock, tgid: u64, tid: u64) -> Option<u64> {
        match clock {
            TimerClock::Realtime | TimerClock::Monotonic | TimerClock::Boottime => {
                Some(self.clock_ns)
            }
            TimerClock::ProcessCpu => self.processes.get(&tgid).map(|process| process.cpu_time_ns),
            TimerClock::ThreadCpu => self
                .threads
                .get(&tid)
                .filter(|thread| thread.tgid == tgid)
                .map(|thread| thread.cpu_time_ns),
        }
    }

    /// Current value of a POSIX timer's clock domain.
    pub(crate) fn timer_now_for_clock(
        &self,
        tgid: u64,
        clock: TimerClock,
        thread_cpu_target: Option<u64>,
    ) -> Option<u64> {
        match clock {
            TimerClock::Realtime | TimerClock::Monotonic | TimerClock::Boottime => {
                Some(self.clock_ns)
            }
            TimerClock::ProcessCpu => self.processes.get(&tgid).map(|process| process.cpu_time_ns),
            TimerClock::ThreadCpu => thread_cpu_target.and_then(|tid| {
                self.threads
                    .get(&tid)
                    .filter(|thread| thread.tgid == tgid)
                    .map(|thread| thread.cpu_time_ns)
            }),
        }
    }

    fn posix_timer_gettime_at(&self, tgid: u64, timer: &PosixTimer) -> (u64, u64) {
        let Some(now) = self.timer_now_for_clock(tgid, timer.clock, timer.thread_cpu_target) else {
            return (0, 0);
        };
        timer.gettime(now)
    }

    // -----------------------------------------------------------------
    // timerfd syscalls
    // -----------------------------------------------------------------

    pub(crate) fn sys_timerfd_create(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let flags = args[1] as u32;
        if flags & !(TFD_CLOEXEC | TFD_NONBLOCK) != 0 {
            return Err(Errno::Inval);
        }
        let clock_id = args[0] as u32 as i32;
        let clock = TimerClock::from_timerfd_clockid(clock_id)?;
        if self.timerfds.len() >= self.limits.max_timerfds {
            return Err(Errno::NFile);
        }
        let fd = self.alloc_fd_from(0)?;
        let id = loop {
            let id = self.next_timerfd_id;
            self.next_timerfd_id = self.next_timerfd_id.wrapping_add(1).max(1);
            if !self.timerfds.contains_key(&id) {
                break id;
            }
        };
        let nonblock = flags & O_NONBLOCK != 0;
        self.timerfds.insert(id, TimerFd::new(clock, nonblock));
        let process = self.active_process_mut();
        process.fds.insert(fd, FdEntry::TimerFd { id });
        if flags & O_CLOEXEC != 0 {
            process.cloexec.insert(fd);
        }
        Ok(SyscallReply::Value(u64::from(fd)))
    }

    fn timerfd_id_for_fd(&self, fd: u32) -> Result<u64, Errno> {
        match self.active_process().fds.get(&fd) {
            None => Err(Errno::BadF),
            Some(FdEntry::TimerFd { id }) if self.timerfds.contains_key(id) => Ok(*id),
            Some(_) => Err(Errno::Inval),
        }
    }

    pub(crate) fn sys_timerfd_settime(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let flags = args[1] as u32;
        let (value_ns, interval_ns) = read_itimerspec(mem, args[2])?;
        if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
            return Err(Errno::Inval);
        }
        let now = self.clock_ns;
        // Relative deadline overflow is part of timespec validation and must
        // precede fd lookup; absolute timestamps cannot overflow this way.
        let relative_expiry = if value_ns != 0 && flags & TFD_TIMER_ABSTIME == 0 {
            Some(now.checked_add(value_ns).ok_or(Errno::Inval)?)
        } else {
            None
        };
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let id = self.timerfd_id_for_fd(fd)?;
        let (old_remaining, old_interval, clock) = {
            let timer = self.timerfds.get(&id).ok_or(Errno::BadF)?;
            (timer.remaining_ns(now), timer.interval_ns, timer.clock)
        };
        let next_expiry = if value_ns == 0 {
            None
        } else if flags & TFD_TIMER_ABSTIME != 0 {
            Some(match clock {
                TimerClock::Realtime => value_ns.saturating_sub(REALTIME_EPOCH_NS),
                _ => value_ns,
            })
        } else {
            relative_expiry
        };
        if let Some(timer) = self.timerfds.get_mut(&id) {
            timer.reprogram(next_expiry, interval_ns);
            if timer.is_armed() && timer.next_expiry_ns.is_some_and(|expiry| expiry <= now) {
                timer.expire_at(now);
            }
        }
        if args[3] != 0 {
            write_itimerspec(mem, args[3], old_remaining, old_interval)?;
        }
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn sys_timerfd_gettime(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let id = self.timerfd_id_for_fd(fd)?;
        let (remaining, interval) = {
            let timer = self.timerfds.get(&id).ok_or(Errno::BadF)?;
            (timer.remaining_ns(self.clock_ns), timer.interval_ns)
        };
        write_itimerspec(mem, args[1], remaining, interval)?;
        Ok(SyscallReply::Value(0))
    }

    // -----------------------------------------------------------------
    // POSIX timers
    // -----------------------------------------------------------------

    pub(crate) fn sys_timer_create(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let sev_ptr = args[1];
        let sev_raw = if sev_ptr != 0 {
            let raw = mem.read(sev_ptr, 64).map_err(|_| Errno::Fault)?;
            Some(decode_sigevent(&raw))
        } else {
            None
        };
        let clock_id = args[0] as u32 as i32;
        let (clock, alarm_clock) = match clock_id {
            0 => (Some(TimerClock::Realtime), false),
            1 => (Some(TimerClock::Monotonic), false),
            2 => (Some(TimerClock::ProcessCpu), false),
            3 => (Some(TimerClock::ThreadCpu), false),
            7 => (Some(TimerClock::Boottime), false),
            8 | 9 => (None, true),
            _ => match TimerClock::from_posix_clockid(clock_id) {
                Err(err) => return Err(err),
                Ok(clock) => (Some(clock), false),
            },
        };
        let tgid = self.active_tgid();
        let tid = self.active_tid;
        {
            let process = self.processes.get(&tgid).ok_or(Errno::Srch)?;
            if process.posix_timers.len() >= self.limits.max_posix_timers {
                return Err(Errno::Again);
            }
        }
        // Allocate and advance the per-process timer id (Linux consumes an id
        // for every create that reaches this point, including failed sigevent
        // validation and alarm-capability errors).
        let mut allocated = None;
        let attempts = self.limits.max_posix_timers.saturating_add(1);
        for _ in 0..attempts {
            let process = self.processes.get_mut(&tgid).ok_or(Errno::Srch)?;
            let candidate = process.next_posix_timer_id & 0x7fff_ffff;
            process.next_posix_timer_id = (candidate + 1) & 0x7fff_ffff;
            if !process.posix_timers.contains_key(&(candidate as i32)) {
                allocated = Some(candidate as i32);
                break;
            }
        }
        let id = allocated.ok_or(Errno::Again)?;
        let notify = match sev_raw {
            None => PosixNotify::Signal {
                signal: SIGALRM,
                value: i64::from(id),
                target_tid: None,
            },
            Some(raw) => match raw.notify {
                SIGEV_NONE => PosixNotify::None,
                SIGEV_SIGNAL | SIGEV_THREAD => {
                    if !valid_signal(raw.signo) {
                        return Err(Errno::Inval);
                    }
                    PosixNotify::Signal {
                        signal: raw.signo as u8,
                        value: raw.value,
                        target_tid: None,
                    }
                }
                SIGEV_THREAD_ID => {
                    if raw.thread_id <= 0 || !valid_signal(raw.signo) {
                        return Err(Errno::Inval);
                    }
                    let target = raw.thread_id as u64;
                    let valid = self
                        .threads
                        .get(&target)
                        .is_some_and(|thread| thread.tgid == tgid);
                    if !valid {
                        return Err(Errno::Inval);
                    }
                    PosixNotify::Signal {
                        signal: raw.signo as u8,
                        value: raw.value,
                        target_tid: Some(target),
                    }
                }
                _ => return Err(Errno::Inval),
            },
        };
        // The kernel writes the timer id before clock-specific creation; alarm
        // clocks then fail CAP_WAKE_ALARM after the write.
        let id_bytes = id.to_le_bytes();
        mem.write(args[2], &id_bytes).map_err(|_| Errno::Fault)?;
        if alarm_clock {
            return Err(Errno::Perm);
        }
        let clock = clock.ok_or(Errno::Inval)?;
        let mut timer = PosixTimer::new(id, clock, notify);
        if clock == TimerClock::ThreadCpu {
            timer.thread_cpu_target = Some(tid);
        }
        let process = self.processes.get_mut(&tgid).ok_or(Errno::Srch)?;
        process.posix_timers.insert(id, timer);
        self.refresh_cpu_timers(tgid);
        Ok(0)
    }

    fn parse_timer_id(arg: u64) -> i32 {
        arg as u32 as i32
    }

    pub(crate) fn sys_timer_settime(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let id = Self::parse_timer_id(args[0]);
        if args[2] == 0 {
            return Err(Errno::Inval);
        }
        let (value_ns, interval_ns) = read_itimerspec(mem, args[2])?;
        let flags = args[1];
        let absolute = flags & TIMER_ABSTIME != 0;
        let tgid = self.active_tgid();
        let existing = self
            .processes
            .get(&tgid)
            .and_then(|process| process.posix_timers.get(&id))
            .cloned()
            .ok_or(Errno::Inval)?;
        let clock = existing.clock;
        let thread_target = existing.thread_cpu_target;
        let now = self
            .timer_now_for_clock(tgid, clock, thread_target)
            .ok_or(Errno::Srch)?;
        let old = if args[3] != 0 {
            Some(self.posix_timer_gettime_at(tgid, &existing))
        } else {
            None
        };
        let mut timer = existing;
        if value_ns == 0 {
            timer.disarm();
        } else {
            let deadline = if absolute {
                match clock {
                    TimerClock::Realtime => value_ns.saturating_sub(REALTIME_EPOCH_NS),
                    _ => value_ns,
                }
            } else {
                now.checked_add(value_ns).ok_or(Errno::Inval)?
            };
            timer.arm(deadline, interval_ns);
        }
        let immediate_due = timer.is_due(now);
        let process = self.processes.get_mut(&tgid).ok_or(Errno::Srch)?;
        process.posix_timers.insert(id, timer);
        self.refresh_cpu_timers(tgid);
        if immediate_due {
            self.expire_posix_timer_at(tgid, id, now);
        }
        if let Some((old_value, old_interval)) = old {
            write_itimerspec(mem, args[3], old_value, old_interval)?;
        }
        Ok(0)
    }

    pub(crate) fn sys_timer_gettime(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let id = Self::parse_timer_id(args[0]);
        let tgid = self.active_tgid();
        let timer = self
            .processes
            .get(&tgid)
            .and_then(|process| process.posix_timers.get(&id))
            .cloned()
            .ok_or(Errno::Inval)?;
        let (value, interval) = self.posix_timer_gettime_at(tgid, &timer);
        write_itimerspec(mem, args[1], value, interval)?;
        Ok(0)
    }

    pub(crate) fn sys_timer_getoverrun(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let id = Self::parse_timer_id(args[0]);
        let tgid = self.active_tgid();
        let timer = self
            .processes
            .get(&tgid)
            .and_then(|process| process.posix_timers.get(&id))
            .ok_or(Errno::Inval)?;
        Ok(u64::try_from(timer.overrun_last).unwrap_or(0))
    }

    pub(crate) fn sys_timer_delete(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let id = Self::parse_timer_id(args[0]);
        let tgid = self.active_tgid();
        let removed = self
            .processes
            .get_mut(&tgid)
            .and_then(|process| process.posix_timers.remove(&id));
        if removed.is_none() {
            return Err(Errno::Inval);
        }
        self.refresh_cpu_timers(tgid);
        Ok(0)
    }

    // -----------------------------------------------------------------
    // Interval timers
    // -----------------------------------------------------------------

    pub(crate) fn sys_getitimer(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let which = args[0];
        let (value_ns, interval_ns) = {
            let process = self.active_process();
            match which {
                ITIMER_REAL => process.itimer_real.get_remaining(self.clock_ns),
                ITIMER_VIRTUAL => process.itimer_virtual.get_remaining(process.cpu_time_ns),
                ITIMER_PROF => process.itimer_prof.get_remaining(process.cpu_time_ns),
                _ => return Err(Errno::Inval),
            }
        };
        write_itimerval(mem, args[1], value_ns, interval_ns)?;
        Ok(0)
    }

    pub(crate) fn sys_setitimer(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let which = args[0];
        let new_ptr = args[1];
        let old_ptr = args[2];
        let (value_ns, interval_ns) = if new_ptr != 0 {
            read_itimerval(mem, new_ptr)?
        } else {
            (0, 0)
        };
        let which = match which {
            ITIMER_REAL => 0u8,
            ITIMER_VIRTUAL => 1u8,
            ITIMER_PROF => 2u8,
            _ => return Err(Errno::Inval),
        };
        let tgid = self.active_tgid();
        let (old_value, old_interval, deadline) = {
            let process = self.processes.get(&tgid).ok_or(Errno::Srch)?;
            let now = if which == 0 {
                self.clock_ns
            } else {
                process.cpu_time_ns
            };
            let old_timer = match which {
                0 => &process.itimer_real,
                1 => &process.itimer_virtual,
                _ => &process.itimer_prof,
            };
            let (old_value, old_interval) = old_timer.get_remaining(now);
            let deadline = if value_ns == 0 {
                0
            } else {
                now.checked_add(value_ns).ok_or(Errno::Inval)?
            };
            (old_value, old_interval, deadline)
        };
        let armed = value_ns != 0;
        let process = self.processes.get_mut(&tgid).ok_or(Errno::Srch)?;
        match which {
            0 => {
                if armed {
                    process.itimer_real.arm(deadline, interval_ns);
                } else {
                    process.itimer_real.disarm_clear();
                }
            }
            1 => {
                if armed {
                    process.itimer_virtual.arm(deadline, interval_ns);
                } else {
                    process.itimer_virtual.disarm_with_interval(interval_ns);
                }
            }
            _ => {
                if armed {
                    process.itimer_prof.arm(deadline, interval_ns);
                } else {
                    process.itimer_prof.disarm_with_interval(interval_ns);
                }
            }
        }
        self.refresh_cpu_timers(tgid);
        if old_ptr != 0 {
            write_itimerval(mem, old_ptr, old_value, old_interval)?;
        }
        Ok(0)
    }

    // -----------------------------------------------------------------
    // Blocking sleeps
    // -----------------------------------------------------------------

    pub(crate) fn sys_nanosleep(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        if self.active_thread().retry_timed_out {
            self.active_thread_mut().retry_timed_out = false;
            return Ok(SyscallReply::Value(0));
        }
        let raw = mem.read(args[0], 16).map_err(|_| Errno::Fault)?;
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
        let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        let duration = decode_timespec(sec, nsec)?;
        if duration == 0 {
            return Ok(SyscallReply::Value(0));
        }
        let deadline = self.clock_ns.checked_add(duration).ok_or(Errno::Inval)?;
        let remaining_ptr = args[1];
        self.set_blocked_reason(BlockReason::Sleep {
            clock: TimerClock::Monotonic,
            deadline,
            remaining_ptr,
            write_remaining: remaining_ptr != 0,
        });
        Ok(SyscallReply::Blocked)
    }

    pub(crate) fn sys_clock_nanosleep(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        if self.active_thread().retry_timed_out {
            self.active_thread_mut().retry_timed_out = false;
            return Ok(SyscallReply::Value(0));
        }
        let clock = TimerClock::from_clockid(args[0])?;
        let absolute = args[1] & TIMER_ABSTIME != 0;
        let raw = mem.read(args[2], 16).map_err(|_| Errno::Fault)?;
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
        let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        let requested = decode_timespec(sec, nsec)?;
        let tgid = self.active_tgid();
        let tid = self.active_tid;
        let now = self.sleep_clock_now(clock, tgid, tid).ok_or(Errno::Srch)?;
        let deadline = if absolute {
            match clock {
                TimerClock::Realtime => requested.saturating_sub(REALTIME_EPOCH_NS),
                _ => requested,
            }
        } else {
            if requested == 0 {
                return Ok(SyscallReply::Value(0));
            }
            now.checked_add(requested).ok_or(Errno::Inval)?
        };
        if absolute && deadline <= now {
            return Ok(SyscallReply::Value(0));
        }
        if !absolute && requested == 0 {
            return Ok(SyscallReply::Value(0));
        }
        let remaining_ptr = args[3];
        let write_remaining = !absolute && remaining_ptr != 0;
        self.set_blocked_reason(BlockReason::Sleep {
            clock,
            deadline,
            remaining_ptr,
            write_remaining,
        });
        Ok(SyscallReply::Blocked)
    }

    /// Complete a sleep interrupted by a caught signal: write the remaining
    /// time when required and return the error to place in `x0`.
    pub(crate) fn sleep_interrupt_errno(
        &self,
        tgid: u64,
        tid: u64,
        reason: &BlockReason,
        mem: &mut GuestMemory,
    ) -> Errno {
        if let BlockReason::Sleep {
            clock,
            deadline,
            remaining_ptr,
            write_remaining,
        } = reason
        {
            if *write_remaining && *remaining_ptr != 0 {
                let now = self.sleep_clock_now(*clock, tgid, tid).unwrap_or(*deadline);
                let remaining = deadline.saturating_sub(now);
                if mem
                    .write(*remaining_ptr, &encode_timespec(remaining))
                    .is_err()
                {
                    return Errno::Fault;
                }
            }
        }
        Errno::Intr
    }

    // -----------------------------------------------------------------
    // Signal queueing and timer expiry
    // -----------------------------------------------------------------

    fn signal_is_ignored_process(&self, tgid: u64, signal: u8) -> bool {
        if signal == SIGKILL {
            return false;
        }
        let Some(process) = self.processes.get(&tgid) else {
            return true;
        };
        let action = process.action(signal);
        action.handler == SIG_IGN || (action.handler == SIG_DFL && default_ignored(signal))
    }

    fn queue_signal_to_process(
        &mut self,
        tgid: u64,
        signal: u8,
        info: SignalInfo,
    ) -> SignalQueueOutcome {
        if self.signal_is_ignored_process(tgid, signal) {
            return SignalQueueOutcome::Ignored;
        }
        let Some(process) = self.processes.get_mut(&tgid) else {
            return SignalQueueOutcome::TargetGone;
        };
        if process.is_zombie() {
            return SignalQueueOutcome::TargetGone;
        }
        let bit = 1u64 << (signal - 1);
        if process.shared_pending & bit == 0 {
            process.shared_signal_info.insert(signal, info);
        }
        process.shared_pending |= bit;
        SignalQueueOutcome::Queued
    }

    fn queue_signal_to_thread(
        &mut self,
        tgid: u64,
        tid: u64,
        signal: u8,
        info: SignalInfo,
    ) -> SignalQueueOutcome {
        let exists = self
            .threads
            .get(&tid)
            .is_some_and(|thread| thread.tgid == tgid);
        if !exists {
            return SignalQueueOutcome::TargetGone;
        }
        if self.signal_is_ignored_process(tgid, signal) {
            return SignalQueueOutcome::Ignored;
        }
        let Some(thread) = self.threads.get_mut(&tid) else {
            return SignalQueueOutcome::TargetGone;
        };
        let bit = 1u64 << (signal - 1);
        if thread.signal.pending & bit == 0 {
            thread.signal.pending_info.insert(signal, info);
        }
        thread.signal.pending |= bit;
        SignalQueueOutcome::Queued
    }

    fn fire_itimer(&mut self, tgid: u64, which: u8, now: u64) {
        let (signal, ignored) = match which {
            0 => (SIGALRM, self.signal_is_ignored_process(tgid, SIGALRM)),
            1 => (SIGVTALRM, self.signal_is_ignored_process(tgid, SIGVTALRM)),
            _ => (SIGPROF, self.signal_is_ignored_process(tgid, SIGPROF)),
        };
        let Some(process) = self.processes.get_mut(&tgid) else {
            return;
        };
        if process.is_zombie() {
            return;
        }
        let timer = match which {
            0 => &mut process.itimer_real,
            1 => &mut process.itimer_virtual,
            _ => &mut process.itimer_prof,
        };
        if !timer.is_due(now) {
            return;
        }
        if ignored {
            timer.stop();
        } else {
            timer.mark_pending();
            let outcome = self.queue_signal_to_process(tgid, signal, SignalInfo::kernel());
            if outcome == SignalQueueOutcome::TargetGone {
                if let Some(process) = self.processes.get_mut(&tgid) {
                    let timer = match which {
                        0 => &mut process.itimer_real,
                        1 => &mut process.itimer_virtual,
                        _ => &mut process.itimer_prof,
                    };
                    timer.stop();
                }
            }
        }
        self.refresh_cpu_timers(tgid);
    }

    fn refresh_cpu_timers(&mut self, tgid: u64) {
        if let Some(process) = self.processes.get_mut(&tgid) {
            process.refresh_cpu_timer_cache();
        }
    }

    fn expire_posix_timer_at(&mut self, tgid: u64, id: i32, now: u64) {
        self.expire_posix_timer_at_inner(tgid, id, now);
        self.refresh_cpu_timers(tgid);
    }

    fn expire_posix_timer_at_inner(&mut self, tgid: u64, id: i32, now: u64) {
        let Some(timer) = self
            .processes
            .get(&tgid)
            .and_then(|process| process.posix_timers.get(&id))
            .cloned()
        else {
            return;
        };
        if !timer.is_due(now) {
            return;
        }
        let Some((signal, value, target_tid)) = timer.signal() else {
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(entry) = process.posix_timers.get_mut(&id) {
                    entry.expire_without_signal(now);
                }
            }
            return;
        };
        // A thread-CPU timer stops if its creating thread is gone.
        if timer.clock == TimerClock::ThreadCpu
            && !timer.thread_cpu_target.is_some_and(|tid| {
                self.threads
                    .get(&tid)
                    .is_some_and(|thread| thread.tgid == tgid)
            })
        {
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(entry) = process.posix_timers.get_mut(&id) {
                    entry.stop();
                }
            }
            return;
        }
        if let Some(target) = target_tid {
            let target_exists = self
                .threads
                .get(&target)
                .is_some_and(|thread| thread.tgid == tgid);
            if !target_exists {
                if let Some(process) = self.processes.get_mut(&tgid) {
                    if let Some(entry) = process.posix_timers.get_mut(&id) {
                        entry.stop();
                    }
                }
                return;
            }
        }
        let ignored = self.signal_is_ignored_process(tgid, signal);
        if ignored {
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(entry) = process.posix_timers.get_mut(&id) {
                    entry.expire_without_signal(now);
                }
            }
            return;
        }
        if let Some(process) = self.processes.get_mut(&tgid) {
            if let Some(entry) = process.posix_timers.get_mut(&id) {
                entry.mark_pending();
            }
        }
        let info = SignalInfo::timer(id, value);
        let outcome = match target_tid {
            Some(target) => self.queue_signal_to_thread(tgid, target, signal, info),
            None => self.queue_signal_to_process(tgid, signal, info),
        };
        if outcome == SignalQueueOutcome::TargetGone {
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(entry) = process.posix_timers.get_mut(&id) {
                    entry.stop();
                }
            }
        }
    }

    /// Expire all wall-clock timerfds, `ITIMER_REAL`s and wall POSIX timers due
    /// at the current `clock_ns`. Called after any virtual-clock advance.
    pub(crate) fn expire_wall_timers(&mut self) {
        let now = self.clock_ns;
        for timer in self.timerfds.values_mut() {
            if timer.is_armed() && timer.next_expiry_ns.is_some_and(|expiry| expiry <= now) {
                timer.expire_at(now);
            }
        }
        let pids = self.pids();
        for pid in pids {
            if self
                .processes
                .get(&pid)
                .is_none_or(|process| process.is_zombie())
            {
                continue;
            }
            let due_real = self
                .processes
                .get(&pid)
                .is_some_and(|process| process.itimer_real.is_due(now));
            if due_real {
                self.fire_itimer(pid, 0, now);
            }
            let ids: Vec<i32> = self
                .processes
                .get(&pid)
                .map(|process| {
                    process
                        .posix_timers
                        .iter()
                        .filter(|(_, timer)| timer.clock.is_wall() && timer.is_due(now))
                        .map(|(id, _)| *id)
                        .collect()
                })
                .unwrap_or_default();
            for id in ids {
                self.expire_posix_timer_at(pid, id, now);
            }
        }
    }

    /// True when the thread's process has active CPU-clocked timers that can
    /// fire while executing guest instructions.
    #[must_use]
    pub fn thread_has_active_cpu_timers(&self, tid: u64) -> bool {
        self.threads
            .get(&tid)
            .and_then(|thread| self.processes.get(&thread.tgid))
            .is_some_and(|process| !process.is_zombie() && process.has_active_cpu_timers)
    }

    /// Account `count` retired guest instructions for `tid`. Without active
    /// CPU timers this is a batched counter update; with active CPU timers it
    /// falls back to per-instruction accounting so expiry/deadline semantics
    /// stay identical.
    pub fn account_guest_instructions(&mut self, tid: u64, count: u64) {
        if count == 0 {
            return;
        }
        let Some(tgid) = self.threads.get(&tid).map(|thread| thread.tgid) else {
            return;
        };
        let (zombie, active_timers) = match self.processes.get(&tgid) {
            Some(process) => (process.is_zombie(), process.has_active_cpu_timers),
            None => return,
        };
        if zombie {
            return;
        }
        if active_timers {
            for _ in 0..count {
                self.account_guest_instruction(tid);
            }
            return;
        }
        if let Some(process) = self.processes.get_mut(&tgid) {
            process.cpu_time_ns = process.cpu_time_ns.saturating_add(count);
        }
        if let Some(thread) = self.threads.get_mut(&tid) {
            thread.cpu_time_ns = thread.cpu_time_ns.saturating_add(count);
        }
    }

    /// Account one retired guest instruction and expire any due CPU timers.
    pub fn account_guest_instruction(&mut self, tid: u64) {
        let Some(tgid) = self.threads.get(&tid).map(|thread| thread.tgid) else {
            return;
        };
        let Some(process) = self.processes.get_mut(&tgid) else {
            return;
        };
        if process.is_zombie() {
            return;
        }
        process.cpu_time_ns = process.cpu_time_ns.saturating_add(1);
        let has_active_cpu_timers = process.has_active_cpu_timers;
        if let Some(thread) = self.threads.get_mut(&tid) {
            thread.cpu_time_ns = thread.cpu_time_ns.saturating_add(1);
        }
        if !has_active_cpu_timers {
            return;
        }
        let process_now = self
            .processes
            .get(&tgid)
            .map_or(0, |process| process.cpu_time_ns);
        let due_virtual = self
            .processes
            .get(&tgid)
            .is_some_and(|process| process.itimer_virtual.is_due(process_now));
        if due_virtual {
            self.fire_itimer(tgid, 1, process_now);
        }
        let due_prof = self
            .processes
            .get(&tgid)
            .is_some_and(|process| process.itimer_prof.is_due(process_now));
        if due_prof {
            self.fire_itimer(tgid, 2, process_now);
        }
        let due: Vec<(i32, u64)> = {
            let Some(process) = self.processes.get(&tgid) else {
                return;
            };
            let mut due = Vec::new();
            for (&id, timer) in &process.posix_timers {
                if !timer.clock.is_cpu() {
                    continue;
                }
                let now = match timer.clock {
                    TimerClock::ProcessCpu => process.cpu_time_ns,
                    TimerClock::ThreadCpu => match timer
                        .thread_cpu_target
                        .and_then(|target| self.threads.get(&target))
                        .filter(|thread| thread.tgid == tgid)
                    {
                        Some(thread) => thread.cpu_time_ns,
                        None => continue,
                    },
                    _ => continue,
                };
                if timer.is_due(now) {
                    due.push((id, now));
                }
            }
            due
        };
        for (id, now) in due {
            self.expire_posix_timer_at(tgid, id, now);
        }
        self.refresh_cpu_timers(tgid);
    }

    /// Finalize pending timers when a signal is dequeued for delivery to
    /// `(tgid, tid)`; updates `info.overrun` for the delivered timer.
    pub(crate) fn finalize_timers_on_dequeue(
        &mut self,
        tgid: u64,
        tid: u64,
        signal: u8,
        was_private: bool,
        info: &mut SignalInfo,
    ) {
        let matching: Vec<(i32, TimerClock, Option<u64>)> = self
            .processes
            .get(&tgid)
            .map(|process| {
                process
                    .posix_timers
                    .iter()
                    .filter(|(_, timer)| {
                        timer.pending
                            && timer.signal().is_some_and(|(sig, _, target)| {
                                sig == signal
                                    && if was_private {
                                        target == Some(tid)
                                    } else {
                                        target.is_none()
                                    }
                            })
                    })
                    .map(|(id, timer)| (*id, timer.clock, timer.thread_cpu_target))
                    .collect()
            })
            .unwrap_or_default();
        for (id, clock, target) in matching {
            let now = self.timer_now_for_clock(tgid, clock, target).unwrap_or(0);
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(timer) = process.posix_timers.get_mut(&id) {
                    if timer.pending {
                        let overrun = timer.finalize_dequeue(now);
                        if info.timer_id == Some(id) {
                            info.overrun = overrun;
                        }
                    }
                }
            }
        }
        if !was_private {
            let now_wall = self.clock_ns;
            let now_cpu = self
                .processes
                .get(&tgid)
                .map_or(0, |process| process.cpu_time_ns);
            if let Some(process) = self.processes.get_mut(&tgid) {
                if signal == SIGALRM && process.itimer_real.pending {
                    process.itimer_real.finalize_dequeue(now_wall);
                }
                if signal == SIGVTALRM && process.itimer_virtual.pending {
                    process.itimer_virtual.finalize_dequeue(now_cpu);
                }
                if signal == SIGPROF && process.itimer_prof.pending {
                    process.itimer_prof.finalize_dequeue(now_cpu);
                }
            }
        }
        self.refresh_cpu_timers(tgid);
    }

    /// Re-arm/stop timers whose pending signal bits were discarded because a
    /// disposition became ignored (or was cleared by `rt_sigaction`).
    pub(crate) fn flush_timers_after_signal_ignored(
        &mut self,
        tgid: u64,
        signal: u8,
        process_bit_cleared: bool,
        thread_bits_cleared: &[u64],
    ) {
        let matching: Vec<(i32, TimerClock, Option<u64>)> = self
            .processes
            .get(&tgid)
            .map(|process| {
                process
                    .posix_timers
                    .iter()
                    .filter(|(_, timer)| {
                        timer.pending
                            && timer.signal().is_some_and(|(sig, _, target)| {
                                sig == signal
                                    && match target {
                                        None => process_bit_cleared,
                                        Some(tid) => thread_bits_cleared.contains(&tid),
                                    }
                            })
                    })
                    .map(|(id, timer)| (*id, timer.clock, timer.thread_cpu_target))
                    .collect()
            })
            .unwrap_or_default();
        for (id, clock, target) in matching {
            let now = self.timer_now_for_clock(tgid, clock, target).unwrap_or(0);
            if let Some(process) = self.processes.get_mut(&tgid) {
                if let Some(timer) = process.posix_timers.get_mut(&id) {
                    if timer.pending {
                        timer.expire_without_signal(now);
                    }
                }
            }
        }
        if process_bit_cleared {
            if let Some(process) = self.processes.get_mut(&tgid) {
                if signal == SIGALRM && process.itimer_real.pending {
                    process.itimer_real.stop();
                }
                if signal == SIGVTALRM && process.itimer_virtual.pending {
                    process.itimer_virtual.stop();
                }
                if signal == SIGPROF && process.itimer_prof.pending {
                    process.itimer_prof.stop();
                }
            }
        }
        self.refresh_cpu_timers(tgid);
    }

    /// Stop timers targeting a thread that is exiting.
    pub(crate) fn cleanup_thread_timers(&mut self, tgid: u64, tid: u64) {
        if let Some(process) = self.processes.get_mut(&tgid) {
            for timer in process.posix_timers.values_mut() {
                let thread_notify = timer
                    .signal()
                    .is_some_and(|(_, _, target)| target == Some(tid));
                let thread_cpu =
                    timer.clock == TimerClock::ThreadCpu && timer.thread_cpu_target == Some(tid);
                if thread_notify || thread_cpu {
                    timer.stop();
                }
            }
        }
        self.refresh_cpu_timers(tgid);
    }

    /// Clear all timers at process exit and remove POSIX timers on execve.
    pub(crate) fn cleanup_process_timers(&mut self, tgid: u64) {
        if let Some(process) = self.processes.get_mut(&tgid) {
            process.posix_timers.clear();
            process.itimer_real = Default::default();
            process.itimer_virtual = Default::default();
            process.itimer_prof = Default::default();
        }
        self.refresh_cpu_timers(tgid);
    }

    pub(crate) fn remove_posix_timers_on_exec(&mut self, tgid: u64) {
        if let Some(process) = self.processes.get_mut(&tgid) {
            process.posix_timers.clear();
        }
        self.refresh_cpu_timers(tgid);
    }

    fn epoll_wakes_on_timerfd(&self, epoll_id: u64, timerfd_id: u64, timer: &TimerFd) -> bool {
        use crate::epoll::{EPOLLET, EPOLLIN};
        self.epolls.get(&epoll_id).is_some_and(|epoll| {
            epoll.interests.values().any(|interest| {
                matches!(interest.target, FdEntry::TimerFd { id } if id == timerfd_id)
                    && interest.armed
                    && interest.events & EPOLLIN != 0
                    && !(interest.events & EPOLLET != 0
                        && timer.ticks > 0
                        && interest.last_ready & EPOLLIN != 0)
            })
        })
    }

    fn timerfd_is_observed(&self, timerfd_id: u64) -> bool {
        use crate::sys_poll::POLLIN;
        let Some(timer) = self.timerfds.get(&timerfd_id) else {
            return false;
        };
        for thread in self.threads.values() {
            let Some(blocked) = thread.blocked.as_ref() else {
                continue;
            };
            match blocked {
                BlockReason::TimerFdRead { timerfd } if *timerfd == timerfd_id => return true,
                BlockReason::EpollWait { epoll, .. } => {
                    if self.epoll_wakes_on_timerfd(*epoll, timerfd_id, timer) {
                        return true;
                    }
                }
                BlockReason::Poll { watches, .. } => {
                    let Some(process) = self.processes.get(&thread.tgid) else {
                        continue;
                    };
                    for watch in watches {
                        if watch.fd < 0 || watch.events & POLLIN == 0 {
                            continue;
                        }
                        let Some(entry) = process.fds.get(&(watch.fd as u32)) else {
                            continue;
                        };
                        match entry {
                            FdEntry::TimerFd { id } if *id == timerfd_id => return true,
                            FdEntry::Epoll { id }
                                if self.epoll_wakes_on_timerfd(*id, timerfd_id, timer) =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Earliest wall deadline that can wake a blocked task or deliver a timer
    /// signal. CPU deadlines are excluded because idle time does not advance CPU.
    pub(crate) fn next_timer_wakeup_deadline(&self) -> Option<u64> {
        let mut next: Option<u64> = None;
        let mut consider = |deadline: u64| {
            if deadline > self.clock_ns && next.is_none_or(|current| deadline < current) {
                next = Some(deadline);
            }
        };
        for (&id, timer) in &self.timerfds {
            if let Some(expiry) = timer.next_expiry_ns {
                if self.timerfd_is_observed(id) {
                    consider(expiry);
                }
            }
        }
        for (&pid, process) in &self.processes {
            if process.is_zombie() {
                continue;
            }
            if process.itimer_real.active && !self.signal_is_ignored_process(pid, SIGALRM) {
                consider(process.itimer_real.next_expiry_ns);
            }
            for timer in process.posix_timers.values() {
                if !timer.active || timer.pending || !timer.clock.is_wall() {
                    continue;
                }
                let Some((signal, _, target_tid)) = timer.signal() else {
                    continue;
                };
                if self.signal_is_ignored_process(pid, signal) {
                    continue;
                }
                if let Some(target) = target_tid {
                    if self
                        .threads
                        .get(&target)
                        .is_none_or(|thread| thread.tgid != pid)
                    {
                        continue;
                    }
                }
                consider(timer.next_expiry_ns);
            }
        }
        next
    }

    /// True when a blocked thread's sleep deadline has been reached.
    pub(crate) fn sleep_deadline_reached(
        &self,
        tgid: u64,
        tid: u64,
        clock: TimerClock,
        deadline: u64,
    ) -> bool {
        self.sleep_clock_now(clock, tgid, tid)
            .is_some_and(|now| now >= deadline)
    }

    /// Validate all timer tables, pending signal metadata, process timer
    /// invariants, and timerfd reference counts for snapshot restore.
    ///
    /// # Errors
    ///
    /// Returns a deterministic description of the first invariant violation.
    pub fn validate_timer_state(&self) -> Result<(), String> {
        use std::collections::BTreeMap;

        if self.timerfds.len() > self.limits.max_timerfds {
            return Err(format!(
                "timerfd count {} exceeds max_timerfds {}",
                self.timerfds.len(),
                self.limits.max_timerfds
            ));
        }
        for (&id, timer) in &self.timerfds {
            if !timer.is_valid() {
                return Err(format!("timerfd {id} has invalid clock or reference count"));
            }
        }
        let mut timerfd_refs: BTreeMap<u64, u32> = BTreeMap::new();
        for (&tid, thread) in &self.threads {
            for (&signal, info) in &thread.signal.pending_info {
                if signal == 0
                    || signal > NSIG
                    || thread.signal.pending & (1u64 << (signal - 1)) == 0
                    || !info.is_valid()
                {
                    return Err(format!(
                        "thread {tid} has invalid pending signal info for signal {signal}"
                    ));
                }
            }
            if let Some(BlockReason::TimerFdRead { timerfd }) = &thread.blocked {
                if !self.timerfds.contains_key(timerfd) {
                    return Err(format!("thread {tid} blocks on missing timerfd {timerfd}"));
                }
                *timerfd_refs.entry(*timerfd).or_insert(0) += 1;
            }
        }
        for (&pid, process) in &self.processes {
            if process.posix_timers.len() > self.limits.max_posix_timers {
                return Err(format!(
                    "process {pid} has {} POSIX timers, limit is {}",
                    process.posix_timers.len(),
                    self.limits.max_posix_timers
                ));
            }
            if process.next_posix_timer_id > i32::MAX as u32 {
                return Err(format!(
                    "process {pid} has invalid next POSIX timer id {}",
                    process.next_posix_timer_id
                ));
            }
            for (&signal, info) in &process.shared_signal_info {
                if signal == 0
                    || signal > NSIG
                    || process.shared_pending & (1u64 << (signal - 1)) == 0
                    || !info.is_valid()
                {
                    return Err(format!(
                        "process {pid} has invalid shared pending signal info for signal {signal}"
                    ));
                }
            }
            if !process.itimer_real.is_valid()
                || !process.itimer_virtual.is_valid()
                || !process.itimer_prof.is_valid()
            {
                return Err(format!("process {pid} has invalid interval timer state"));
            }
            if process.has_active_cpu_timers != process.compute_has_active_cpu_timers() {
                return Err(format!(
                    "process {pid} has stale active-CPU-timer cache flag"
                ));
            }
            if process.itimer_real.pending
                && (process.shared_pending & (1u64 << (SIGALRM - 1)) == 0
                    || self.signal_is_ignored_process(pid, SIGALRM))
            {
                return Err(format!(
                    "process {pid} has a pending ITIMER_REAL without SIGALRM"
                ));
            }
            if process.itimer_virtual.pending
                && (process.shared_pending & (1u64 << (SIGVTALRM - 1)) == 0
                    || self.signal_is_ignored_process(pid, SIGVTALRM))
            {
                return Err(format!(
                    "process {pid} has a pending ITIMER_VIRTUAL without SIGVTALRM"
                ));
            }
            if process.itimer_prof.pending
                && (process.shared_pending & (1u64 << (SIGPROF - 1)) == 0
                    || self.signal_is_ignored_process(pid, SIGPROF))
            {
                return Err(format!(
                    "process {pid} has a pending ITIMER_PROF without SIGPROF"
                ));
            }
            for (&id, timer) in &process.posix_timers {
                if id < 0 || timer.id != id || !timer.is_valid() {
                    return Err(format!("process {pid} has corrupt POSIX timer {id}"));
                }
                if let Some(target) = timer.thread_cpu_target {
                    match self.threads.get(&target) {
                        Some(thread) if thread.tgid == pid => {}
                        Some(_) => {
                            return Err(format!(
                                "process {pid} POSIX timer {id} has a CPU target in another process"
                            ));
                        }
                        None if timer.active || timer.pending => {
                            return Err(format!(
                                "process {pid} active POSIX timer {id} targets a missing thread"
                            ));
                        }
                        None => {}
                    }
                }
                let Some((signal, _, target_tid)) = timer.signal() else {
                    continue;
                };
                if timer.pending && self.signal_is_ignored_process(pid, signal) {
                    return Err(format!(
                        "process {pid} POSIX timer {id} is pending for an ignored signal"
                    ));
                }
                let bit = 1u64 << (signal - 1);
                if let Some(target) = target_tid {
                    if target == 0 {
                        return Err(format!(
                            "process {pid} POSIX timer {id} has target thread 0"
                        ));
                    }
                    match self.threads.get(&target) {
                        Some(thread) if thread.tgid == pid => {
                            if timer.pending && thread.signal.pending & bit == 0 {
                                return Err(format!(
                                    "process {pid} POSIX timer {id} is pending without a thread signal"
                                ));
                            }
                        }
                        Some(_) => {
                            return Err(format!(
                                "process {pid} POSIX timer {id} targets another process's thread"
                            ));
                        }
                        None if timer.pending => {
                            return Err(format!(
                                "process {pid} pending POSIX timer {id} targets a missing thread"
                            ));
                        }
                        None => {
                            // A wall timer may be re-armed after its thread
                            // target exited; expiry observes the missing target
                            // and stops the timer without firing.
                        }
                    }
                } else if timer.pending && process.shared_pending & bit == 0 {
                    return Err(format!(
                        "process {pid} POSIX timer {id} is pending without a shared signal"
                    ));
                }
            }
            if process.is_zombie()
                && (!process.posix_timers.is_empty()
                    || !process.shared_signal_info.is_empty()
                    || !process.itimer_real.is_idle()
                    || !process.itimer_virtual.is_idle()
                    || !process.itimer_prof.is_idle())
            {
                return Err(format!("zombie process {pid} still has timer state"));
            }
            for entry in process.fds.values() {
                if let FdEntry::TimerFd { id } = entry {
                    if !self.timerfds.contains_key(id) {
                        return Err(format!(
                            "process {pid} descriptor references missing timerfd {id}"
                        ));
                    }
                    *timerfd_refs.entry(*id).or_insert(0) += 1;
                }
            }
        }
        for epoll in self.epolls.values() {
            for interest in epoll.interests.values() {
                if let FdEntry::TimerFd { id } = &interest.target {
                    if !self.timerfds.contains_key(id) {
                        return Err(format!("epoll interest references missing timerfd {id}"));
                    }
                    *timerfd_refs.entry(*id).or_insert(0) += 1;
                }
            }
        }
        for (&id, timer) in &self.timerfds {
            if timerfd_refs.get(&id).copied().unwrap_or(0) != timer.refs {
                return Err(format!(
                    "timerfd {id} reference count does not match descriptors/interests/waits"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::Limits;
    use crate::process::{SI_TIMER, SI_USER, SignalInfo};
    use crate::timer::{IntervalTimer, PosixNotify};
    use crate::vfs::MemFs;

    fn kernel() -> Kernel {
        Kernel::new(MemFs::new(), Vec::new(), 0x4_0000, Limits::default(), 7)
    }

    fn add_timerfd(k: &mut Kernel, id: u64, facade_fd: u32) {
        k.timerfds
            .insert(id, TimerFd::new(TimerClock::Monotonic, false));
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(facade_fd, FdEntry::TimerFd { id });
    }

    #[test]
    fn validates_timerfd_references_clocks_and_blocked_pins() {
        let mut k = kernel();
        assert!(k.validate_timer_state().is_ok());
        add_timerfd(&mut k, 1, 3);
        assert!(k.validate_timer_state().is_ok());
        // Descriptor reference count mismatch.
        k.timerfds.get_mut(&1).unwrap().refs = 2;
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("reference count")
        );
        k.timerfds.get_mut(&1).unwrap().refs = 1;
        // Blocked TimerFdRead pins one more reference.
        k.threads.get_mut(&1).unwrap().blocked = Some(BlockReason::TimerFdRead { timerfd: 1 });
        assert!(k.validate_timer_state().is_err());
        k.timerfds.get_mut(&1).unwrap().refs = 2;
        assert!(k.validate_timer_state().is_ok());
        k.threads.get_mut(&1).unwrap().blocked = None;
        k.timerfds.get_mut(&1).unwrap().refs = 1;
        // Missing target and invalid clock / ref=0.
        k.timerfds.get_mut(&1).unwrap().clock = TimerClock::ProcessCpu;
        assert!(k.validate_timer_state().is_err());
        k.timerfds.get_mut(&1).unwrap().clock = TimerClock::Monotonic;
        k.timerfds.get_mut(&1).unwrap().refs = 0;
        assert!(k.validate_timer_state().is_err());
        k.timerfds.get_mut(&1).unwrap().refs = 1;
        k.processes
            .get_mut(&1)
            .unwrap()
            .fds
            .insert(4, FdEntry::TimerFd { id: 99 });
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("missing timerfd")
        );
        k.processes.get_mut(&1).unwrap().fds.remove(&4);
        // Epoll interest counts as a timerfd reference.
        let mut epoll = crate::epoll::EpollInstance::new();
        epoll.refs = 1;
        epoll.interests.insert(
            3,
            crate::epoll::EpollInterest {
                target: FdEntry::TimerFd { id: 1 },
                events: crate::epoll::EPOLLIN,
                data: 0,
                last_ready: 0,
                armed: true,
                exclusive: false,
            },
        );
        k.epolls.insert(1, epoll);
        k.timerfds.get_mut(&1).unwrap().refs = 2;
        assert!(k.validate_timer_state().is_ok());
        k.epolls.clear();
        k.timerfds.get_mut(&1).unwrap().refs = 1;
        // Over-limit table.
        k.timerfds
            .insert(2, TimerFd::new(TimerClock::Monotonic, false));
        k.limits.max_timerfds = 1;
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("max_timerfds")
        );
    }

    #[test]
    fn active_cpu_timer_cache_must_match_timer_state() {
        let mut k = kernel();
        let mut timer = PosixTimer::new(0, TimerClock::ProcessCpu, PosixNotify::None);
        timer.arm(100, 0);
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, timer);
        // Active CPU timer with stale false cache is rejected.
        assert!(!k.processes.get_mut(&1).unwrap().has_active_cpu_timers);
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("stale active-CPU-timer cache")
        );
        k.processes.get_mut(&1).unwrap().refresh_cpu_timer_cache();
        assert!(k.processes.get_mut(&1).unwrap().has_active_cpu_timers);
        assert!(k.validate_timer_state().is_ok());
        // A stopped/inactive CPU timer needs no instruction-accounting scan.
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .get_mut(&0)
            .unwrap()
            .stop();
        k.processes.get_mut(&1).unwrap().refresh_cpu_timer_cache();
        assert!(!k.processes.get_mut(&1).unwrap().has_active_cpu_timers);
        assert!(k.validate_timer_state().is_ok());
        // Stale true cache with only wall/pending timers is rejected.
        k.processes.get_mut(&1).unwrap().has_active_cpu_timers = true;
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("stale active-CPU-timer cache")
        );
        k.processes.get_mut(&1).unwrap().posix_timers.clear();
        // ITIMER_VIRTUAL/PROF count as active CPU timers; ITIMER_REAL does not.
        k.processes.get_mut(&1).unwrap().refresh_cpu_timer_cache();
        k.processes.get_mut(&1).unwrap().itimer_virtual.arm(100, 0);
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("stale active-CPU-timer cache")
        );
        k.processes.get_mut(&1).unwrap().refresh_cpu_timer_cache();
        assert!(k.validate_timer_state().is_ok());
        k.processes.get_mut(&1).unwrap().itimer_virtual = IntervalTimer::default();
        k.processes.get_mut(&1).unwrap().itimer_real.arm(100, 0);
        k.processes.get_mut(&1).unwrap().refresh_cpu_timer_cache();
        assert!(!k.processes.get_mut(&1).unwrap().has_active_cpu_timers);
        assert!(k.validate_timer_state().is_ok());
    }

    #[test]
    fn validates_process_timers_signals_and_pending_relationships() {
        let mut k = kernel();
        let timer = PosixTimer::new(
            0,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 10,
                value: 0x55,
                target_tid: None,
            },
        );
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, timer.clone());
        assert!(k.validate_timer_state().is_ok());
        // pending requires the shared pending bit.
        let mut pending = timer.clone();
        pending.active = false;
        pending.pending = true;
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, pending.clone());
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("pending without a shared signal")
        );
        k.processes.get_mut(&1).unwrap().shared_pending |= 1 << 9;
        assert!(k.validate_timer_state().is_ok());
        k.processes
            .get_mut(&1)
            .unwrap()
            .shared_signal_info
            .insert(10, SignalInfo::timer(0, 0x55));
        assert!(k.validate_timer_state().is_ok());
        // Invalid siginfo / pending map mismatch.
        k.processes
            .get_mut(&1)
            .unwrap()
            .shared_signal_info
            .insert(10, SignalInfo::user());
        assert!(k.validate_timer_state().is_ok());
        k.processes
            .get_mut(&1)
            .unwrap()
            .shared_signal_info
            .insert(9, SignalInfo::kernel());
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("invalid shared pending signal info")
        );
        k.processes.get_mut(&1).unwrap().shared_signal_info.clear();
        // active+pending invalid; timer id mismatch.
        let mut invalid = timer.clone();
        invalid.active = true;
        invalid.pending = true;
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, invalid);
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("corrupt POSIX timer")
        );
        let mut mismatch = timer.clone();
        mismatch.id = 3;
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, mismatch);
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("corrupt POSIX timer")
        );
        // signal number out of range rejected by timer.is_valid.
        let mut bad_sig = PosixTimer::new(
            0,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 65,
                value: 0,
                target_tid: None,
            },
        );
        bad_sig.id = 0;
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, bad_sig);
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("corrupt POSIX timer")
        );
        k.processes.get_mut(&1).unwrap().posix_timers.clear();
        // Interval timer pending requires the matching shared pending bit.
        let mut it = IntervalTimer::default();
        it.mark_pending();
        k.processes.get_mut(&1).unwrap().itimer_real = it;
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("pending ITIMER_REAL")
        );
        k.processes.get_mut(&1).unwrap().itimer_real = IntervalTimer::default();
        // Thread-CPU timer target validation.
        let mut cpu_timer = PosixTimer::new(0, TimerClock::ThreadCpu, PosixNotify::None);
        cpu_timer.thread_cpu_target = Some(99);
        cpu_timer.active = true;
        {
            let process = k.processes.get_mut(&1).unwrap();
            process.posix_timers.insert(0, cpu_timer);
            process.refresh_cpu_timer_cache();
        }
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("missing thread")
        );
        {
            let process = k.processes.get_mut(&1).unwrap();
            process.posix_timers.clear();
            process.refresh_cpu_timer_cache();
        }
        // Over per-process limit.
        k.limits.max_posix_timers = 0;
        let normal = PosixTimer::new(
            0,
            TimerClock::Monotonic,
            PosixNotify::Signal {
                signal: 10,
                value: 0,
                target_tid: None,
            },
        );
        k.processes
            .get_mut(&1)
            .unwrap()
            .posix_timers
            .insert(0, normal);
        assert!(k.validate_timer_state().unwrap_err().contains("limit is 0"));
        // Pending thread signal info validation.
        let mut k = kernel();
        k.threads
            .get_mut(&1)
            .unwrap()
            .signal
            .pending_info
            .insert(10, SignalInfo::timer(0, 5));
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("invalid pending signal info")
        );
        k.threads.get_mut(&1).unwrap().signal.pending |= 1 << 9;
        assert!(k.validate_timer_state().is_ok());
        k.threads.get_mut(&1).unwrap().signal.pending_info.insert(
            10,
            SignalInfo {
                code: SI_USER,
                timer_id: Some(0),
                overrun: 0,
                value: 0,
            },
        );
        assert!(k.validate_timer_state().is_err());
        let _ = SI_TIMER;
        // Zombie with remaining timer state is rejected.
        let mut k = kernel();
        k.processes.get_mut(&1).unwrap().posix_timers.insert(
            0,
            PosixTimer::new(0, TimerClock::Monotonic, PosixNotify::None),
        );
        k.processes.get_mut(&1).unwrap().status = crate::ProcessStatus::Zombie {
            status: crate::ExitStatus::Exited(0),
        };
        assert!(
            k.validate_timer_state()
                .unwrap_err()
                .contains("zombie process")
        );
    }
}
