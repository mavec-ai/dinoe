//! `eventfd2(2)` and epoll syscalls (`epoll_create1`, `epoll_ctl`,
//! `epoll_pwait`, `epoll_pwait2`).

use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
use dinoe_mem::GuestMemory;

use crate::epoll::{
    EPOLL_EVENT_BITS, EPOLL_EVENT_DATA_OFFSET, EPOLL_EVENT_SIZE, EPOLL_VALID_MASK, EPOLLERR,
    EPOLLET, EPOLLEXCLUSIVE, EPOLLEXCLUSIVE_ALLOWED, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP,
    EpollInstance, EpollInterest, MAX_EPOLL_INTERESTS,
};
use crate::eventfd::EventFd;
use crate::process::{BlockReason, UNBLOCKABLE_MASK};
use crate::sys_poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP};
use crate::{FdEntry, Kernel, SyscallReply};

const EFD_SEMAPHORE: u32 = 1;
const EPOLL_CTL_ADD: u32 = 1;
const EPOLL_CTL_DEL: u32 = 2;
const EPOLL_CTL_MOD: u32 = 3;

/// One event to copy back to the guest from `epoll_scan`.
struct EpollDelivery {
    fd: u32,
    events: u32,
    data: u64,
    new_last_ready: Option<u32>,
    disarm: bool,
}

fn epoll_requested_poll_events(events: u32) -> i16 {
    let mut out = 0;
    if events & (EPOLLIN | EPOLLRDHUP) != 0 {
        out |= POLLIN;
    }
    if events & EPOLLOUT != 0 {
        out |= POLLOUT;
    }
    if events & EPOLLRDHUP != 0 {
        out |= POLLRDHUP;
    }
    out
}

fn epoll_events_from_poll(revents: i16, requested: u32) -> u32 {
    let mut out = 0;
    if revents & POLLIN != 0 && requested & EPOLLIN != 0 {
        out |= EPOLLIN;
    }
    if revents & POLLOUT != 0 && requested & EPOLLOUT != 0 {
        out |= EPOLLOUT;
    }
    if revents & POLLERR != 0 {
        out |= EPOLLERR;
    }
    if revents & POLLHUP != 0 {
        out |= EPOLLHUP;
        if requested & EPOLLRDHUP != 0 {
            out |= EPOLLRDHUP;
        }
    }
    if revents & POLLRDHUP != 0 && requested & EPOLLRDHUP != 0 {
        out |= EPOLLRDHUP;
    }
    out
}

fn same_epoll_target(a: &FdEntry, b: &FdEntry) -> bool {
    match (a, b) {
        (FdEntry::Stdin, FdEntry::Stdin)
        | (FdEntry::Stdout, FdEntry::Stdout)
        | (FdEntry::Stderr, FdEntry::Stderr) => true,
        (FdEntry::PipeRead { id: a, .. }, FdEntry::PipeRead { id: b, .. }) => a == b,
        (FdEntry::PipeWrite { id: a, .. }, FdEntry::PipeWrite { id: b, .. }) => a == b,
        (FdEntry::EventFd { id: a }, FdEntry::EventFd { id: b }) => a == b,
        (FdEntry::TimerFd { id: a }, FdEntry::TimerFd { id: b }) => a == b,
        (FdEntry::Socket { id: a }, FdEntry::Socket { id: b }) => a == b,
        (FdEntry::NetSocket { id: a }, FdEntry::NetSocket { id: b }) => a == b,
        (
            FdEntry::Pty {
                id: aid,
                side: aside,
                ..
            },
            FdEntry::Pty {
                id: bid,
                side: bside,
                ..
            },
        ) => aid == bid && aside == bside,
        _ => false,
    }
}

impl Kernel {
    pub(crate) fn sys_eventfd2(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let initial = u64::from(args[0] as u32);
        let flags = args[1] as u32;
        let allowed = O_CLOEXEC | O_NONBLOCK | EFD_SEMAPHORE;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        if self.eventfds.len() >= self.limits.max_eventfds {
            return Err(Errno::NFile);
        }
        let fd = self.alloc_fd_from(0)?;
        let id = loop {
            let id = self.next_eventfd_id;
            self.next_eventfd_id = self.next_eventfd_id.wrapping_add(1).max(1);
            if !self.eventfds.contains_key(&id) {
                break id;
            }
        };
        self.eventfds.insert(
            id,
            EventFd::new(initial, flags & EFD_SEMAPHORE != 0, flags & O_NONBLOCK != 0),
        );
        let process = self.active_process_mut();
        process.fds.insert(fd, FdEntry::EventFd { id });
        if flags & O_CLOEXEC != 0 {
            process.cloexec.insert(fd);
        }
        Ok(SyscallReply::Value(u64::from(fd)))
    }

    pub(crate) fn sys_epoll_create1(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let flags = args[0] as u32;
        if flags & !O_CLOEXEC != 0 {
            return Err(Errno::Inval);
        }
        if self.epolls.len() >= self.limits.max_epolls {
            return Err(Errno::NFile);
        }
        let fd = self.alloc_fd_from(0)?;
        let id = loop {
            let id = self.next_epoll_id;
            self.next_epoll_id = self.next_epoll_id.wrapping_add(1).max(1);
            if !self.epolls.contains_key(&id) {
                break id;
            }
        };
        self.epolls.insert(id, EpollInstance::new());
        let process = self.active_process_mut();
        process.fds.insert(fd, FdEntry::Epoll { id });
        if flags & O_CLOEXEC != 0 {
            process.cloexec.insert(fd);
        }
        Ok(SyscallReply::Value(u64::from(fd)))
    }

    pub(crate) fn sys_epoll_ctl(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let epfd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let op = args[1] as u32;
        let fd = u32::try_from(args[2]).map_err(|_| Errno::BadF)?;
        let event_ptr = args[3];
        if !matches!(op, EPOLL_CTL_ADD | EPOLL_CTL_DEL | EPOLL_CTL_MOD) {
            return Err(Errno::Inval);
        }
        if epfd == fd {
            return Err(Errno::Inval);
        }
        let tgid = self.active_tgid();
        let Some(process) = self.processes.get(&tgid) else {
            return Err(Errno::Srch);
        };
        let Some(epoll_entry) = process.fds.get(&epfd) else {
            return Err(Errno::BadF);
        };
        let FdEntry::Epoll { id: epoll_id } = epoll_entry else {
            return Err(Errno::Inval);
        };
        let epoll_id = *epoll_id;
        if !self.epolls.contains_key(&epoll_id) {
            return Err(Errno::BadF);
        }
        let target = process.fds.get(&fd).ok_or(Errno::BadF)?.clone();

        // DEL ignores the event argument and only checks for a matching
        // interest (Linux returns ENOENT for unregistered files/nested epolls).
        if op == EPOLL_CTL_DEL {
            let matches = self
                .epolls
                .get(&epoll_id)
                .and_then(|epoll| epoll.interests.get(&fd))
                .is_some_and(|interest| same_epoll_target(&interest.target, &target));
            if !matches {
                return Err(Errno::NoEnt);
            }
            let removed = self
                .epolls
                .get_mut(&epoll_id)
                .and_then(|epoll| {
                    let removed = epoll.interests.remove(&fd)?;
                    if epoll.last_fd == Some(fd) {
                        epoll.last_fd = None;
                    }
                    Some(removed)
                })
                .ok_or(Errno::NoEnt)?;
            self.release_fd_entry(&removed.target);
            return Ok(SyscallReply::Value(0));
        }

        // ADD/MOD copy the event struct first so EFAULT/EINVAL take precedence
        // over target-type restrictions (matching epoll_ctl's ADD insert path).
        if event_ptr == 0 {
            return Err(Errno::Fault);
        }
        let raw = mem
            .read(event_ptr, EPOLL_EVENT_SIZE)
            .map_err(|_| Errno::Fault)?;
        let events = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let data = u64::from_le_bytes(
            raw[EPOLL_EVENT_DATA_OFFSET..EPOLL_EVENT_DATA_OFFSET + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        if events & !EPOLL_VALID_MASK != 0 {
            return Err(Errno::Inval);
        }
        if events & EPOLLEXCLUSIVE != 0
            && (op != EPOLL_CTL_ADD || events & !EPOLLEXCLUSIVE_ALLOWED != 0)
        {
            return Err(Errno::Inval);
        }
        // EPOLLWAKEUP is accepted and ignored for unprivileged callers, as
        // Linux does for compatibility (man epoll_ctl BUGS).
        if op == EPOLL_CTL_ADD {
            match &target {
                FdEntry::Epoll { .. } => {
                    // Nested epoll instance graphs are a documented M2b1 gap.
                    return Err(Errno::NoSys);
                }
                FdEntry::File(_)
                | FdEntry::Dir(_)
                | FdEntry::CharDevice(_)
                | FdEntry::ProcFile(_) => {
                    // Regular files, directories, devices and proc files do not
                    // support epoll registration (EPERM).
                    return Err(Errno::Perm);
                }
                FdEntry::Stdin
                | FdEntry::Stdout
                | FdEntry::Stderr
                | FdEntry::PipeRead { .. }
                | FdEntry::PipeWrite { .. }
                | FdEntry::EventFd { .. }
                | FdEntry::TimerFd { .. }
                | FdEntry::Pty { .. }
                | FdEntry::Socket { .. }
                | FdEntry::NetSocket { .. } => {}
            }
            let Some(epoll) = self.epolls.get(&epoll_id) else {
                return Err(Errno::BadF);
            };
            if epoll.interests.contains_key(&fd) {
                return Err(Errno::Exists);
            }
            if epoll.interests.len() >= MAX_EPOLL_INTERESTS {
                return Err(Errno::NoSpc);
            }
            let cloned = self.clone_fd_entry(&target);
            let interest = EpollInterest {
                target: cloned,
                events,
                data,
                last_ready: 0,
                armed: true,
                exclusive: events & EPOLLEXCLUSIVE != 0,
            };
            if let Some(epoll) = self.epolls.get_mut(&epoll_id) {
                epoll.interests.insert(fd, interest);
            }
        } else {
            // EPOLL_CTL_MOD: an interest for this fd must already exist with
            // the same target (Linux returns ENOENT for unregistered files).
            let Some(epoll) = self.epolls.get(&epoll_id) else {
                return Err(Errno::BadF);
            };
            let Some(existing) = epoll.interests.get(&fd) else {
                return Err(Errno::NoEnt);
            };
            if !same_epoll_target(&existing.target, &target) {
                return Err(Errno::NoEnt);
            }
            if existing.exclusive || events & EPOLLEXCLUSIVE != 0 {
                return Err(Errno::Inval);
            }
            if let Some(epoll) = self.epolls.get_mut(&epoll_id) {
                if let Some(interest) = epoll.interests.get_mut(&fd) {
                    interest.events = events;
                    interest.data = data;
                    interest.last_ready = 0;
                    interest.armed = true;
                }
            }
        }
        Ok(SyscallReply::Value(0))
    }

    pub(crate) fn sys_epoll_pwait(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        timespec_timeout: bool,
    ) -> Result<SyscallReply, Errno> {
        if self.active_thread().retry_timed_out {
            self.active_thread_mut().retry_timed_out = false;
            return Ok(SyscallReply::Value(0));
        }
        let epfd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let events_ptr = args[1];
        let maxevents = args[2] as u32 as i32;
        if maxevents <= 0 {
            return Err(Errno::Inval);
        }
        let maxevents = maxevents as usize;
        let tgid = self.active_tgid();
        let Some(epoll_id) = self
            .processes
            .get(&tgid)
            .and_then(|process| process.fds.get(&epfd))
            .map(|entry| match entry {
                FdEntry::Epoll { id } => Ok(*id),
                _ => Err(Errno::Inval),
            })
            .transpose()?
        else {
            return Err(Errno::BadF);
        };

        let sigmask_ptr = args[4];
        let mut temporary_masks: Option<(u64, u64)> = None;
        if sigmask_ptr != 0 {
            if args[5] != 8 {
                return Err(Errno::Inval);
            }
            let raw = mem.read(sigmask_ptr, 8).map_err(|_| Errno::Fault)?;
            let new_mask = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8])) & !UNBLOCKABLE_MASK;
            let old_mask = self.active_thread().signal.blocked;
            let deliverable = {
                let Some(process) = self.processes.get(&tgid) else {
                    return Err(Errno::Srch);
                };
                let thread = self.active_thread();
                let mut copy = thread.signal.clone();
                copy.blocked = new_mask;
                copy.deliverable_mask_from(process.shared_pending, &process.actions) != 0
            };
            if deliverable {
                return Err(Errno::Intr);
            }
            temporary_masks = Some((old_mask, new_mask));
        }

        let mut timeout_zero = false;
        let mut deadline = None;
        if timespec_timeout {
            let timeout_ptr = args[3];
            if timeout_ptr != 0 {
                let raw = mem.read(timeout_ptr, 16).map_err(|_| Errno::Fault)?;
                let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
                let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Err(Errno::Inval);
                }
                let duration = (sec as u64)
                    .checked_mul(1_000_000_000)
                    .and_then(|value| value.checked_add(nsec as u64))
                    .ok_or(Errno::Inval)?;
                if duration == 0 {
                    timeout_zero = true;
                } else {
                    deadline = Some(self.clock_ns.saturating_add(duration));
                }
            }
        } else {
            let timeout_ms = args[3] as u32 as i32;
            if timeout_ms == 0 {
                timeout_zero = true;
            } else if timeout_ms > 0 {
                deadline = Some(
                    self.clock_ns
                        .saturating_add((timeout_ms as u64).saturating_mul(1_000_000)),
                );
            }
        }

        let deliveries = self.epoll_scan(epoll_id, maxevents);
        if !deliveries.is_empty() {
            let mut out = vec![0u8; deliveries.len() * EPOLL_EVENT_SIZE];
            for (index, delivery) in deliveries.iter().enumerate() {
                let off = index * EPOLL_EVENT_SIZE;
                out[off..off + 4].copy_from_slice(&delivery.events.to_le_bytes());
                out[off + EPOLL_EVENT_DATA_OFFSET..off + EPOLL_EVENT_DATA_OFFSET + 8]
                    .copy_from_slice(&delivery.data.to_le_bytes());
            }
            if mem.write(events_ptr, &out).is_err() {
                // Do not consume/disarm interests on EFAULT.
                return Err(Errno::Fault);
            }
            self.epoll_commit(epoll_id, &deliveries);
            return Ok(SyscallReply::Value(deliveries.len() as u64));
        }
        if timeout_zero {
            return Ok(SyscallReply::Value(0));
        }
        let old_mask = if let Some((old_mask, new_mask)) = temporary_masks {
            self.active_thread_mut().signal.blocked = new_mask;
            Some(old_mask)
        } else {
            None
        };
        self.set_blocked_reason(BlockReason::EpollWait {
            epoll: epoll_id,
            deadline,
            old_mask,
        });
        Ok(SyscallReply::Blocked)
    }

    /// True when `interest` could still wake its waiter because of host
    /// terminal progress: armed, targeting a host-attached PTY, and (for
    /// edge-triggered mode) not already at a recorded ready edge.
    pub(crate) fn epoll_host_pty_wait_possible(&self, interest: &EpollInterest) -> bool {
        if !interest.armed {
            return false;
        }
        let FdEntry::Pty { id, .. } = &interest.target else {
            return false;
        };
        if !self.ptys.get(id).is_some_and(|pty| pty.host_attached) {
            return false;
        }
        if EpollInstance::is_edge(interest) {
            let requested = interest.events & EPOLL_EVENT_BITS;
            let poll_events = epoll_requested_poll_events(requested);
            let current = epoll_events_from_poll(
                self.poll_revents_entry(&interest.target, poll_events),
                requested,
            );
            if current != 0 && current & !interest.last_ready == 0 {
                return false;
            }
        }
        true
    }

    /// Mutable readiness check used by `ppoll` on an epoll descriptor and by
    /// scheduler wakeups; clears stale edge-triggered bits for interests that
    /// are no longer ready so a later transition reports again.
    pub(crate) fn epoll_has_ready(&mut self, id: u64) -> bool {
        let Some(epoll) = self.epolls.get(&id) else {
            return false;
        };
        let snapshot: Vec<(u32, FdEntry, u32, u32, bool)> = epoll
            .interests
            .iter()
            .map(|(fd, interest)| {
                (
                    *fd,
                    interest.target.clone(),
                    interest.events,
                    interest.last_ready,
                    interest.armed,
                )
            })
            .collect();
        let mut ready = false;
        let mut updates: Vec<(u32, u32)> = Vec::new();
        for (fd, target, events, last_ready, armed) in snapshot {
            if !armed {
                continue;
            }
            let requested = events & EPOLL_EVENT_BITS;
            let poll_events = epoll_requested_poll_events(requested);
            let current =
                epoll_events_from_poll(self.poll_revents_entry(&target, poll_events), requested);
            if events & EPOLLET != 0 {
                let cleared = last_ready & current;
                if cleared != last_ready {
                    updates.push((fd, cleared));
                }
                if current & !cleared != 0 {
                    ready = true;
                }
            } else if current != 0 {
                ready = true;
            }
        }
        if let Some(epoll) = self.epolls.get_mut(&id) {
            for (fd, last_ready) in updates {
                if let Some(interest) = epoll.interests.get_mut(&fd) {
                    interest.last_ready = last_ready;
                }
            }
        }
        ready
    }

    fn epoll_scan(&mut self, id: u64, maxevents: usize) -> Vec<EpollDelivery> {
        let Some(epoll) = self.epolls.get(&id) else {
            return Vec::new();
        };
        let last_fd = epoll.last_fd;
        let mut snapshot: Vec<(u32, EpollInterest)> = epoll
            .interests
            .iter()
            .map(|(fd, interest)| (*fd, interest.clone()))
            .collect();
        if let Some(last) = last_fd {
            // Deterministic round-robin: start with fds greater than the last
            // delivered fd, then wrap around.
            let split = snapshot.partition_point(|(fd, _)| *fd <= last);
            snapshot.rotate_left(split);
        }
        let mut stale_updates: Vec<(u32, u32)> = Vec::new();
        let mut deliveries: Vec<EpollDelivery> = Vec::new();
        for (fd, interest) in snapshot {
            if !interest.armed {
                continue;
            }
            let requested = interest.events & EPOLL_EVENT_BITS;
            let poll_events = epoll_requested_poll_events(requested);
            let current = epoll_events_from_poll(
                self.poll_revents_entry(&interest.target, poll_events),
                requested,
            );
            let edge = EpollInstance::is_edge(&interest);
            let (report, new_last_ready) = if edge {
                let cleared = interest.last_ready & current;
                if cleared != interest.last_ready {
                    stale_updates.push((fd, cleared));
                }
                if current & !cleared != 0 {
                    (true, Some(current))
                } else {
                    (false, None)
                }
            } else {
                (current != 0, None)
            };
            if report && deliveries.len() < maxevents {
                deliveries.push(EpollDelivery {
                    fd,
                    events: current,
                    data: interest.data,
                    new_last_ready,
                    disarm: EpollInstance::is_oneshot(&interest),
                });
            }
        }
        if let Some(epoll) = self.epolls.get_mut(&id) {
            for (fd, last_ready) in stale_updates {
                if let Some(interest) = epoll.interests.get_mut(&fd) {
                    interest.last_ready = last_ready;
                }
            }
        }
        deliveries
    }

    fn epoll_commit(&mut self, id: u64, deliveries: &[EpollDelivery]) {
        let Some(epoll) = self.epolls.get_mut(&id) else {
            return;
        };
        for delivery in deliveries {
            if let Some(interest) = epoll.interests.get_mut(&delivery.fd) {
                if let Some(last_ready) = delivery.new_last_ready {
                    interest.last_ready = last_ready;
                }
                if delivery.disarm {
                    interest.armed = false;
                }
            }
        }
        if let Some(last) = deliveries.last() {
            epoll.last_fd = Some(last.fd);
        }
    }
}
