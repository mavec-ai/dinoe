//! `ppoll(2)` readiness and blocking support for pipes, eventfds, captured
//! stdio and files.

use dinoe_abi::errno::Errno;
use dinoe_mem::GuestMemory;

use crate::process::{BlockReason, PollWatch, UNBLOCKABLE_MASK};
use crate::{FdEntry, Kernel, MAX_POLL_FDS, SyscallReply};

pub(crate) const POLLIN: i16 = 0x001;
pub(crate) const POLLOUT: i16 = 0x004;
pub(crate) const POLLERR: i16 = 0x008;
pub(crate) const POLLHUP: i16 = 0x010;
pub(crate) const POLLNVAL: i16 = 0x020;
pub(crate) const POLLRDHUP: i16 = 0x2000;
const MAX_POLL_BYTES: usize = MAX_POLL_FDS * 8;
const POLLFD_SIZE: usize = 8;

impl Kernel {
    pub(crate) fn sys_ppoll(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let fds_ptr = args[0];
        let nfds_u64 = args[1];
        let timeout_ptr = args[2];
        let sigmask_ptr = args[3];
        let nfds = usize::try_from(nfds_u64).map_err(|_| Errno::Inval)?;
        if nfds > MAX_POLL_FDS {
            return Err(Errno::Inval);
        }
        let byte_len = nfds.checked_mul(POLLFD_SIZE).ok_or(Errno::Inval)?;
        if byte_len > MAX_POLL_BYTES {
            return Err(Errno::Inval);
        }

        // A previously blocked ppoll whose virtual deadline elapsed returns 0
        // with all revents cleared.
        if self.active_thread().retry_timed_out {
            self.active_thread_mut().retry_timed_out = false;
            if nfds > 0 {
                let mut buf = mem.read(fds_ptr, byte_len).map_err(|_| Errno::Fault)?;
                for i in 0..nfds {
                    let off = i * POLLFD_SIZE + 6;
                    buf[off..off + 2].copy_from_slice(&0i16.to_le_bytes());
                }
                mem.write(fds_ptr, &buf).map_err(|_| Errno::Fault)?;
            }
            return Ok(SyscallReply::Value(0));
        }

        let mut temporary_masks: Option<(u64, u64)> = None;
        if sigmask_ptr != 0 {
            if args[4] != 8 {
                return Err(Errno::Inval);
            }
            let raw = mem.read(sigmask_ptr, 8).map_err(|_| Errno::Fault)?;
            let new_mask = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8])) & !UNBLOCKABLE_MASK;
            let old_mask = self.active_thread().signal.blocked;
            let deliverable = {
                let tgid = self.active_tgid();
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
        if timeout_ptr != 0 {
            let raw = mem.read(timeout_ptr, 16).map_err(|_| Errno::Fault)?;
            let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                return Err(Errno::Inval);
            }
            let duration = (sec as u64)
                .checked_mul(1_000_000_000)
                .and_then(|v| v.checked_add(nsec as u64))
                .ok_or(Errno::Inval)?;
            if duration == 0 {
                timeout_zero = true;
            } else {
                deadline = Some(self.clock_ns.saturating_add(duration));
            }
        }

        let mut buf = if nfds > 0 {
            mem.read(fds_ptr, byte_len).map_err(|_| Errno::Fault)?
        } else {
            Vec::new()
        };
        let mut watches = Vec::with_capacity(nfds);
        let mut ready = 0usize;
        let active_tgid = self.active_tgid();
        for i in 0..nfds {
            let off = i * POLLFD_SIZE;
            let fd = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4]));
            let events = i16::from_le_bytes(buf[off + 4..off + 6].try_into().unwrap_or([0; 2]));
            let revents = self.poll_revents_for(active_tgid, fd, events);
            if revents != 0 {
                ready += 1;
            }
            buf[off + 6..off + 8].copy_from_slice(&revents.to_le_bytes());
            watches.push(PollWatch { fd, events });
        }
        if nfds > 0 {
            mem.write(fds_ptr, &buf).map_err(|_| Errno::Fault)?;
        }
        if ready > 0 || timeout_zero {
            return Ok(SyscallReply::Value(ready as u64));
        }
        let old_mask = if let Some((old_mask, new_mask)) = temporary_masks {
            self.active_thread_mut().signal.blocked = new_mask;
            Some(old_mask)
        } else {
            None
        };
        self.set_blocked_reason(BlockReason::Poll {
            watches,
            deadline,
            old_mask,
        });
        Ok(SyscallReply::Blocked)
    }

    /// Compute `revents` for one file descriptor in process `tgid`. Epoll
    /// descriptors use the same mutable edge-state refresh as `epoll_wait` so
    /// ppoll and scheduler wakeups observe new edge-triggered readiness.
    pub(crate) fn poll_revents_for(&mut self, tgid: u64, fd: i32, events: i16) -> i16 {
        if fd < 0 {
            return 0;
        }
        let Some(process) = self.processes.get(&tgid) else {
            return POLLNVAL;
        };
        let Some(entry) = process.fds.get(&(fd as u32)).cloned() else {
            return POLLNVAL;
        };
        if let FdEntry::Epoll { id } = entry {
            if !self.epoll_has_ready(id) {
                return 0;
            }
            return if events & POLLIN != 0 { POLLIN } else { 0 };
        }
        self.poll_revents_entry(&entry, events)
    }

    /// Compute poll-style revents for a descriptor entry without a process fd
    /// table lookup (used by both `ppoll` and epoll interest evaluation).
    pub(crate) fn poll_revents_entry(&self, entry: &FdEntry, events: i16) -> i16 {
        match entry {
            FdEntry::Stdin => {
                if self.stdin_remaining().is_empty() {
                    POLLHUP
                } else if events & POLLIN != 0 {
                    POLLIN
                } else {
                    0
                }
            }
            FdEntry::Stdout | FdEntry::Stderr => {
                if events & POLLOUT == 0 {
                    0
                } else {
                    let used = self.stdout.len().saturating_add(self.stderr.len());
                    if used < self.limits.max_output_bytes {
                        POLLOUT
                    } else {
                        POLLERR
                    }
                }
            }
            FdEntry::File(file) => {
                let mut out = 0;
                if events & POLLIN != 0 && file.access.can_read() {
                    out |= POLLIN;
                }
                if events & POLLOUT != 0 && file.access.can_write() {
                    out |= POLLOUT;
                }
                out
            }
            FdEntry::Dir(_) => {
                if events & POLLIN != 0 {
                    POLLIN
                } else {
                    0
                }
            }
            FdEntry::PipeRead { id, .. } => match self.pipes.get(id) {
                None => POLLHUP,
                Some(pipe) => {
                    let mut out = 0;
                    if events & POLLIN != 0 && !pipe.buffer.is_empty() {
                        out |= POLLIN;
                    }
                    if pipe.writers == 0 {
                        out |= POLLHUP;
                    }
                    out
                }
            },
            FdEntry::PipeWrite { id, .. } => match self.pipes.get(id) {
                None => POLLERR,
                Some(pipe) => {
                    if pipe.readers == 0 {
                        POLLERR
                    } else if events & POLLOUT != 0 && pipe.free() > 0 {
                        POLLOUT
                    } else {
                        0
                    }
                }
            },
            FdEntry::EventFd { id } => match self.eventfds.get(id) {
                None => POLLERR,
                Some(eventfd) => {
                    let mut out = 0;
                    if events & POLLIN != 0 && eventfd.counter > 0 {
                        out |= POLLIN;
                    }
                    if events & POLLOUT != 0 && eventfd.poll_writable() {
                        out |= POLLOUT;
                    }
                    out
                }
            },
            FdEntry::TimerFd { id } => match self.timerfds.get(id) {
                None => POLLERR,
                Some(timer) => {
                    if events & POLLIN != 0 && timer.ticks > 0 {
                        POLLIN
                    } else {
                        0
                    }
                }
            },
            FdEntry::CharDevice(_) => events & (POLLIN | POLLOUT),
            FdEntry::Pty {
                id, side, access, ..
            } => match self.ptys.get(id) {
                None => POLLERR,
                Some(pty) => {
                    let mut out = 0;
                    match side {
                        crate::pty::PtySide::Master => {
                            if events & POLLOUT != 0
                                && access.can_write()
                                && pty.master_write_ready()
                            {
                                out |= POLLOUT;
                            }
                            if events & POLLIN != 0 && access.can_read() && !pty.output.is_empty() {
                                out |= POLLIN;
                            }
                            if pty.slave_closed() {
                                out |= POLLHUP;
                            }
                        }
                        crate::pty::PtySide::Slave => {
                            if events & POLLOUT != 0
                                && access.can_write()
                                && pty.slave_write_ready()
                            {
                                out |= POLLOUT;
                            }
                            if events & POLLIN != 0
                                && access.can_read()
                                && (!pty.input.is_empty() || pty.input_eof_pending > 0)
                            {
                                out |= POLLIN;
                            }
                            if pty.input_eof_pending > 0 || !pty.input_open {
                                out |= POLLHUP;
                            }
                            if !pty.master_exists() {
                                out |= POLLHUP;
                            }
                        }
                    }
                    out
                }
            },
            FdEntry::ProcFile(_) => events & (POLLIN | POLLOUT),
            FdEntry::Epoll { .. } => 0,
            FdEntry::Socket { id } => self.socket_poll_revents(*id, events),
            FdEntry::NetSocket { id } => self.net_socket_poll_revents(*id, events),
        }
    }

    /// True when any watched descriptor of `tgid` has readiness events.
    pub(crate) fn poll_ready_for(&mut self, tgid: u64, watches: &[PollWatch]) -> bool {
        watches
            .iter()
            .any(|watch| self.poll_revents_for(tgid, watch.fd, watch.events) != 0)
    }
}
