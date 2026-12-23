//! `ppoll(2)` readiness and blocking support for pipes and captured stdio.

use dinoe_abi::errno::Errno;
use dinoe_mem::GuestMemory;

use crate::process::{BlockReason, PollWatch, UNBLOCKABLE_MASK};
use crate::{FdEntry, Kernel, MAX_POLL_FDS, SyscallReply};

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLLNVAL: i16 = 0x020;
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
        // with all revents cleared (even if an fd became ready at the boundary).
        if self.active.poll_timed_out {
            self.active.poll_timed_out = false;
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

        // Validate and read the temporary signal mask. If it makes a pending
        // signal deliverable, ppoll fails with EINTR before examining fds;
        // otherwise the mask is applied only for a blocking wait.
        let mut temporary_masks: Option<(u64, u64)> = None;
        if sigmask_ptr != 0 {
            if args[4] != 8 {
                return Err(Errno::Inval);
            }
            let raw = mem.read(sigmask_ptr, 8).map_err(|_| Errno::Fault)?;
            let new_mask = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8])) & !UNBLOCKABLE_MASK;
            let old_mask = self.active.signal.blocked;
            self.active.signal.blocked = new_mask;
            let deliverable = self.active.signal.deliverable_mask() != 0;
            self.active.signal.blocked = old_mask;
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
        let active_pid = self.active.pid;
        for i in 0..nfds {
            let off = i * POLLFD_SIZE;
            let fd = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4]));
            let events = i16::from_le_bytes(buf[off + 4..off + 6].try_into().unwrap_or([0; 2]));
            let revents = self.poll_revents_for(active_pid, fd, events);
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
            self.active.signal.blocked = new_mask;
            Some(old_mask)
        } else {
            None
        };
        self.active.blocked = Some(BlockReason::Poll {
            watches,
            deadline,
            old_mask,
        });
        self.active.poll_timed_out = false;
        Ok(SyscallReply::Blocked)
    }

    /// Compute `revents` for one descriptor of process `pid`.
    pub(crate) fn poll_revents_for(&self, pid: u64, fd: i32, events: i16) -> i16 {
        if fd < 0 {
            return 0;
        }
        let Some(proc) = self.process(pid) else {
            return POLLNVAL;
        };
        let Some(entry) = proc.fds.get(&(fd as u32)) else {
            return POLLNVAL;
        };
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
        }
    }

    /// True when any watched descriptor of `pid` has readiness events.
    pub(crate) fn poll_ready_for(&self, pid: u64, watches: &[PollWatch]) -> bool {
        watches
            .iter()
            .any(|watch| self.poll_revents_for(pid, watch.fd, watch.events) != 0)
    }

    /// Advance the virtual monotonic clock to the earliest pending `ppoll`
    /// deadline when every task is blocked. Returns true if a deadline existed.
    pub fn advance_next_deadline(&mut self) -> bool {
        let pids = self.pids();
        let mut next: Option<u64> = None;
        for pid in pids {
            let Some(proc) = self.process(pid) else {
                continue;
            };
            if let Some(BlockReason::Poll {
                deadline: Some(d), ..
            }) = proc.blocked.as_ref()
            {
                if *d > self.clock_ns && next.is_none_or(|n| *d < n) {
                    next = Some(*d);
                }
            }
        }
        if let Some(deadline) = next {
            self.clock_ns = deadline;
            true
        } else {
            false
        }
    }
}
