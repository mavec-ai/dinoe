//! `futex(2)` wait/wake/requeue support for thread synchronization.

use dinoe_abi::errno::Errno;
use dinoe_abi::time::REALTIME_EPOCH_NS;
use dinoe_mem::{GuestMemory, MemError};

use crate::process::{BlockReason, FutexKey};
use crate::{Kernel, SyscallReply};

const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_REQUEUE: u32 = 3;
const FUTEX_CMP_REQUEUE: u32 = 4;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_CLOCK_REALTIME: u32 = 256;
const FUTEX_CMD_MASK: u32 = 0x7f;
const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;

impl Kernel {
    pub(crate) fn sys_futex(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        if self.active_thread().retry_timed_out {
            self.active_thread_mut().retry_timed_out = false;
            return Err(Errno::TimedOut);
        }
        if self.active_thread().futex_woken {
            self.active_thread_mut().futex_woken = false;
            return Ok(SyscallReply::Value(0));
        }
        let uaddr = args[0];
        let raw_op = args[1] as u32;
        if raw_op & !(FUTEX_CMD_MASK | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME) != 0 {
            return Err(Errno::NoSys);
        }
        let cmd = raw_op & FUTEX_CMD_MASK;
        let realtime = raw_op & FUTEX_CLOCK_REALTIME != 0;
        // FUTEX_PRIVATE_FLAG is a performance hint in Linux; with no shared
        // mappings across processes both private and shared futexes use the
        // owning thread group's address space as their key.
        let _private = raw_op & FUTEX_PRIVATE_FLAG != 0;
        let tgid = self.active_tgid();
        match cmd {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                if cmd == FUTEX_WAIT && realtime {
                    return Err(Errno::NoSys);
                }
                let expected = args[2] as u32;
                let bitset = if cmd == FUTEX_WAIT_BITSET {
                    let bitset = args[5] as u32;
                    if bitset == 0 {
                        return Err(Errno::Inval);
                    }
                    bitset
                } else {
                    FUTEX_BITSET_MATCH_ANY
                };
                let deadline =
                    self.parse_futex_timeout(args[3], mem, cmd == FUTEX_WAIT_BITSET, realtime)?;
                let key = self.futex_key(uaddr)?;
                let word = read_futex_word(mem, uaddr)?;
                if word != expected {
                    return Err(Errno::Again);
                }
                if let Some(deadline) = deadline {
                    if deadline <= self.clock_ns {
                        return Err(Errno::TimedOut);
                    }
                }
                self.set_blocked_reason(BlockReason::FutexWait {
                    key: FutexKey { tgid, addr: key },
                    bitset,
                    deadline,
                });
                Ok(SyscallReply::Blocked)
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                if realtime {
                    return Err(Errno::NoSys);
                }
                let bitset = if cmd == FUTEX_WAKE_BITSET {
                    let bitset = args[5] as u32;
                    if bitset == 0 {
                        return Err(Errno::Inval);
                    }
                    bitset
                } else {
                    FUTEX_BITSET_MATCH_ANY
                };
                let key = self.futex_key(uaddr)?;
                // Waking still validates the address is a mapped futex word.
                let _ = read_futex_word(mem, uaddr)?;
                let count =
                    self.wake_futex_key(FutexKey { tgid, addr: key }, args[2] as u32, bitset);
                Ok(SyscallReply::Value(u64::from(count)))
            }
            FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
                if realtime {
                    return Err(Errno::NoSys);
                }
                let val = args[2] as u32;
                // The ABI passes val2 in the timeout argument slot (as u32).
                let val2 = args[3] as u32 as usize;
                let uaddr2 = args[4];
                let key = self.futex_key(uaddr)?;
                let key2 = self.futex_key(uaddr2)?;
                let _ = read_futex_word(mem, uaddr)?;
                let _ = read_futex_word(mem, uaddr2)?;
                mem.check_write(uaddr2, 4).map_err(|err| match err {
                    MemError::Permission(_) => Errno::Acces,
                    _ => Errno::Fault,
                })?;
                if cmd == FUTEX_CMP_REQUEUE {
                    let expected = args[5] as u32;
                    let word = read_futex_word(mem, uaddr)?;
                    if word != expected {
                        return Err(Errno::Again);
                    }
                }
                let from = FutexKey { tgid, addr: key };
                let to = FutexKey { tgid, addr: key2 };
                let woken = self.wake_futex_key(from, val, FUTEX_BITSET_MATCH_ANY);
                let requeued = self.requeue_futex_key(from, to, val2);
                Ok(SyscallReply::Value(u64::from(woken) + requeued as u64))
            }
            _ => Err(Errno::NoSys),
        }
    }

    fn futex_key(&self, uaddr: u64) -> Result<u64, Errno> {
        if !uaddr.is_multiple_of(4) {
            return Err(Errno::Inval);
        }
        Ok(uaddr)
    }

    fn parse_futex_timeout(
        &self,
        timeout_ptr: u64,
        mem: &GuestMemory,
        absolute: bool,
        realtime: bool,
    ) -> Result<Option<u64>, Errno> {
        if timeout_ptr == 0 {
            return Ok(None);
        }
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
        if absolute {
            let deadline = if realtime {
                duration.saturating_sub(REALTIME_EPOCH_NS)
            } else {
                duration
            };
            Ok(Some(deadline))
        } else {
            let deadline = self.clock_ns.checked_add(duration).ok_or(Errno::Inval)?;
            Ok(Some(deadline))
        }
    }

    /// Wake up to `count` futex waiters matching `key` and `bitset`.
    pub(crate) fn wake_futex_key(&mut self, key: FutexKey, count: u32, bitset: u32) -> u32 {
        if count == 0 || bitset == 0 {
            return 0;
        }
        let mut woken = 0u32;
        let tids = self.tids();
        for tid in tids {
            if woken >= count {
                break;
            }
            let matches = self.threads.get(&tid).is_some_and(|thread| {
                matches!(
                    thread.blocked.as_ref(),
                    Some(BlockReason::FutexWait {
                        key: wait_key,
                        bitset: wait_bitset,
                        ..
                    }) if *wait_key == key && (*wait_bitset & bitset) != 0
                )
            });
            if !matches {
                continue;
            }
            if let Some(thread) = self.threads.get_mut(&tid) {
                thread.blocked = None;
                thread.futex_woken = true;
                thread.retry_timed_out = false;
                woken += 1;
            }
        }
        woken
    }

    /// Requeue up to `count` waiters from `from` to `to` without waking them.
    pub(crate) fn requeue_futex_key(
        &mut self,
        from: FutexKey,
        to: FutexKey,
        count: usize,
    ) -> usize {
        if count == 0 || from == to {
            return 0;
        }
        let mut requeued = 0usize;
        let tids = self.tids();
        for tid in tids {
            if requeued >= count {
                break;
            }
            let matches = self.threads.get(&tid).is_some_and(|thread| {
                matches!(
                    thread.blocked.as_ref(),
                    Some(BlockReason::FutexWait { key, .. }) if *key == from
                )
            });
            if !matches {
                continue;
            }
            if let Some(thread) = self.threads.get_mut(&tid) {
                if let Some(BlockReason::FutexWait { key, .. }) = thread.blocked.as_mut() {
                    *key = to;
                    requeued += 1;
                }
            }
        }
        requeued
    }
}

fn read_futex_word(mem: &GuestMemory, uaddr: u64) -> Result<u32, Errno> {
    match mem.read_u32(uaddr) {
        Ok(value) => Ok(value),
        Err(MemError::Permission(_)) => Err(Errno::Acces),
        Err(_) => Err(Errno::Fault),
    }
}
