//! Signal syscalls and AArch64 `rt_sigframe` delivery/restore for processes and
//! threads.
//!
//! The frame layout follows the Linux AArch64 UAPI facts: `siginfo_t` (128
//! bytes), `ucontext_t` (4560 bytes, `uc_mcontext` at +176), `sigcontext`
//! (`regs` at +8, `sp` at +256, `pc` at +264, `pstate` at +272, reserved at
//! +288), and an `fpsimd_context` record at the start of the reserved area.

use dinoe_abi::errno::Errno;
use dinoe_cpu::CpuState;
use dinoe_mem::GuestMemory;

use crate::credentials::Credentials;
use crate::process::{
    BlockReason, ExitStatus, NSIG, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SIG_DFL, SIG_IGN, SIGCONT,
    SIGKILL, SIGSEGV, SIGSTOP, SignalAction, SignalDelivery, UNBLOCKABLE_MASK, default_fatal,
    default_ignored,
};
use crate::{Kernel, SyscallReply};

const SIGINFO_SIZE: usize = 128;
const UCONTEXT_SIZE: usize = 4560;
const FRAME_SIZE: usize = SIGINFO_SIZE + UCONTEXT_SIZE;
const UC_CONTEXT: usize = 176;
const MC_REGS: usize = 8;
const MC_SP: usize = 256;
const MC_PC: usize = 264;
const MC_PSTATE: usize = 272;
const MC_RESERVED: usize = 288;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: u32 = 0x210;
const FPSIMD_FPSR: usize = 8;
const FPSIMD_FPCR: usize = 12;
const FPSIMD_VREGS: usize = 16;
const SS_DISABLE: i32 = 2;
const SS_AUTODISARM: i32 = 0x8000_0000u32 as i32;
const MINSIGSTKSZ: u64 = 6144;

impl Kernel {
    pub(crate) fn sys_rt_sigaction(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let sig_u = args[0];
        if sig_u == 0 || sig_u > u64::from(NSIG) {
            return Err(Errno::Inval);
        }
        let sig = sig_u as u8;
        if args[3] != 8 {
            return Err(Errno::Inval);
        }
        if args[1] != 0 && (sig == SIGKILL || sig == SIGSTOP) {
            return Err(Errno::Inval);
        }
        let tgid = self.active_tgid();
        let old = self.active_process().action(sig);
        let new_action = if args[1] != 0 {
            let bytes = mem.read(args[1], 32).map_err(|_| Errno::Fault)?;
            let mut act = SignalAction::from_bytes(&bytes).ok_or(Errno::Fault)?;
            act.mask &= crate::process::ALL_SIGNALS;
            Some(act)
        } else {
            None
        };
        if args[2] != 0 {
            mem.write(args[2], &old.to_bytes())
                .map_err(|_| Errno::Fault)?;
        }
        if let Some(act) = new_action {
            if let Some(process) = self.process_mut(tgid) {
                process.set_action(sig, act);
            }
            let ignored =
                act.handler == SIG_IGN || (act.handler == SIG_DFL && default_ignored(sig));
            if ignored {
                let bit = 1u64 << (sig - 1);
                let process_cleared = self
                    .process(tgid)
                    .is_some_and(|process| process.shared_pending & bit != 0);
                if let Some(process) = self.process_mut(tgid) {
                    process.shared_pending &= !bit;
                    process.shared_signal_info.remove(&sig);
                }
                let mut thread_bits = Vec::new();
                for thread in self.threads.values_mut() {
                    if thread.tgid == tgid {
                        if thread.signal.pending & bit != 0 {
                            thread_bits.push(thread.tid);
                        }
                        thread.signal.pending &= !bit;
                        thread.signal.pending_info.remove(&sig);
                    }
                }
                self.flush_timers_after_signal_ignored(tgid, sig, process_cleared, &thread_bits);
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_rt_sigprocmask(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        if args[3] != 8 {
            return Err(Errno::Inval);
        }
        let how = args[0];
        if how > 2 {
            return Err(Errno::Inval);
        }
        let set = if args[1] != 0 {
            let raw = mem.read(args[1], 8).map_err(|_| Errno::Fault)?;
            Some(u64::from_le_bytes(raw.try_into().unwrap_or([0; 8])))
        } else {
            None
        };
        let old = self.active_thread().signal.blocked;
        if args[2] != 0 {
            mem.write(args[2], &old.to_le_bytes())
                .map_err(|_| Errno::Fault)?;
        }
        if let Some(set) = set {
            let new_mask = match how {
                0 => old | set,
                1 => old & !set,
                _ => set,
            };
            self.active_thread_mut().signal.blocked = new_mask & !UNBLOCKABLE_MASK;
        }
        Ok(0)
    }

    pub(crate) fn sys_sigaltstack(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        if args[1] != 0 {
            let state = &self.active_thread().signal;
            let mut old = [0u8; 24];
            old[0..8].copy_from_slice(&state.altstack_sp.to_le_bytes());
            old[8..12].copy_from_slice(&state.altstack_flags.to_le_bytes());
            old[16..24].copy_from_slice(&state.altstack_size.to_le_bytes());
            mem.write(args[1], &old).map_err(|_| Errno::Fault)?;
        }
        if args[0] != 0 {
            let raw = mem.read(args[0], 24).map_err(|_| Errno::Fault)?;
            let sp = u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let flags = i32::from_le_bytes(raw[8..12].try_into().unwrap_or([0; 4]));
            let size = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
            if sp != 0 && !sp.is_multiple_of(16) {
                return Err(Errno::Inval);
            }
            if flags & !(SS_DISABLE | SS_AUTODISARM) != 0 {
                return Err(Errno::Inval);
            }
            if flags & SS_DISABLE != 0 {
                let state = &mut self.active_thread_mut().signal;
                state.altstack_sp = 0;
                state.altstack_flags = SS_DISABLE;
                state.altstack_size = 0;
            } else {
                if sp == 0 || size < MINSIGSTKSZ {
                    return Err(Errno::Inval);
                }
                if sp.checked_add(size).is_none() {
                    return Err(Errno::Inval);
                }
                let state = &mut self.active_thread_mut().signal;
                state.altstack_sp = sp;
                state.altstack_flags = flags;
                state.altstack_size = size;
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_rt_sigsuspend(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        if args[1] != 8 {
            return Err(Errno::Inval);
        }
        let raw = mem.read(args[0], 8).map_err(|_| Errno::Fault)?;
        let new_mask = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8])) & !UNBLOCKABLE_MASK;
        let old_mask = self.active_thread().signal.blocked;
        self.active_thread_mut().signal.blocked = new_mask;
        self.set_blocked_reason(BlockReason::SignalSuspend { old_mask });
        Ok(SyscallReply::Blocked)
    }

    pub(crate) fn sys_kill(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let sig = args[1];
        if sig > u64::from(NSIG) {
            return Err(Errno::Inval);
        }
        let sig8 = sig as u8;
        let active_tgid = self.active_tgid();
        let active_pgid = self.active_process().pgid;
        let mut targets: Vec<u64> = Vec::new();
        match raw_pid {
            p if p > 0 => {
                if let Some(tgid) = self.process_id_for(p as u64) {
                    targets.push(tgid);
                }
            }
            0 => {
                for process in self.processes.values() {
                    if process.pgid == active_pgid {
                        targets.push(process.pid);
                    }
                }
            }
            -1 => {
                for process in self.processes.values() {
                    if process.pid != 1 && process.pid != active_tgid {
                        targets.push(process.pid);
                    }
                }
            }
            p => {
                let pgid = p.unsigned_abs() as u64;
                for process in self.processes.values() {
                    if process.pgid == pgid {
                        targets.push(process.pid);
                    }
                }
            }
        }
        if targets.is_empty() {
            return Err(Errno::Srch);
        }
        let sender = self.active_credentials().clone();
        let sender_sid = self.active_process().sid;
        let is_cont = sig8 == SIGCONT;
        let mut permitted = Vec::new();
        for tgid in targets {
            let Some(target) = self.process_credentials(tgid) else {
                continue;
            };
            let same_session = self
                .process(tgid)
                .is_some_and(|process| process.sid == sender_sid);
            if sender.may_signal(&target, same_session, is_cont) {
                permitted.push(tgid);
            }
        }
        if permitted.is_empty() {
            return Err(Errno::Perm);
        }
        for tgid in permitted {
            let _ = self.raise_signal(tgid, sig8);
        }
        Ok(0)
    }

    pub(crate) fn sys_tkill(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_tid = args[0] as u32 as i32;
        if raw_tid <= 0 {
            return Err(Errno::Srch);
        }
        let sig = args[1];
        if sig > u64::from(NSIG) {
            return Err(Errno::Inval);
        }
        let target_tid = raw_tid as u64;
        let Some(target) = self.thread(target_tid) else {
            return Err(Errno::Srch);
        };
        let target_creds = target.credentials.clone();
        let target_tgid = target.tgid;
        self.check_signal_permission(&target_creds, target_tgid, sig as u8)?;
        self.raise_thread_signal(target_tid, sig as u8)?;
        Ok(0)
    }

    pub(crate) fn sys_tgkill(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_tgid = args[0] as u32 as i32;
        let raw_tid = args[1] as u32 as i32;
        let sig = args[2];
        if sig > u64::from(NSIG) {
            return Err(Errno::Inval);
        }
        if raw_tgid <= 0 || raw_tid <= 0 {
            return Err(Errno::Srch);
        }
        let Some(thread) = self.thread(raw_tid as u64) else {
            return Err(Errno::Srch);
        };
        if thread.tgid != raw_tgid as u64 {
            return Err(Errno::Srch);
        }
        let target_creds = thread.credentials.clone();
        let target_tgid = thread.tgid;
        self.check_signal_permission(&target_creds, target_tgid, sig as u8)?;
        self.raise_thread_signal(raw_tid as u64, sig as u8)?;
        Ok(0)
    }

    fn check_signal_permission(
        &self,
        target: &Credentials,
        target_tgid: u64,
        sig: u8,
    ) -> Result<(), Errno> {
        let sender = self.active_credentials();
        let sender_sid = self.active_process().sid;
        let same_session = self
            .process(target_tgid)
            .is_some_and(|process| process.sid == sender_sid);
        if sender.may_signal(target, same_session, sig == SIGCONT) {
            Ok(())
        } else {
            Err(Errno::Perm)
        }
    }

    pub(crate) fn sys_rt_sigreturn(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let tid = self.active_tid;
        let tgid = self.active_tgid();
        let sp = cpu.sp();
        if !sp.is_multiple_of(16) {
            self.finalize_group_exit(tgid, ExitStatus::Signaled(SIGSEGV), Some(mem));
            return Ok(SyscallReply::Exited);
        }
        let Ok(frame) = mem.read(sp, FRAME_SIZE) else {
            self.finalize_group_exit(tgid, ExitStatus::Signaled(SIGSEGV), Some(mem));
            return Ok(SyscallReply::Exited);
        };
        let uc = SIGINFO_SIZE;
        let mc = uc + UC_CONTEXT;
        let regs_at = mc + MC_REGS;
        let mut new_x = [0u64; 31];
        for (i, slot) in new_x.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(
                frame[regs_at + i * 8..regs_at + i * 8 + 8]
                    .try_into()
                    .unwrap_or([0; 8]),
            );
        }
        let new_sp = u64::from_le_bytes(
            frame[mc + MC_SP..mc + MC_SP + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        let new_pc = u64::from_le_bytes(
            frame[mc + MC_PC..mc + MC_PC + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        let pstate = u64::from_le_bytes(
            frame[mc + MC_PSTATE..mc + MC_PSTATE + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        let mask = u64::from_le_bytes(frame[uc + 40..uc + 48].try_into().unwrap_or([0; 8]))
            & !UNBLOCKABLE_MASK;

        let fpsimd = mc + MC_RESERVED;
        let magic = u32::from_le_bytes(frame[fpsimd..fpsimd + 4].try_into().unwrap_or([0; 4]));
        let size = u32::from_le_bytes(frame[fpsimd + 4..fpsimd + 8].try_into().unwrap_or([0; 4]));
        if magic == FPSIMD_MAGIC && size >= FPSIMD_SIZE {
            let fpsr = u32::from_le_bytes(
                frame[fpsimd + FPSIMD_FPSR..fpsimd + FPSIMD_FPSR + 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            let fpcr = u32::from_le_bytes(
                frame[fpsimd + FPSIMD_FPCR..fpsimd + FPSIMD_FPCR + 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            cpu.set_fpsr(fpsr);
            cpu.set_fpcr(fpcr);
            for i in 0..32 {
                let off = fpsimd + FPSIMD_VREGS + i * 16;
                let lo = u64::from_le_bytes(frame[off..off + 8].try_into().unwrap_or([0; 8]));
                let hi = u64::from_le_bytes(frame[off + 8..off + 16].try_into().unwrap_or([0; 8]));
                cpu.set_vreg(i, [lo, hi]);
            }
        }
        for (i, value) in new_x.iter().enumerate() {
            cpu.set_reg(i, *value);
        }
        cpu.set_sp(new_sp);
        cpu.set_pc(new_pc);
        cpu.set_nzcv((pstate as u32) & 0xf000_0000);
        let previous_block = if let Some(thread) = self.thread_mut(tid) {
            thread.signal.blocked = mask;
            thread.retry_syscall = false;
            thread.retry_timed_out = false;
            thread.futex_woken = false;
            thread.blocked.take()
        } else {
            None
        };
        if let Some(reason) = previous_block {
            self.release_block_ref(&reason);
        }
        Ok(SyscallReply::Sigreturn)
    }

    /// Deliver at most one pending deliverable signal to thread `tid`.
    pub fn deliver_pending_signal(
        &mut self,
        tid: u64,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
    ) -> SignalDelivery {
        let Some(thread) = self.thread(tid) else {
            return SignalDelivery::None;
        };
        let Some(process) = self.process(thread.tgid) else {
            return SignalDelivery::None;
        };
        if process.is_zombie() {
            return SignalDelivery::None;
        }
        let mask = thread
            .signal
            .deliverable_mask_from(process.shared_pending, &process.actions);
        if mask == 0 {
            return SignalDelivery::None;
        }
        let sig = (mask.trailing_zeros() + 1) as u8;
        let tgid = thread.tgid;
        let action = process.action(sig);
        let bin = 1u64 << (sig - 1);
        let restore_old_mask = match thread.blocked.as_ref() {
            Some(BlockReason::SignalSuspend { old_mask }) => Some(*old_mask),
            Some(BlockReason::Poll {
                old_mask: Some(mask),
                ..
            })
            | Some(BlockReason::EpollWait {
                old_mask: Some(mask),
                ..
            }) => Some(*mask),
            _ => None,
        };
        let old_blocked = restore_old_mask.unwrap_or(thread.signal.blocked);
        let old_altstack = (
            thread.signal.altstack_sp,
            thread.signal.altstack_flags,
            thread.signal.altstack_size,
        );
        // Dequeue from the private pending set first, then shared pending,
        // taking any timer metadata along with the pending bit.
        let was_private = thread.signal.pending & bin != 0;
        let mut pending_info = if was_private {
            if let Some(thread) = self.thread_mut(tid) {
                thread.signal.pending &= !bin;
                thread.signal.pending_info.remove(&sig)
            } else {
                None
            }
        } else if let Some(process) = self.process_mut(tgid) {
            process.shared_pending &= !bin;
            process.shared_signal_info.remove(&sig)
        } else {
            None
        }
        .unwrap_or_default();
        self.finalize_timers_on_dequeue(tgid, tid, sig, was_private, &mut pending_info);
        if sig == SIGKILL {
            self.finalize_group_exit(tgid, ExitStatus::Signaled(sig), Some(mem));
            return SignalDelivery::Terminated;
        }
        let ignored =
            action.handler == SIG_IGN || (action.handler == SIG_DFL && default_ignored(sig));
        if ignored {
            return SignalDelivery::Handled;
        }
        if action.handler == SIG_DFL {
            if default_fatal(sig) {
                self.finalize_group_exit(tgid, ExitStatus::Signaled(sig), Some(mem));
                return SignalDelivery::Terminated;
            }
            return SignalDelivery::Handled;
        }

        let was_blocked = self
            .thread(tid)
            .is_some_and(|thread| thread.blocked.is_some());
        if was_blocked {
            let sleep_reason = self
                .thread(tid)
                .and_then(|thread| match thread.blocked.as_ref() {
                    Some(reason @ BlockReason::Sleep { .. }) => Some(reason.clone()),
                    _ => None,
                });
            let interrupt_errno = match sleep_reason {
                Some(reason) => self.sleep_interrupt_errno(tgid, tid, &reason, mem),
                None => Errno::Intr,
            };
            cpu.set_syscall_return(interrupt_errno.return_value());
            cpu.advance_pc_after_syscall();
        }
        let cleared_block = if let Some(thread) = self.thread_mut(tid) {
            if let Some(mask) = restore_old_mask {
                thread.signal.blocked = mask;
            }
            if was_blocked {
                thread.retry_syscall = false;
                thread.retry_timed_out = false;
                thread.futex_woken = false;
                thread.blocked.take()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(reason) = cleared_block {
            self.release_block_ref(&reason);
        }

        let orig_sp = cpu.sp();
        let orig_pc = cpu.pc();
        let orig_x0 = cpu.reg(0);
        let orig_x1 = cpu.reg(1);
        let orig_x2 = cpu.reg(2);
        let orig_x30 = cpu.reg(30);
        let pstate = u64::from(cpu.nzcv());

        let (alt_sp, alt_flags, alt_size) = old_altstack;
        let use_alt = action.flags & SA_ONSTACK != 0
            && alt_sp != 0
            && alt_flags & SS_DISABLE == 0
            && alt_size >= FRAME_SIZE as u64;
        let stack_top = if use_alt {
            alt_sp.saturating_add(alt_size)
        } else {
            orig_sp
        };
        let Some(frame_addr) = stack_top.checked_sub(FRAME_SIZE as u64).map(|v| v & !0xF) else {
            self.finalize_group_exit(tgid, ExitStatus::Signaled(SIGSEGV), Some(mem));
            return SignalDelivery::Terminated;
        };

        let mut frame = vec![0u8; FRAME_SIZE];
        frame[0..4].copy_from_slice(&i32::from(sig).to_le_bytes());
        frame[8..12].copy_from_slice(&pending_info.code.to_le_bytes());
        if let Some(timer_id) = pending_info.timer_id {
            frame[16..20].copy_from_slice(&timer_id.to_le_bytes());
            frame[20..24].copy_from_slice(&pending_info.overrun.to_le_bytes());
            frame[24..32].copy_from_slice(&pending_info.value.to_le_bytes());
        }
        let uc = SIGINFO_SIZE;
        frame[uc + 16..uc + 24].copy_from_slice(&alt_sp.to_le_bytes());
        frame[uc + 24..uc + 28].copy_from_slice(&alt_flags.to_le_bytes());
        frame[uc + 32..uc + 40].copy_from_slice(&alt_size.to_le_bytes());
        frame[uc + 40..uc + 48].copy_from_slice(&old_blocked.to_le_bytes());

        let mc = uc + UC_CONTEXT;
        for i in 0..31 {
            let value = match i {
                0 => orig_x0,
                1 => orig_x1,
                2 => orig_x2,
                30 => orig_x30,
                _ => cpu.reg(i),
            };
            let off = mc + MC_REGS + i * 8;
            frame[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        frame[mc + MC_SP..mc + MC_SP + 8].copy_from_slice(&orig_sp.to_le_bytes());
        frame[mc + MC_PC..mc + MC_PC + 8].copy_from_slice(&orig_pc.to_le_bytes());
        frame[mc + MC_PSTATE..mc + MC_PSTATE + 8].copy_from_slice(&pstate.to_le_bytes());

        let fpsimd = mc + MC_RESERVED;
        frame[fpsimd..fpsimd + 4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
        frame[fpsimd + 4..fpsimd + 8].copy_from_slice(&FPSIMD_SIZE.to_le_bytes());
        frame[fpsimd + FPSIMD_FPSR..fpsimd + FPSIMD_FPSR + 4]
            .copy_from_slice(&cpu.fpsr().to_le_bytes());
        frame[fpsimd + FPSIMD_FPCR..fpsimd + FPSIMD_FPCR + 4]
            .copy_from_slice(&cpu.fpcr().to_le_bytes());
        for i in 0..32 {
            let [lo, hi] = cpu.vreg(i);
            let off = fpsimd + FPSIMD_VREGS + i * 16;
            frame[off..off + 8].copy_from_slice(&lo.to_le_bytes());
            frame[off + 8..off + 16].copy_from_slice(&hi.to_le_bytes());
        }

        if mem.write(frame_addr, &frame).is_err() {
            self.finalize_group_exit(tgid, ExitStatus::Signaled(SIGSEGV), Some(mem));
            return SignalDelivery::Terminated;
        }

        if let Some(thread) = self.thread_mut(tid) {
            let mut new_mask = old_blocked | action.mask;
            if action.flags & SA_NODEFER == 0 {
                new_mask |= 1u64 << (sig - 1);
            }
            thread.signal.blocked = new_mask & !UNBLOCKABLE_MASK;
        }
        if action.flags & SA_RESETHAND != 0 {
            if let Some(process) = self.process_mut(tgid) {
                process.set_action(sig, SignalAction::default());
            }
        }

        cpu.set_reg(0, u64::from(sig));
        cpu.set_reg(1, frame_addr);
        cpu.set_reg(2, frame_addr + SIGINFO_SIZE as u64);
        cpu.set_reg(30, action.restorer);
        cpu.set_sp(frame_addr);
        cpu.set_pc(action.handler);
        SignalDelivery::Handled
    }

    /// Deliver a synchronous fault signal to thread `tid`. Returns true when
    /// the thread got a handler frame; false when the thread group was
    /// terminated (or missing).
    pub fn deliver_fault_signal(
        &mut self,
        tid: u64,
        sig: u8,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
    ) -> bool {
        let Some(thread) = self.thread(tid) else {
            return false;
        };
        let tgid = thread.tgid;
        let Some(process) = self.process(tgid) else {
            return false;
        };
        if process.is_zombie() {
            return false;
        }
        let action = process.action(sig);
        let blocked = thread.signal.blocked & if sig == 0 { 0 } else { 1u64 << (sig - 1) };
        if action.handler > SIG_IGN && sig != SIGKILL && sig != SIGSTOP && blocked == 0 {
            if let Some(thread) = self.thread_mut(tid) {
                thread.signal.queue(sig);
            }
            if self.deliver_pending_signal(tid, cpu, mem) == SignalDelivery::Handled {
                return true;
            }
        }
        self.finalize_group_exit(tgid, ExitStatus::Signaled(sig), Some(mem));
        false
    }

    /// True when thread `tid`'s process has a caught disposition for `sig`.
    #[must_use]
    pub fn has_signal_handler(&self, tid: u64, sig: u8) -> bool {
        let Some(thread) = self.thread(tid) else {
            return false;
        };
        let Some(process) = self.process(thread.tgid) else {
            return false;
        };
        let act = process.action(sig);
        act.handler > SIG_IGN && sig != SIGKILL && sig != SIGSTOP
    }
}
