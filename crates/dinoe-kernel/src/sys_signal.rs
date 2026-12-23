//! Signal syscalls and AArch64 `rt_sigframe` delivery/restore.
//!
//! The frame layout follows the Linux AArch64 UAPI facts: `siginfo_t` (128
//! bytes), `ucontext_t` (4560 bytes, `uc_mcontext` at +176), `sigcontext`
//! (`regs` at +8, `sp` at +256, `pc` at +264, `pstate` at +272, reserved at
//! +288), and an `fpsimd_context` record at the start of the reserved area.

use dinoe_abi::errno::Errno;
use dinoe_cpu::CpuState;
use dinoe_mem::GuestMemory;

use crate::process::{
    BlockReason, NSIG, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SIG_IGN, SIGKILL, SIGSEGV, SIGSTOP,
    SignalAction, SignalDelivery, UNBLOCKABLE_MASK, default_fatal, default_ignored,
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
        let old = self.active.signal.action(sig);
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
            self.active.signal.set_action(sig, act);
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
        let old = self.active.signal.blocked;
        if args[2] != 0 {
            mem.write(args[2], &old.to_le_bytes())
                .map_err(|_| Errno::Fault)?;
        }
        if let Some(set) = set {
            let new_mask = match how {
                0 => old | set,  // SIG_BLOCK
                1 => old & !set, // SIG_UNBLOCK
                _ => set,        // SIG_SETMASK
            };
            self.active.signal.blocked = new_mask & !UNBLOCKABLE_MASK;
        }
        Ok(0)
    }

    pub(crate) fn sys_sigaltstack(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        if args[1] != 0 {
            let mut old = [0u8; 24];
            old[0..8].copy_from_slice(&self.active.signal.altstack_sp.to_le_bytes());
            old[8..12].copy_from_slice(&self.active.signal.altstack_flags.to_le_bytes());
            old[16..24].copy_from_slice(&self.active.signal.altstack_size.to_le_bytes());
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
                self.active.signal.altstack_sp = 0;
                self.active.signal.altstack_flags = SS_DISABLE;
                self.active.signal.altstack_size = 0;
            } else {
                if sp == 0 || size < MINSIGSTKSZ {
                    return Err(Errno::Inval);
                }
                if sp.checked_add(size).is_none() {
                    return Err(Errno::Inval);
                }
                self.active.signal.altstack_sp = sp;
                self.active.signal.altstack_flags = flags;
                self.active.signal.altstack_size = size;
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
        let old_mask = self.active.signal.blocked;
        self.active.signal.blocked = new_mask;
        self.active.blocked = Some(BlockReason::SignalSuspend { old_mask });
        Ok(SyscallReply::Blocked)
    }

    pub(crate) fn sys_kill(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let sig = args[1];
        if sig > u64::from(NSIG) {
            return Err(Errno::Inval);
        }
        let sig8 = sig as u8;
        let pids = self.pids();
        let active_pid = self.active.pid;
        let active_pgid = self.active.pgid;
        let mut targets = Vec::new();
        match raw_pid {
            p if p > 0 => {
                if self.process(p as u64).is_some() {
                    targets.push(p as u64);
                }
            }
            0 => {
                for pid in pids {
                    if self.process(pid).is_some_and(|p| p.pgid == active_pgid) {
                        targets.push(pid);
                    }
                }
            }
            -1 => {
                for pid in pids {
                    if pid != 1 && pid != active_pid {
                        targets.push(pid);
                    }
                }
            }
            p => {
                let pgid = p.unsigned_abs() as u64;
                for pid in pids {
                    if self.process(pid).is_some_and(|p| p.pgid == pgid) {
                        targets.push(pid);
                    }
                }
            }
        }
        if targets.is_empty() {
            return Err(Errno::Srch);
        }
        for pid in targets {
            let _ = self.raise_signal(pid, sig8);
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
        self.raise_signal(raw_tid as u64, sig as u8)?;
        Ok(0)
    }

    pub(crate) fn sys_tgkill(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_tgid = args[0] as u32 as i32;
        let raw_tid = args[1] as u32 as i32;
        let sig = args[2];
        if sig > u64::from(NSIG) {
            return Err(Errno::Inval);
        }
        if raw_tgid <= 0 || raw_tgid != raw_tid {
            return Err(Errno::Srch);
        }
        self.raise_signal(raw_tid as u64, sig as u8)?;
        Ok(0)
    }

    pub(crate) fn sys_rt_sigreturn(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let sp = cpu.sp();
        if !sp.is_multiple_of(16) {
            self.terminate_process(self.active.pid, SIGSEGV);
            return Ok(SyscallReply::Exited);
        }
        let Ok(frame) = mem.read(sp, FRAME_SIZE) else {
            self.terminate_process(self.active.pid, SIGSEGV);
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

        // FPSIMD context record (optional but always generated by our frames).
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
        self.active.signal.blocked = mask;
        Ok(SyscallReply::Sigreturn)
    }

    /// Deliver at most one pending deliverable signal to `pid`. If the task was
    /// blocked in a syscall, the syscall is aborted with `-EINTR` before the
    /// frame is built so the handler returns after the `svc`.
    pub fn deliver_pending_signal(
        &mut self,
        pid: u64,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
    ) -> SignalDelivery {
        let Some(proc) = self.process(pid) else {
            return SignalDelivery::None;
        };
        if proc.is_zombie() {
            return SignalDelivery::None;
        }
        let mask = proc.signal.deliverable_mask();
        if mask == 0 {
            return SignalDelivery::None;
        }
        let sig = (mask.trailing_zeros() + 1) as u8;
        let action = proc.signal.action(sig);
        let suspend_old_mask = match proc.blocked.as_ref() {
            Some(BlockReason::SignalSuspend { old_mask }) => Some(*old_mask),
            Some(BlockReason::Poll {
                old_mask: Some(mask),
                ..
            }) => Some(*mask),
            _ => None,
        };
        let old_blocked = suspend_old_mask.unwrap_or(proc.signal.blocked);
        let old_altstack = (
            proc.signal.altstack_sp,
            proc.signal.altstack_flags,
            proc.signal.altstack_size,
        );
        if let Some(proc) = self.process_mut(pid) {
            proc.signal.pending &= !(1u64 << (sig - 1));
        }
        if sig == SIGKILL {
            self.terminate_process(pid, sig);
            return SignalDelivery::Terminated;
        }
        let ignored = action.handler == SIG_IGN
            || (action.handler == crate::process::SIG_DFL && default_ignored(sig));
        if ignored {
            return SignalDelivery::Handled;
        }
        if action.handler == crate::process::SIG_DFL {
            if default_fatal(sig) {
                self.terminate_process(pid, sig);
                return SignalDelivery::Terminated;
            }
            return SignalDelivery::Handled;
        }

        // Interrupt a blocked syscall before saving the context.
        let was_blocked = self.process(pid).is_some_and(|p| p.blocked.is_some());
        if was_blocked {
            cpu.set_syscall_return(Errno::Intr.return_value());
            cpu.advance_pc_after_syscall();
        }
        if let Some(proc) = self.process_mut(pid) {
            if let Some(restore) = suspend_old_mask {
                proc.signal.blocked = restore;
            }
            proc.blocked = None;
            proc.retry_syscall = false;
        }

        let orig_sp = cpu.sp();
        let orig_pc = cpu.pc();
        let orig_x0 = cpu.reg(0);
        let orig_x1 = cpu.reg(1);
        let orig_x2 = cpu.reg(2);
        let orig_x30 = cpu.reg(30);
        let pstate = u64::from(cpu.nzcv());

        // Frame stack: altstack when requested and available, else current sp.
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
            self.terminate_process(pid, SIGSEGV);
            return SignalDelivery::Terminated;
        };

        let mut frame = vec![0u8; FRAME_SIZE];
        // siginfo_t: si_signo, si_errno, si_code
        frame[0..4].copy_from_slice(&i32::from(sig).to_le_bytes());
        // SI_USER = 0 (all signal sources are kernel/user generated here).
        frame[8..12].copy_from_slice(&0i32.to_le_bytes());
        let uc = SIGINFO_SIZE;
        // ucontext: uc_stack reflects current altstack state.
        frame[uc + 16..uc + 24].copy_from_slice(&alt_sp.to_le_bytes());
        frame[uc + 24..uc + 28].copy_from_slice(&alt_flags.to_le_bytes());
        frame[uc + 32..uc + 40].copy_from_slice(&alt_size.to_le_bytes());
        // uc_sigmask stores the mask before handler auto-blocking.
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
            self.terminate_process(pid, SIGSEGV);
            return SignalDelivery::Terminated;
        }

        // Update the process signal mask and disposition.
        if let Some(proc) = self.process_mut(pid) {
            let mut new_mask = old_blocked | action.mask;
            if action.flags & SA_NODEFER == 0 {
                new_mask |= 1u64 << (sig - 1);
            }
            proc.signal.blocked = new_mask & !UNBLOCKABLE_MASK;
            if action.flags & SA_RESETHAND != 0 {
                proc.signal.set_action(sig, SignalAction::default());
            }
        }

        // Enter the handler.
        cpu.set_reg(0, u64::from(sig));
        cpu.set_reg(1, frame_addr);
        cpu.set_reg(2, frame_addr + SIGINFO_SIZE as u64);
        cpu.set_reg(30, action.restorer);
        cpu.set_sp(frame_addr);
        cpu.set_pc(action.handler);
        SignalDelivery::Handled
    }

    /// Deliver a synchronous fault signal to a process. Returns true when the
    /// process got a handler frame; false when it was terminated/default-fatal
    /// (or no process).
    pub fn deliver_fault_signal(
        &mut self,
        pid: u64,
        sig: u8,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
    ) -> bool {
        let Some(proc) = self.process(pid) else {
            return false;
        };
        let action = proc.signal.action(sig);
        if action.handler > SIG_IGN && sig != SIGKILL && sig != SIGSTOP {
            if let Some(proc) = self.process_mut(pid) {
                proc.signal.queue(sig);
            }
            if self.deliver_pending_signal(pid, cpu, mem) == SignalDelivery::Handled {
                return true;
            }
        }
        // Default, ignored-synchronous, or un-deliverable (masked) faults are
        // forced fatal so a dropped task never leaves a live kernel process.
        self.terminate_process(pid, sig);
        false
    }

    /// True when process `pid` has a caught (handler) disposition for `sig`.
    #[must_use]
    pub fn has_signal_handler(&self, pid: u64, sig: u8) -> bool {
        self.process(pid)
            .map(|p| {
                if p.is_zombie() {
                    return false;
                }
                let act = p.signal.action(sig);
                act.handler > SIG_IGN && sig != SIGKILL && sig != SIGSTOP
            })
            .unwrap_or(false)
    }
}
