//! Dinoe's gVisor-style user-space Linux kernel core.
//!
//! The kernel owns every resource a guest can reach: guest-memory-facing
//! syscall arguments are validated against [`dinoe_mem::GuestMemory`], files
//! live in an in-memory [`vfs::MemFs`], per-process descriptor tables live in
//! [`process::Process`] state, pipes live in a bounded pipe table, and
//! time/entropy are part of the kernel state. It never performs a host syscall
//! on behalf of the guest. The only inputs from the host are the preloaded
//! files, stdin bytes, and configuration supplied by the embedder.

#![forbid(unsafe_code)]

pub mod pipe;
pub mod process;
pub mod sys;
mod sys_poll;
mod sys_process;
mod sys_signal;
pub mod vfs;

use std::collections::{BTreeMap, BTreeSet};

use dinoe_abi::errno::Errno;
use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_mem::GuestMemory;
use serde::{Deserialize, Serialize};

use crate::pipe::Pipe;
use crate::process::{NSIG, SIG_IGN};
use crate::vfs::MemFs;
pub use process::{
    BlockReason, ExecRequest, ExitStatus, Process, ProcessStatus, SignalAction, SignalDelivery,
    SignalState, SyscallOutcome,
};

/// Base of the deterministic anonymous-mmap arena.
pub const MMAP_BASE: u64 = 0x0000_0001_0000_0000;
/// End (exclusive) of the deterministic anonymous-mmap arena.
pub const MMAP_TOP: u64 = 0x0000_0002_0000_0000;
/// Maximum bytes transferred by a single read/write syscall.
pub const MAX_IO_CHUNK: usize = 1 << 20;
/// Maximum bytes returned by one `getrandom(2)` call.
pub const MAX_RANDOM_CHUNK: usize = 1 << 16;
/// Maximum number of open file descriptors per process.
pub const MAX_OPEN_FDS: usize = 1024;
/// Maximum number of descriptors watched by one `ppoll` call.
pub const MAX_POLL_FDS: usize = 1024;
/// Maximum number of iovecs accepted by `readv`/`writev`.
pub const MAX_IOVECS: usize = 1024;
/// Longest path accepted by `openat(2)` (including the terminating NUL).
pub const PATH_MAX: usize = 4096;
/// Maximum number of argv entries accepted by `execve`.
pub const MAX_ARG_STRINGS: usize = 4096;
/// Maximum combined bytes of argv/envp strings accepted by `execve`.
pub const MAX_ARG_BYTES: usize = 1 << 20;
/// Guest uid/gid reported by the credential syscalls.
pub const GUEST_UID: u64 = 1000;
/// Guest gid reported by the credential syscalls.
pub const GUEST_GID: u64 = 1000;
/// Default scheduling quantum in retired guest instructions per task.
pub const SCHED_QUANTUM: u32 = 1024;

/// Resource limits enforced by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Maximum total number of 4 KiB pages mapped across all address spaces.
    pub max_guest_pages: usize,
    /// Maximum combined stdout + stderr bytes retained by the sandbox.
    pub max_output_bytes: usize,
    /// Maximum total bytes stored in guest-created/grown files.
    pub max_fs_bytes: u64,
    /// Maximum size of any single guest file.
    pub max_file_bytes: u64,
    /// Maximum number of files and directories in the filesystem tree
    /// (the root is not counted).
    pub max_files: usize,
    /// Maximum number of guest processes (zombies included until reaped).
    pub max_processes: usize,
    /// Maximum number of live pipes.
    pub max_pipes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_guest_pages: 16_384,           // 64 MiB
            max_output_bytes: 4 * 1024 * 1024, // 4 MiB
            max_fs_bytes: 16 * 1024 * 1024,    // 16 MiB
            max_file_bytes: 8 * 1024 * 1024,   // 8 MiB
            max_files: 4096,
            max_processes: 64,
            max_pipes: 64,
        }
    }
}

/// Access mode of an open file description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    /// `O_RDONLY`
    ReadOnly,
    /// `O_WRONLY`
    WriteOnly,
    /// `O_RDWR`
    ReadWrite,
}

impl Access {
    /// True if reads are permitted.
    #[must_use]
    pub const fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }
    /// True if writes are permitted.
    #[must_use]
    pub const fn can_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }
}

/// An open regular-file description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFile {
    /// Normalized absolute path in the sandbox filesystem.
    pub path: String,
    /// Current file offset.
    pub offset: u64,
    /// Access mode.
    pub access: Access,
    /// Whether every write ignores `offset` and appends to EOF.
    pub append: bool,
}

/// An open directory description (used by `getdents64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDir {
    /// Canonical absolute path in the sandbox filesystem.
    pub path: String,
    /// Next entry index (`.` is 0, `..` is 1, then sorted children).
    pub pos: u64,
}

/// One entry in a per-process file descriptor table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FdEntry {
    /// Standard input (descriptor 0 by default).
    Stdin,
    /// Standard output (descriptor 1 by default).
    Stdout,
    /// Standard error (descriptor 2 by default).
    Stderr,
    /// Regular file.
    File(OpenFile),
    /// Open directory.
    Dir(OpenDir),
    /// Read end of a pipe.
    PipeRead {
        /// Pipe id in the kernel pipe table.
        id: u64,
        /// `O_NONBLOCK` state for this descriptor.
        nonblock: bool,
    },
    /// Write end of a pipe.
    PipeWrite {
        /// Pipe id in the kernel pipe table.
        id: u64,
        /// `O_NONBLOCK` state for this descriptor.
        nonblock: bool,
    },
}

/// Internal syscall reply used by the dispatch layer.
pub(crate) enum SyscallReply {
    /// Normal return value.
    Value(u64),
    /// Syscall blocked; PC retained, return register untouched.
    Blocked,
    /// Fork child created; parent returns child pid.
    Fork(u64),
    /// `execve` request for core image loader.
    Execve(ExecRequest),
    /// `rt_sigreturn` restored CPU state directly.
    Sigreturn,
    /// Process exited; core drops its task.
    Exited,
}

/// Complete, serializable state of a Dinoe user-space kernel.
///
/// Cloning this value clones the entire sandbox: address spaces are owned
/// separately by the core, while files, processes, pipes, stdout/stderr,
/// virtual clock, and RNG live here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    pub(crate) fs: MemFs,
    /// Kernel-side state of the currently scheduled task.
    pub(crate) active: Process,
    /// All other processes (runnable, blocked, or zombie), keyed by pid.
    pub(crate) suspended: BTreeMap<u64, Process>,
    pub(crate) pipes: BTreeMap<u64, Pipe>,
    pub(crate) next_pid: u64,
    pub(crate) next_pipe_id: u64,
    pub(crate) stdin: Vec<u8>,
    pub(crate) stdin_offset: u64,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) rng: u64,
    pub(crate) clock_ns: u64,
    pub(crate) exit_code: Option<i32>,
    pub(crate) unsupported: BTreeSet<u64>,
    pub(crate) limits: Limits,
}

impl Kernel {
    /// Create a fresh single-process kernel (pid 1) whose program break starts
    /// at `heap_start` (page aligned).
    #[must_use]
    pub fn new(fs: MemFs, stdin: Vec<u8>, heap_start: u64, limits: Limits, seed: u64) -> Self {
        Self {
            fs,
            active: Process::new(1, 0, heap_start),
            suspended: BTreeMap::new(),
            pipes: BTreeMap::new(),
            next_pid: 1,
            next_pipe_id: 1,
            stdin,
            stdin_offset: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            rng: seed,
            clock_ns: 0,
            exit_code: None,
            unsupported: BTreeSet::new(),
            limits,
        }
    }

    /// The initial process's exit status, once pid 1 has exited.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Bytes written to standard output so far.
    #[must_use]
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    /// Bytes written to standard error so far.
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Syscall numbers the guest attempted that are outside the implemented surface,
    /// in ascending order and without duplicates.
    #[must_use]
    pub fn unsupported_syscalls(&self) -> Vec<u64> {
        self.unsupported.iter().copied().collect()
    }

    /// Active resource limits.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Read-only view of the sandbox filesystem.
    #[must_use]
    pub fn fs(&self) -> &MemFs {
        &self.fs
    }

    /// Read-only view of the live pipe table (used by snapshot validation).
    #[must_use]
    pub fn pipes(&self) -> &BTreeMap<u64, Pipe> {
        &self.pipes
    }

    /// Read-only view of a process, if it exists (live or zombie).
    #[must_use]
    pub fn process(&self, pid: u64) -> Option<&Process> {
        if self.active.pid == pid {
            Some(&self.active)
        } else {
            self.suspended.get(&pid)
        }
    }

    pub(crate) fn process_mut(&mut self, pid: u64) -> Option<&mut Process> {
        if self.active.pid == pid {
            Some(&mut self.active)
        } else {
            self.suspended.get_mut(&pid)
        }
    }

    /// Total process count including active and zombies.
    #[must_use]
    pub fn process_count(&self) -> usize {
        self.suspended.len() + 1
    }

    /// Make `pid` the active process, swapping the previous active process into
    /// the suspended table. Returns `ESRCH` if `pid` does not exist.
    pub fn switch_process(&mut self, pid: u64) -> Result<(), Errno> {
        if self.active.pid == pid {
            return Ok(());
        }
        let Some(next) = self.suspended.remove(&pid) else {
            return Err(Errno::Srch);
        };
        let old = std::mem::replace(&mut self.active, next);
        self.suspended.insert(old.pid, old);
        Ok(())
    }

    /// All pids in deterministic ascending order (active + suspended).
    pub fn pids(&self) -> Vec<u64> {
        let mut pids: Vec<u64> = self.suspended.keys().copied().collect();
        pids.push(self.active.pid);
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Remaining unconsumed stdin bytes.
    #[must_use]
    pub fn stdin_remaining(&self) -> &[u8] {
        let start = self.stdin_offset.min(self.stdin.len() as u64) as usize;
        &self.stdin[start..]
    }

    /// Replace stdin with a fresh buffer and rewind the read position.
    pub fn replace_stdin(&mut self, stdin: Vec<u8>) {
        self.stdin = stdin;
        self.stdin_offset = 0;
    }

    /// Current deterministic RNG stream state.
    #[must_use]
    pub fn random_state(&self) -> u64 {
        self.rng
    }

    /// Restore a previously captured RNG stream state. Used by transactional
    /// operations (failed `execve`) so they leave no observable side effects.
    pub fn restore_random_state(&mut self, state: u64) {
        self.rng = state;
    }

    /// Next deterministic 16 bytes derived from the sandbox RNG stream.
    pub fn next_random_16(&mut self) -> [u8; 16] {
        let mut state = self.rng;
        let mut out = [0u8; 16];
        for chunk in out.chunks_mut(8) {
            let word = splitmix_next(&mut state).to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        self.rng = state;
        out
    }

    /// Release a descriptor reference previously held by a process (closes
    /// pipe ends and removes empty pipes).
    pub(crate) fn release_fd_entry(&mut self, entry: &FdEntry) {
        match entry {
            FdEntry::PipeRead { id, .. } => {
                let mut remove = false;
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.readers = pipe.readers.saturating_sub(1);
                    remove = pipe.readers == 0 && pipe.writers == 0;
                }
                if remove {
                    self.pipes.remove(id);
                }
            }
            FdEntry::PipeWrite { id, .. } => {
                let mut remove = false;
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.writers = pipe.writers.saturating_sub(1);
                    remove = pipe.readers == 0 && pipe.writers == 0;
                }
                if remove {
                    self.pipes.remove(id);
                }
            }
            FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::File(_)
            | FdEntry::Dir(_) => {}
        }
    }

    /// Duplicate a descriptor entry, incrementing pipe reference counts.
    pub(crate) fn clone_fd_entry(&mut self, entry: &FdEntry) -> FdEntry {
        match entry {
            FdEntry::PipeRead { id, nonblock } => {
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.readers = pipe.readers.saturating_add(1);
                }
                FdEntry::PipeRead {
                    id: *id,
                    nonblock: *nonblock,
                }
            }
            FdEntry::PipeWrite { id, nonblock } => {
                if let Some(pipe) = self.pipes.get_mut(id) {
                    pipe.writers = pipe.writers.saturating_add(1);
                }
                FdEntry::PipeWrite {
                    id: *id,
                    nonblock: *nonblock,
                }
            }
            other => other.clone(),
        }
    }

    /// Remove `fd` from the active process, release pipe references, and
    /// return the removed entry.
    pub(crate) fn remove_active_fd(&mut self, fd: u32) -> Option<FdEntry> {
        self.active.cloexec.remove(&fd);
        let removed = self.active.fds.remove(&fd)?;
        self.release_fd_entry(&removed);
        Some(removed)
    }

    /// Refresh blocked-syscall wakeups and clear default-ignored pending
    /// signals. A blocked process with a deliverable signal is left blocked so
    /// signal delivery can interrupt the syscall with `EINTR`.
    pub fn poll_wakeups(&mut self) {
        let pids = self.pids();
        for pid in pids {
            let (is_zombie, blocked) = match self.process_mut(pid) {
                Some(proc) => {
                    proc.signal.clear_ignored_pending();
                    (proc.is_zombie(), proc.blocked.clone())
                }
                None => continue,
            };
            if is_zombie {
                continue;
            }
            let Some(blocked) = blocked else {
                continue;
            };
            if self
                .process(pid)
                .is_some_and(|proc| proc.signal.deliverable_mask() != 0)
            {
                continue;
            }
            let mut timed_out = false;
            let wake = match &blocked {
                BlockReason::Wait4 { target, .. } => self.has_matching_zombie(pid, *target),
                BlockReason::PipeRead { pipe } => self.pipe_read_ready(*pipe),
                BlockReason::PipeWrite { pipe, needed } => self.pipe_write_ready(*pipe, *needed),
                BlockReason::Poll {
                    watches, deadline, ..
                } => {
                    if deadline.is_some_and(|d| self.clock_ns >= d) {
                        timed_out = true;
                        false
                    } else {
                        self.poll_ready_for(pid, watches)
                    }
                }
                BlockReason::SignalSuspend { .. } => false,
            };
            if wake || timed_out {
                let restore_mask = match &blocked {
                    BlockReason::Poll {
                        old_mask: Some(old),
                        ..
                    } => Some(*old),
                    _ => None,
                };
                if let Some(proc) = self.process_mut(pid) {
                    proc.blocked = None;
                    if let Some(mask) = restore_mask {
                        proc.signal.blocked = mask;
                    }
                    if timed_out {
                        proc.poll_timed_out = true;
                    }
                }
            }
        }
    }

    /// True if a matching zombie child exists for a `wait4` selector.
    pub(crate) fn has_matching_zombie(&self, parent: u64, target: i64) -> bool {
        let parent_pgid = self.process(parent).map_or(parent, |p| p.pgid);
        let mut check = |child: &Process| -> bool {
            if child.ppid != parent || !child.is_zombie() {
                return false;
            }
            match target {
                -1 => true,
                0 => child.pgid == parent_pgid,
                t if t > 0 => child.pid == t as u64,
                t => child.pgid == t.unsigned_abs(),
            }
        };
        if check(&self.active) {
            return true;
        }
        self.suspended.values().any(&mut check)
    }

    fn pipe_read_ready(&self, pipe_id: u64) -> bool {
        match self.pipes.get(&pipe_id) {
            None => true,
            Some(pipe) => !pipe.buffer.is_empty() || pipe.writers == 0,
        }
    }

    fn pipe_write_ready(&self, pipe_id: u64, needed: usize) -> bool {
        match self.pipes.get(&pipe_id) {
            None => true,
            Some(pipe) => pipe.readers == 0 || pipe.free() >= needed,
        }
    }

    /// True when process `pid` has a deliverable pending signal.
    #[must_use]
    pub fn has_deliverable_signal(&self, pid: u64) -> bool {
        self.process(pid)
            .map(|proc| !proc.is_zombie() && proc.signal.deliverable_mask() != 0)
            .unwrap_or(false)
    }

    /// Consume the "retry blocked syscall" flag for `pid`.
    pub fn take_syscall_retry(&mut self, pid: u64) -> bool {
        let Some(proc) = self.process_mut(pid) else {
            return false;
        };
        let retry = proc.retry_syscall;
        proc.retry_syscall = false;
        retry
    }

    /// Queue a signal on an existing process. Returns `ESRCH` when missing.
    pub fn raise_signal(&mut self, pid: u64, sig: u8) -> Result<(), Errno> {
        let proc = self.process_mut(pid).ok_or(Errno::Srch)?;
        if proc.is_zombie() {
            return Err(Errno::Srch);
        }
        if sig == 0 {
            return Ok(());
        }
        if sig > NSIG {
            return Err(Errno::Inval);
        }
        proc.signal.queue(sig);
        Ok(())
    }

    /// Finalize process exit: mark zombie, release fds, reparent children,
    /// notify the parent and record pid 1's exit code.
    pub(crate) fn finalize_process_exit(&mut self, pid: u64, status: ExitStatus) -> bool {
        if self.process(pid).is_none_or(|p| p.is_zombie()) {
            return false;
        }
        let (exit_signal, parent, entries) = {
            let Some(proc) = self.process_mut(pid) else {
                return false;
            };
            proc.status = ProcessStatus::Zombie { status };
            proc.blocked = None;
            proc.retry_syscall = false;
            proc.signal.pending = 0;
            let entries: Vec<FdEntry> = proc.fds.values().cloned().collect();
            proc.fds.clear();
            proc.cloexec.clear();
            (proc.exit_signal, proc.ppid, entries)
        };
        for entry in &entries {
            self.release_fd_entry(entry);
        }
        // Reparent orphaned children to init.
        let new_parent = if pid == 1 { 0 } else { 1 };
        for p in self.suspended.values_mut() {
            if p.ppid == pid && p.pid != pid {
                p.ppid = new_parent;
            }
        }
        if self.active.ppid == pid && self.active.pid != pid {
            self.active.ppid = new_parent;
        }
        if pid == 1 {
            self.exit_code = Some(status.shell_code());
        } else if exit_signal != 0 {
            if let Some(parent_proc) = self.process_mut(parent) {
                if !parent_proc.is_zombie() {
                    parent_proc.signal.queue(exit_signal);
                }
            }
        }
        true
    }

    /// Terminate a process by an uncaught/default-fatal signal.
    pub fn terminate_process(&mut self, pid: u64, sig: u8) -> bool {
        self.finalize_process_exit(pid, ExitStatus::Signaled(sig))
    }

    /// Complete a successful `execve` on the active process.
    pub fn on_exec_success(&mut self, pid: u64, heap_start: u64) -> Result<(), Errno> {
        if self.active.pid != pid {
            return Err(Errno::Srch);
        }
        let mut closed = Vec::new();
        for fd in std::mem::take(&mut self.active.cloexec) {
            if let Some(entry) = self.active.fds.remove(&fd) {
                closed.push(entry);
            }
        }
        self.active
            .signal
            .actions
            .retain(|_, act| act.handler == SIG_IGN);
        self.active.signal.altstack_sp = 0;
        self.active.signal.altstack_flags = 2;
        self.active.signal.altstack_size = 0;
        self.active.signal.clear_ignored_pending();
        self.active.heap_start = heap_start;
        self.active.heap_end = heap_start;
        self.active.heap_mapped_end = heap_start;
        self.active.blocked = None;
        self.active.retry_syscall = false;
        self.active.poll_timed_out = false;
        for entry in &closed {
            self.release_fd_entry(entry);
        }
        Ok(())
    }

    /// Report a failed `execve`: return `-errno` and advance past `svc`.
    pub fn execve_failed(&mut self, pid: u64, cpu: &mut CpuState, errno: Errno) {
        let _ = pid;
        cpu.set_syscall_return(errno.return_value());
        cpu.advance_pc_after_syscall();
    }

    /// Service the syscall currently held in `cpu` for process `pid`.
    /// `total_address_space_pages` is the sum of mapped pages across all live
    /// tasks (used to enforce the global page budget on `fork`).
    pub fn service_syscall(
        &mut self,
        pid: u64,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        total_address_space_pages: usize,
    ) -> SyscallOutcome {
        if self.switch_process(pid).is_err() {
            let _ = self.finish_reply(cpu, Err(Errno::Srch));
            return SyscallOutcome::Completed;
        }
        self.active.retry_syscall = false;
        let number = cpu.syscall_number();
        let args = cpu.syscall_args();
        let Some(sysno) = Sysno::from_u64(number) else {
            self.unsupported.insert(number);
            return self.finish_reply(cpu, Err(Errno::NoSys));
        };
        // A retried syscall may have been woken by poll_wakeups; clear the
        // marker and let the handler re-set it if still blocked.
        self.active.blocked = None;
        let reply = self.dispatch(sysno, args, cpu, mem, total_address_space_pages);
        match reply {
            Err(errno) => {
                if errno == Errno::NoSys {
                    self.unsupported.insert(number);
                }
                self.finish_reply(cpu, Err(errno))
            }
            Ok(SyscallReply::Value(value)) => self.finish_reply(cpu, Ok(value)),
            Ok(SyscallReply::Blocked) => {
                self.active.retry_syscall = true;
                SyscallOutcome::Blocked
            }
            Ok(SyscallReply::Fork(child_pid)) => {
                cpu.set_syscall_return(child_pid as i64);
                cpu.advance_pc_after_syscall();
                SyscallOutcome::Fork { child_pid }
            }
            Ok(SyscallReply::Execve(req)) => SyscallOutcome::Execve(req),
            Ok(SyscallReply::Sigreturn) => SyscallOutcome::Sigreturn,
            Ok(SyscallReply::Exited) => {
                cpu.set_syscall_return(0);
                cpu.advance_pc_after_syscall();
                SyscallOutcome::Exited
            }
        }
    }

    fn finish_reply(&mut self, cpu: &mut CpuState, result: Result<u64, Errno>) -> SyscallOutcome {
        let ret = match result {
            Ok(value) => value as i64,
            Err(errno) => errno.return_value(),
        };
        cpu.set_syscall_return(ret);
        cpu.advance_pc_after_syscall();
        SyscallOutcome::Completed
    }

    /// Legacy single-process syscall entry retained for kernel contract tests.
    /// Services the active process (pid 1 by default) and advances PC.
    pub fn handle_syscall(&mut self, cpu: &mut CpuState, mem: &mut GuestMemory) {
        let pid = self.active.pid;
        let pages = mem.page_count();
        let _ = self.service_syscall(pid, cpu, mem, pages);
    }
}

/// SplitMix64 step used for deterministic, sandbox-local guest entropy.
pub(crate) fn splitmix_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
