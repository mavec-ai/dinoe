//! Process/thread lifecycle syscalls: `clone`, `execve`, `wait4`, `exit`,
//! `exit_group`, `pipe2`, process groups and argument-vector parsing.

use dinoe_abi::AT_FDCWD;
use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
use dinoe_mem::GuestMemory;

use crate::pipe::Pipe;
use crate::process::{
    BlockReason, CloneOutcome, ExecRequest, ExitStatus, Process, ProcessStatus, Thread, WALL,
    WCONTINUED, WNOHANG, WNOTHREAD, WUNTRACED,
};
use crate::procfs::is_proc_path;
use crate::sys::read_path;
use crate::vfs::FileKind;
use crate::{FdEntry, Kernel, MAX_ARG_BYTES, MAX_ARG_STRINGS, MAX_OPEN_FDS, SyscallReply};

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SYSVSEM: u64 = 0x0004_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
const CLONE_DETACHED: u64 = 0x0040_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
const CLONE_SUPPORTED: u64 = 0xff
    | CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED
    | CLONE_CHILD_SETTID;

impl Kernel {
    pub(crate) fn sys_clone(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        total_pages: usize,
    ) -> Result<SyscallReply, Errno> {
        let flags = args[0];
        let exit_signal = (flags & 0xff) as u8;
        if flags & !CLONE_SUPPORTED != 0 {
            return Err(Errno::NoSys);
        }
        if exit_signal > crate::process::NSIG {
            return Err(Errno::Inval);
        }
        let has_vm = flags & CLONE_VM != 0;
        let has_fs = flags & CLONE_FS != 0;
        let has_files = flags & CLONE_FILES != 0;
        let has_sighand = flags & CLONE_SIGHAND != 0;
        let has_thread = flags & CLONE_THREAD != 0;
        if has_sighand && !has_vm {
            return Err(Errno::Inval);
        }
        if has_thread && !has_sighand {
            return Err(Errno::Inval);
        }
        if has_thread {
            // Threads in M2b1 share the process fd table and fs context.
            // Combinations that would require separate per-thread tables are
            // explicitly unimplemented and recorded as ENOSYS.
            if !has_vm || !has_files || !has_fs {
                return Err(Errno::NoSys);
            }
        } else if flags & (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM) != 0 {
            return Err(Errno::NoSys);
        }
        let stack = args[1];
        if stack != 0 && !stack.is_multiple_of(16) {
            return Err(Errno::Inval);
        }
        let parent_tidptr = args[2];
        let tls = args[3];
        let child_tidptr = args[4];
        let parent_settid = flags & CLONE_PARENT_SETTID != 0;
        let child_settid = flags & CLONE_CHILD_SETTID != 0;
        let child_cleartid = flags & CLONE_CHILD_CLEARTID != 0;
        let set_tls = flags & CLONE_SETTLS != 0;

        if self.thread_count() >= self.limits.max_threads {
            return Err(Errno::Again);
        }
        if !has_thread && self.process_count() >= self.limits.max_processes {
            return Err(Errno::Again);
        }
        if !has_vm {
            let parent_pages = mem.page_count();
            if total_pages.saturating_add(parent_pages) > self.limits.max_guest_pages {
                return Err(Errno::NoMem);
            }
        }
        if parent_settid && mem.check_write(parent_tidptr, 4).is_err() {
            return Err(Errno::Fault);
        }
        if child_settid && mem.check_write(child_tidptr, 4).is_err() {
            return Err(Errno::Fault);
        }

        let saved_next_tid = self.next_tid;
        let child_tid = self.alloc_tid();
        if parent_settid && mem.write_u32(parent_tidptr, child_tid as u32).is_err() {
            self.next_tid = saved_next_tid;
            return Err(Errno::Fault);
        }
        let parent_tgid = self.active_tgid();
        let parent = self
            .processes
            .get(&parent_tgid)
            .cloned()
            .ok_or(Errno::Srch)?;
        let parent_thread = self.active_thread().clone();
        let mut outcome_tgid = parent_tgid;
        let mut shared_vm = has_vm;
        if has_thread {
            let mut child_thread = Thread::new_with_credentials(
                child_tid,
                parent_tgid,
                parent_thread.credentials.clone(),
            );
            child_thread.signal.blocked = parent_thread.signal.blocked;
            // Linux clears the alternate signal stack for CLONE_VM without
            // CLONE_VFORK (and CLONE_VFORK is unsupported here).
            child_thread.clear_child_tid = if child_cleartid { child_tidptr } else { 0 };
            self.threads.insert(child_tid, child_thread);
        } else {
            let tgid = child_tid;
            outcome_tgid = tgid;
            shared_vm = false;
            let mut fds = std::collections::BTreeMap::new();
            let entries: Vec<(u32, FdEntry)> = parent
                .fds
                .iter()
                .map(|(fd, entry)| (*fd, entry.clone()))
                .collect();
            for (fd, entry) in entries {
                let cloned = self.clone_fd_entry(&entry);
                fds.insert(fd, cloned);
            }
            let child_process = Process {
                pid: tgid,
                ppid: parent_tgid,
                pgid: parent.pgid,
                sid: parent.sid,
                ctty: parent.ctty,
                exit_signal,
                fds,
                cloexec: parent.cloexec.clone(),
                cwd: parent.cwd.clone(),
                umask: parent.umask,
                heap_start: parent.heap_start,
                heap_end: parent.heap_end,
                heap_mapped_end: parent.heap_mapped_end,
                actions: parent.actions.clone(),
                shared_pending: 0,
                shared_signal_info: std::collections::BTreeMap::new(),
                posix_timers: std::collections::BTreeMap::new(),
                next_posix_timer_id: 0,
                itimer_real: crate::timer::IntervalTimer::default(),
                itimer_virtual: crate::timer::IntervalTimer::default(),
                itimer_prof: crate::timer::IntervalTimer::default(),
                cpu_time_ns: 0,
                has_active_cpu_timers: false,
                exe_path: parent.exe_path.clone(),
                comm: parent.comm.clone(),
                cmdline: parent.cmdline.clone(),
                environ: parent.environ.clone(),
                start_time_ns: self.clock_ns,
                vm_regions: parent.vm_regions.clone(),
                status: ProcessStatus::Running,
                leader_exit_status: None,
                exit_credentials: None,
            };
            self.processes.insert(tgid, child_process);
            let mut child_thread =
                Thread::new_with_credentials(child_tid, tgid, parent_thread.credentials.clone());
            child_thread.signal.blocked = parent_thread.signal.blocked;
            child_thread.signal.altstack_sp = parent_thread.signal.altstack_sp;
            child_thread.signal.altstack_flags = parent_thread.signal.altstack_flags;
            child_thread.signal.altstack_size = parent_thread.signal.altstack_size;
            child_thread.clear_child_tid = if child_cleartid { child_tidptr } else { 0 };
            self.threads.insert(child_tid, child_thread);
        }
        Ok(SyscallReply::Clone(CloneOutcome {
            child_tid,
            tgid: outcome_tgid,
            shared_vm,
            child_stack: (stack != 0).then_some(stack),
            child_tls: set_tls.then_some(tls),
            child_set_tid: child_settid.then_some(child_tidptr),
        }))
    }

    pub(crate) fn sys_exit(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        group: bool,
    ) -> Result<SyscallReply, Errno> {
        let code = (args[0] as u32 & 0xff) as i32;
        let status = ExitStatus::Exited(code);
        let tid = self.active_tid;
        let tgid = self.active_tgid();
        if group {
            self.finalize_group_exit(tgid, status, Some(mem));
        } else {
            self.finalize_thread_exit(tid, status, mem);
        }
        Ok(SyscallReply::Exited)
    }

    pub(crate) fn sys_execve(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let raw_path = read_path(mem, args[0])?;
        if raw_path.is_empty() {
            return Err(Errno::NoEnt);
        }
        let path = self.resolve_at(AT_FDCWD as i32, &raw_path, true)?;
        if is_proc_path(&path) {
            return Err(Errno::Acces);
        }
        let info = match self.fs.node_info(&path) {
            Some(info) => info,
            None => return Err(Errno::NoEnt),
        };
        match info.kind {
            FileKind::File => {}
            FileKind::Dir | FileKind::CharDevice | FileKind::Socket => {
                return Err(Errno::Acces);
            }
            FileKind::Symlink => return Err(Errno::NoEnt),
        }
        self.require_access_info(&info, crate::credentials::MAY_EXEC)?;
        let argv = read_string_array(mem, args[1])?;
        let envp = read_string_array(mem, args[2])?;
        let total: usize = argv.iter().chain(envp.iter()).map(Vec::len).sum();
        if total > MAX_ARG_BYTES {
            return Err(Errno::Big);
        }
        Ok(SyscallReply::Execve(ExecRequest { path, argv, envp }))
    }

    pub(crate) fn sys_wait4(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let target = i64::from(args[0] as u32 as i32);
        let status_ptr = args[1];
        let options = args[2];
        let rusage_ptr = args[3];
        let allowed = WNOHANG | WUNTRACED | WCONTINUED | WALL | WNOTHREAD;
        if options & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let parent = self.active_tgid();
        let parent_pgid = self.active_process().pgid;
        let mut zombie: Option<(u64, ExitStatus)> = None;
        let mut has_child = false;
        for child in self.processes.values() {
            if child.pid == parent || child.ppid != parent {
                continue;
            }
            let matches = match target {
                -1 => true,
                0 => child.pgid == parent_pgid,
                t if t > 0 => child.pid == t as u64,
                t => child.pgid == t.unsigned_abs(),
            };
            if !matches {
                continue;
            }
            has_child = true;
            if let ProcessStatus::Zombie { status } = child.status {
                zombie = Some((child.pid, status));
                break;
            }
        }
        if let Some((pid, status)) = zombie {
            if status_ptr != 0 {
                mem.write(status_ptr, &status.wait_word().to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
            }
            if rusage_ptr != 0 {
                // Linux UAPI struct rusage on aarch64 is 144 bytes.
                mem.write(rusage_ptr, &[0u8; 144])
                    .map_err(|_| Errno::Fault)?;
            }
            self.processes.remove(&pid);
            return Ok(SyscallReply::Value(pid));
        }
        if !has_child {
            return Err(Errno::Child);
        }
        if options & WNOHANG != 0 {
            return Ok(SyscallReply::Value(0));
        }
        self.set_blocked_reason(BlockReason::Wait4 { target, options });
        Ok(SyscallReply::Blocked)
    }

    pub(crate) fn sys_pipe2(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<SyscallReply, Errno> {
        let flags = args[1] as u32;
        if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
            return Err(Errno::Inval);
        }
        if self.pipes.len() >= self.limits.max_pipes {
            return Err(Errno::NFile);
        }
        let pipe_id = loop {
            let id = self.next_pipe_id;
            self.next_pipe_id = self.next_pipe_id.wrapping_add(1).max(1);
            if !self.pipes.contains_key(&id) {
                break id;
            }
        };
        self.pipes.insert(pipe_id, Pipe::new());
        let nonblock = flags & O_NONBLOCK != 0;
        let read_fd = match self.alloc_fd_from_pipe() {
            Ok(fd) => fd,
            Err(err) => {
                self.pipes.remove(&pipe_id);
                return Err(err);
            }
        };
        self.active_process_mut().fds.insert(
            read_fd,
            FdEntry::PipeRead {
                id: pipe_id,
                nonblock,
            },
        );
        let write_fd = match self.alloc_fd_from_pipe() {
            Ok(fd) => fd,
            Err(err) => {
                let proc = self.active_process_mut();
                proc.fds.remove(&read_fd);
                proc.cloexec.remove(&read_fd);
                self.pipes.remove(&pipe_id);
                return Err(err);
            }
        };
        self.active_process_mut().fds.insert(
            write_fd,
            FdEntry::PipeWrite {
                id: pipe_id,
                nonblock,
            },
        );
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&read_fd.to_le_bytes());
        out[4..8].copy_from_slice(&write_fd.to_le_bytes());
        if mem.write(args[0], &out).is_err() {
            let proc = self.active_process_mut();
            proc.fds.remove(&write_fd);
            proc.cloexec.remove(&write_fd);
            proc.fds.remove(&read_fd);
            proc.cloexec.remove(&read_fd);
            self.pipes.remove(&pipe_id);
            return Err(Errno::Fault);
        }
        if flags & O_CLOEXEC != 0 {
            let proc = self.active_process_mut();
            proc.cloexec.insert(read_fd);
            proc.cloexec.insert(write_fd);
        }
        Ok(SyscallReply::Value(0))
    }

    fn alloc_fd_from_pipe(&self) -> Result<u32, Errno> {
        let fds = &self
            .processes
            .get(&self.active_tid_tgid())
            .ok_or(Errno::Srch)?
            .fds;
        if fds.len() >= MAX_OPEN_FDS {
            return Err(Errno::MFile);
        }
        let mut fd = 0u32;
        while fds.contains_key(&fd) {
            fd = fd.checked_add(1).ok_or(Errno::MFile)?;
            if fd as usize >= MAX_OPEN_FDS {
                return Err(Errno::MFile);
            }
        }
        Ok(fd)
    }

    fn active_tid_tgid(&self) -> u64 {
        self.threads.get(&self.active_tid).map_or(0, |t| t.tgid)
    }

    pub(crate) fn sys_setpgid(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let raw_pgid = args[1] as u32 as i32;
        let caller = self.active_tgid();
        let pid = if raw_pid == 0 {
            caller
        } else if raw_pid < 0 {
            return Err(Errno::Srch);
        } else {
            self.process_id_for(raw_pid as u64).ok_or(Errno::Srch)?
        };
        if raw_pgid < 0 {
            return Err(Errno::Inval);
        }
        let pgid = if raw_pgid == 0 { pid } else { raw_pgid as u64 };
        let target = self.process(pid).ok_or(Errno::Srch)?;
        if pid != caller && target.ppid != caller {
            return Err(Errno::Srch);
        }
        if pgid != pid
            && pgid != target.pgid
            && self.process(pgid).is_none()
            && !self.processes.values().any(|p| p.pgid == pgid)
        {
            return Err(Errno::Perm);
        }
        if let Some(process) = self.process_mut(pid) {
            process.pgid = pgid;
        }
        self.prune_pty_sessions();
        Ok(0)
    }

    pub(crate) fn sys_getpgid(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let pid = if raw_pid == 0 {
            self.active_tgid()
        } else if raw_pid < 0 {
            return Err(Errno::Srch);
        } else {
            self.process_id_for(raw_pid as u64).ok_or(Errno::Srch)?
        };
        self.process(pid).map(|p| p.pgid).ok_or(Errno::Srch)
    }

    pub(crate) fn sys_setsid(&mut self) -> Result<u64, Errno> {
        let pid = self.active_tgid();
        if let Some(process) = self.process_mut(pid) {
            process.sid = pid;
            process.pgid = pid;
            process.ctty = None;
        }
        self.prune_pty_sessions();
        Ok(pid)
    }

    pub(crate) fn sys_getsid(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let pid = if raw_pid == 0 {
            self.active_tgid()
        } else if raw_pid < 0 {
            return Err(Errno::Srch);
        } else {
            self.process_id_for(raw_pid as u64).ok_or(Errno::Srch)?
        };
        self.process(pid).map(|p| p.sid).ok_or(Errno::Srch)
    }

    /// Resolve a PID argument to a process group id: accepts either a
    /// process id (TGID) or a live thread id.
    pub(crate) fn process_id_for(&self, id: u64) -> Option<u64> {
        if self.processes.contains_key(&id) {
            Some(id)
        } else {
            self.threads.get(&id).map(|thread| thread.tgid)
        }
    }
}

fn read_string_array(mem: &GuestMemory, ptr: u64) -> Result<Vec<Vec<u8>>, Errno> {
    if ptr == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for index in 0..MAX_ARG_STRINGS {
        let slot = ptr
            .checked_add((index as u64).saturating_mul(8))
            .ok_or(Errno::Fault)?;
        let str_ptr = mem.read_u64(slot).map_err(|_| Errno::Fault)?;
        if str_ptr == 0 {
            return Ok(out);
        }
        let remaining = MAX_ARG_BYTES.saturating_sub(total);
        if remaining == 0 {
            return Err(Errno::Big);
        }
        let bytes = mem.read_cstr(str_ptr, remaining).map_err(|err| match err {
            dinoe_mem::MemError::StringTooLong => Errno::Big,
            _ => Errno::Fault,
        })?;
        total = total.saturating_add(bytes.len() + 1);
        if total > MAX_ARG_BYTES {
            return Err(Errno::Big);
        }
        out.push(bytes);
    }
    Err(Errno::Big)
}
