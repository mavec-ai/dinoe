//! Process lifecycle syscalls: `clone`, `execve`, `wait4`, `exit`, `pipe2`,
//! process groups and argument-vector parsing.

use dinoe_abi::AT_FDCWD;
use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
use dinoe_mem::GuestMemory;

use crate::pipe::Pipe;
use crate::process::{
    BlockReason, ExecRequest, ExitStatus, Process, ProcessStatus, WALL, WNOHANG, WNOTHREAD,
    WUNTRACED,
};
use crate::sys::read_path;
use crate::vfs::FileKind;
use crate::{FdEntry, Kernel, MAX_ARG_BYTES, MAX_ARG_STRINGS, MAX_OPEN_FDS, SyscallReply};

impl Kernel {
    pub(crate) fn sys_clone(
        &mut self,
        args: [u64; 6],
        mem: &GuestMemory,
        total_pages: usize,
    ) -> Result<SyscallReply, Errno> {
        let flags = args[0];
        let exit_signal = flags & 0xff;
        // Process fork only: low-byte exit signal; no thread/vfork flags.
        if flags & !0xff != 0 {
            return Err(Errno::NoSys);
        }
        if exit_signal > u64::from(crate::process::NSIG) {
            return Err(Errno::Inval);
        }
        // Only the process-fork shape is implemented (flags low byte only, no
        // child stack). x2..x4 carry parent_tidptr/tls/child_tidptr, which Linux
        // ignores unless the corresponding CLONE_* flags are set; since those
        // flags are rejected above, ignore the registers too.
        if args[1] != 0 {
            return Err(Errno::NoSys);
        }
        if self.process_count() >= self.limits.max_processes {
            return Err(Errno::Again);
        }
        let parent_pages = mem.page_count();
        if total_pages.saturating_add(parent_pages) > self.limits.max_guest_pages {
            return Err(Errno::NoMem);
        }
        let child_pid = self.alloc_pid()?;
        let mut fds = std::collections::BTreeMap::new();
        let entries: Vec<(u32, FdEntry)> = self
            .active
            .fds
            .iter()
            .map(|(fd, entry)| (*fd, entry.clone()))
            .collect();
        for (fd, entry) in entries {
            let cloned = self.clone_fd_entry(&entry);
            fds.insert(fd, cloned);
        }
        let child = Process {
            pid: child_pid,
            ppid: self.active.pid,
            pgid: self.active.pgid,
            sid: self.active.sid,
            exit_signal: exit_signal as u8,
            fds,
            cloexec: self.active.cloexec.clone(),
            cwd: self.active.cwd.clone(),
            umask: self.active.umask,
            heap_start: self.active.heap_start,
            heap_end: self.active.heap_end,
            heap_mapped_end: self.active.heap_mapped_end,
            signal: crate::process::SignalState {
                actions: self.active.signal.actions.clone(),
                pending: 0,
                blocked: self.active.signal.blocked,
                altstack_sp: self.active.signal.altstack_sp,
                altstack_flags: self.active.signal.altstack_flags,
                altstack_size: self.active.signal.altstack_size,
            },
            status: ProcessStatus::Running,
            blocked: None,
            retry_syscall: false,
            poll_timed_out: false,
        };
        self.suspended.insert(child_pid, child);
        Ok(SyscallReply::Fork(child_pid))
    }

    fn alloc_pid(&mut self) -> Result<u64, Errno> {
        loop {
            self.next_pid = self.next_pid.wrapping_add(1);
            if self.next_pid == 0 {
                continue;
            }
            if self.process(self.next_pid).is_none() {
                return Ok(self.next_pid);
            }
        }
    }

    pub(crate) fn sys_exit(&mut self, args: [u64; 6]) -> Result<SyscallReply, Errno> {
        let code = (args[0] as u32 & 0xff) as i32;
        self.finalize_process_exit(self.active.pid, ExitStatus::Exited(code));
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
        match self.fs.node_info(&path).map(|info| info.kind) {
            Some(FileKind::File) => {}
            Some(FileKind::Dir) => return Err(Errno::Acces),
            Some(FileKind::Symlink) => return Err(Errno::NoEnt),
            None => return Err(Errno::NoEnt),
        }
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
        let allowed = WNOHANG | WUNTRACED | WALL | WNOTHREAD;
        if options & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let parent = self.active.pid;
        let parent_pgid = self.active.pgid;
        let pids = self.pids();
        let mut zombie: Option<(u64, ExitStatus)> = None;
        let mut has_child = false;
        for pid in pids {
            if pid == parent {
                continue;
            }
            let Some(child) = self.process(pid) else {
                continue;
            };
            if child.ppid != parent {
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
                zombie = Some((pid, status));
                break;
            }
        }
        if let Some((pid, status)) = zombie {
            if status_ptr != 0 {
                mem.write(status_ptr, &status.wait_word().to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
            }
            if rusage_ptr != 0 {
                // Linux UAPI struct rusage on aarch64 is 144 bytes; musl's
                // wrapper passes the correct start pointer and adds reserved
                // space on its own side.
                mem.write(rusage_ptr, &[0u8; 144])
                    .map_err(|_| Errno::Fault)?;
            }
            self.suspended.remove(&pid);
            return Ok(SyscallReply::Value(pid));
        }
        if !has_child {
            return Err(Errno::Child);
        }
        if options & WNOHANG != 0 {
            return Ok(SyscallReply::Value(0));
        }
        self.active.blocked = Some(BlockReason::Wait4 { target, options });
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
        self.active.fds.insert(
            read_fd,
            FdEntry::PipeRead {
                id: pipe_id,
                nonblock,
            },
        );
        let write_fd = match self.alloc_fd_from_pipe() {
            Ok(fd) => fd,
            Err(err) => {
                self.active.fds.remove(&read_fd);
                self.active.cloexec.remove(&read_fd);
                self.pipes.remove(&pipe_id);
                return Err(err);
            }
        };
        self.active.fds.insert(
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
            self.active.fds.remove(&write_fd);
            self.active.cloexec.remove(&write_fd);
            self.active.fds.remove(&read_fd);
            self.active.cloexec.remove(&read_fd);
            self.pipes.remove(&pipe_id);
            return Err(Errno::Fault);
        }
        if flags & O_CLOEXEC != 0 {
            self.active.cloexec.insert(read_fd);
            self.active.cloexec.insert(write_fd);
        }
        Ok(SyscallReply::Value(0))
    }

    fn alloc_fd_from_pipe(&self) -> Result<u32, Errno> {
        if self.active.fds.len() >= MAX_OPEN_FDS {
            return Err(Errno::MFile);
        }
        let mut fd = 0u32;
        while self.active.fds.contains_key(&fd) {
            fd = fd.checked_add(1).ok_or(Errno::MFile)?;
            if fd as usize >= MAX_OPEN_FDS {
                return Err(Errno::MFile);
            }
        }
        Ok(fd)
    }

    pub(crate) fn sys_setpgid(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let raw_pgid = args[1] as u32 as i32;
        let pid = if raw_pid == 0 {
            self.active.pid
        } else if raw_pid < 0 {
            return Err(Errno::Srch);
        } else {
            raw_pid as u64
        };
        if raw_pgid < 0 {
            return Err(Errno::Inval);
        }
        let pgid = if raw_pgid == 0 { pid } else { raw_pgid as u64 };
        if pid == self.active.pid && pgid != self.active.pid && pgid != self.active.pgid {
            // M2a only permits creating/joining groups rooted at existing
            // processes; a new group id must be a process id in this sandbox
            // or the caller itself.
            if self.process(pgid).is_none() {
                return Err(Errno::Perm);
            }
        }
        let active_pid = self.active.pid;
        let Some(proc) = self.process_mut(pid) else {
            return Err(Errno::Srch);
        };
        if proc.ppid != active_pid && pid != active_pid {
            return Err(Errno::Srch);
        }
        proc.pgid = pgid;
        Ok(0)
    }

    pub(crate) fn sys_getpgid(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let pid = if raw_pid == 0 {
            self.active.pid
        } else if raw_pid < 0 {
            return Err(Errno::Srch);
        } else {
            raw_pid as u64
        };
        self.process(pid).map(|p| p.pgid).ok_or(Errno::Srch)
    }

    pub(crate) fn sys_setsid(&mut self) -> Result<u64, Errno> {
        let pid = self.active.pid;
        self.active.sid = pid;
        self.active.pgid = pid;
        Ok(pid)
    }

    pub(crate) fn sys_getsid(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let raw_pid = args[0] as u32 as i32;
        let pid = if raw_pid == 0 {
            self.active.pid
        } else if raw_pid < 0 {
            return Err(Errno::Srch);
        } else {
            raw_pid as u64
        };
        self.process(pid).map(|p| p.sid).ok_or(Errno::Srch)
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
