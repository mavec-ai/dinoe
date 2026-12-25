//! Syscall dispatch and handlers for Dinoe's Linux ABI.
//!
//! Every handler returns `Ok(value)` for a successful syscall or `Err(errno)`
//! for a Linux error. Guest pointers are never dereferenced directly; all
//! access goes through `GuestMemory`'s checked methods. Host-side allocations
//! in these handlers are bounded by `MAX_IO_CHUNK`, the configured limits, and
//! the maximum iovec count.

use std::collections::VecDeque;

use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECT, O_DIRECTORY, O_DSYNC, O_EXCL, O_LARGEFILE,
    O_NOCTTY, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, O_SYNC, O_TRUNC, O_WRONLY,
};
use dinoe_abi::flock::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN};
use dinoe_abi::mman::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE, MAP_SHARED, MAP_SHARED_VALIDATE,
    MS_ASYNC, MS_INVALIDATE, MS_SYNC,
};
use dinoe_abi::statfs::{STATFS_BSIZE, STATFS_NAMELEN, STATFS_SIZE, TMPFS_MAGIC};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::termios::{
    FIONREAD, TCGETS, TCSETS, TCSETSF, TCSETSW, TERMIOS_SIZE, TIOCGPGRP, TIOCGPTN, TIOCGSID,
    TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY, TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ, WINSIZE_SIZE,
};
use dinoe_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME,
    CLOCK_THREAD_CPUTIME_ID, NANOS_PER_SEC, REALTIME_EPOCH_NS,
};
use dinoe_abi::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, PAGE_SIZE_U64,
    UTIME_NOW, UTIME_OMIT, UTSNAME_LEN,
};
use dinoe_cpu::CpuState;
use dinoe_mem::{GuestMemory, MemError, Prot, SharedBacking};

use crate::VmRegion;
use crate::credentials::{
    MAX_SUPPLEMENTARY_GROUPS, MAY_EXEC, MAY_READ, MAY_WRITE, S_ISGID, S_ISUID, S_ISVTX, S_IXGRP,
    may_access,
};
use crate::process::{BlockReason, SIGPIPE, vm_insert_region, vm_protect_range, vm_remove_range};
use crate::procfs::{PidFileKind, ProcFollow, ProcTarget, is_proc_path};
use crate::pty::{PtyReadPlan, PtySide, Termios, Winsize, is_devpts_path, pts_device_minor};
use crate::timer::TimerFd;
use crate::vfs::{CharDeviceKind, FileKind, FsError, MODE_MASK, NodeInfo, NodeMeta, Timestamp};
use crate::{
    Access, FdEntry, GUEST_GID, GUEST_UID, Kernel, MAX_IO_CHUNK, MAX_IOVECS, MAX_OPEN_FDS,
    MAX_RANDOM_CHUNK, MMAP_BASE, MMAP_TOP, OpenDevice, OpenDir, OpenFile, OpenProcFile, PATH_MAX,
    SyscallReply,
};

const STAT_SIZE: usize = 128;
const S_IFCHR: u32 = 0o020000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const AT_EACCESS: u64 = 0x200;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const DIR_MODE_MASK: u32 = 0o1777;
const RLIM_INFINITY: u64 = u64::MAX;

pub(crate) enum IoOutcome {
    Done(u64),
    Blocked(BlockReason),
}

impl Kernel {
    pub(crate) fn dispatch(
        &mut self,
        sysno: Sysno,
        args: [u64; 6],
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        total_pages: usize,
    ) -> Result<SyscallReply, Errno> {
        match sysno {
            Sysno::Clone => self.sys_clone(args, mem, total_pages),
            Sysno::Execve => self.sys_execve(args, mem),
            Sysno::Wait4 => self.sys_wait4(args, mem),
            Sysno::Exit => self.sys_exit(args, mem, false),
            Sysno::ExitGroup => self.sys_exit(args, mem, true),
            Sysno::Pipe2 => self.sys_pipe2(args, mem),
            Sysno::Ppoll => self.sys_ppoll(args, mem),
            Sysno::Eventfd2 => self.sys_eventfd2(args),
            Sysno::EpollCreate1 => self.sys_epoll_create1(args),
            Sysno::EpollCtl => self.sys_epoll_ctl(args, mem),
            Sysno::EpollPwait => self.sys_epoll_pwait(args, mem, false),
            Sysno::EpollPwait2 => self.sys_epoll_pwait(args, mem, true),
            Sysno::Futex => self.sys_futex(args, mem),
            Sysno::TimerfdCreate => self.sys_timerfd_create(args),
            Sysno::TimerfdSettime => self.sys_timerfd_settime(args, mem),
            Sysno::TimerfdGettime => self.sys_timerfd_gettime(args, mem),
            Sysno::TimerCreate => self.sys_timer_create(args, mem).map(SyscallReply::Value),
            Sysno::TimerSettime => self.sys_timer_settime(args, mem).map(SyscallReply::Value),
            Sysno::TimerGettime => self.sys_timer_gettime(args, mem).map(SyscallReply::Value),
            Sysno::TimerGetoverrun => self.sys_timer_getoverrun(args).map(SyscallReply::Value),
            Sysno::TimerDelete => self.sys_timer_delete(args).map(SyscallReply::Value),
            Sysno::Getitimer => self.sys_getitimer(args, mem).map(SyscallReply::Value),
            Sysno::Setitimer => self.sys_setitimer(args, mem).map(SyscallReply::Value),
            Sysno::Nanosleep => self.sys_nanosleep(args, mem),
            Sysno::ClockNanosleep => self.sys_clock_nanosleep(args, mem),
            Sysno::Read => self.sys_read(args, mem),
            Sysno::Write => self.sys_write(args, mem),
            Sysno::Readv => self.sys_readv(args, mem),
            Sysno::Writev => self.sys_writev(args, mem),
            Sysno::RtSigreturn => self.sys_rt_sigreturn(cpu, mem),
            Sysno::RtSigaction => self.sys_rt_sigaction(args, mem).map(SyscallReply::Value),
            Sysno::RtSigsuspend => self.sys_rt_sigsuspend(args, mem),
            Sysno::RtSigprocmask => self.sys_rt_sigprocmask(args, mem).map(SyscallReply::Value),
            Sysno::Sigaltstack => self.sys_sigaltstack(args, mem).map(SyscallReply::Value),
            Sysno::Kill => self.sys_kill(args).map(SyscallReply::Value),
            Sysno::Tkill => self.sys_tkill(args).map(SyscallReply::Value),
            Sysno::Tgkill => self.sys_tgkill(args).map(SyscallReply::Value),
            Sysno::Setpgid => self.sys_setpgid(args).map(SyscallReply::Value),
            Sysno::Getpgid => self.sys_getpgid(args).map(SyscallReply::Value),
            Sysno::Setsid => self.sys_setsid().map(SyscallReply::Value),
            Sysno::Getsid => self.sys_getsid(args).map(SyscallReply::Value),
            Sysno::Socket => self.sys_socket(args),
            Sysno::Socketpair => self.sys_socketpair(args, mem),
            Sysno::Bind => self.sys_bind(args, mem),
            Sysno::Listen => self.sys_listen(args),
            Sysno::Accept => self.sys_accept(args, mem, false),
            Sysno::Accept4 => self.sys_accept(args, mem, true),
            Sysno::Connect => self.sys_connect(args, mem),
            Sysno::Getsockname => self.sys_getsockname(args, mem, false),
            Sysno::Getpeername => self.sys_getsockname(args, mem, true),
            Sysno::Shutdown => self.sys_shutdown(args),
            Sysno::Setsockopt => self.sys_setsockopt(args, mem),
            Sysno::Getsockopt => self.sys_getsockopt(args, mem),
            Sysno::Sendto => self.sys_sendto(args, mem),
            Sysno::Recvfrom => self.sys_recvfrom(args, mem),
            _ => self
                .dispatch_simple(sysno, args, mem, total_pages)
                .map(SyscallReply::Value),
        }
    }

    fn dispatch_simple(
        &mut self,
        sysno: Sysno,
        args: [u64; 6],
        mem: &mut GuestMemory,
        total_pages: usize,
    ) -> Result<u64, Errno> {
        match sysno {
            Sysno::Getcwd => self.sys_getcwd(args, mem),
            Sysno::Dup => self.sys_dup(args),
            Sysno::Dup3 => self.sys_dup3(args),
            Sysno::Fcntl => self.sys_fcntl(args),
            Sysno::Flock => self.sys_flock(args),
            Sysno::Statfs => self.sys_statfs(args, mem),
            Sysno::Fstatfs => self.sys_fstatfs(args, mem),
            Sysno::Ioctl => self.sys_ioctl(args, mem),
            Sysno::Sendfile => self.sys_sendfile(args, mem),
            Sysno::Symlinkat => self.sys_symlinkat(args, mem),
            Sysno::Linkat => self.sys_linkat(args, mem),
            Sysno::Renameat => self.sys_renameat(args, mem, None),
            Sysno::Renameat2 => self.sys_renameat(args, mem, Some(args[4])),
            Sysno::Getgroups => self.sys_getgroups(args, mem),
            Sysno::Setgroups => self.sys_setgroups(args, mem),
            Sysno::Mknodat => self.sys_mknodat(args, mem),
            Sysno::Mkdirat => self.sys_mkdirat(args, mem),
            Sysno::Unlinkat => self.sys_unlinkat(args, mem),
            Sysno::Ftruncate => self.sys_ftruncate(args),
            Sysno::Faccessat => self.sys_faccessat(args, mem, false),
            Sysno::Faccessat2 => self.sys_faccessat(args, mem, true),
            Sysno::Chdir => self.sys_chdir(args, mem),
            Sysno::Fchdir => self.sys_fchdir(args),
            Sysno::Fchmod => self.sys_fchmod(args),
            Sysno::Fchmodat => self.sys_fchmodat(args, mem, false),
            Sysno::Fchmodat2 => self.sys_fchmodat(args, mem, true),
            Sysno::Fchownat => self.sys_fchownat(args, mem),
            Sysno::Fchown => self.sys_fchown(args),
            Sysno::Openat => self.sys_openat(args, mem),
            Sysno::Close => self.sys_close(args),
            Sysno::Getdents64 => self.sys_getdents64(args, mem),
            Sysno::Lseek => self.sys_lseek(args),
            Sysno::Readlinkat => self.sys_readlinkat(args, mem),
            Sysno::Newfstatat => self.sys_newfstatat(args, mem),
            Sysno::Fstat => self.sys_fstat(args, mem),
            Sysno::Utimensat => self.sys_utimensat(args, mem),
            Sysno::SetTidAddress => {
                let tid = self.active_tid;
                self.active_thread_mut().clear_child_tid = args[0];
                Ok(tid)
            }
            Sysno::SetRobustList => self.sys_set_robust_list(args),
            Sysno::ClockGettime => self.sys_clock_gettime(args, mem),
            Sysno::ClockGetres => self.sys_clock_getres(args, mem),
            Sysno::SchedGetaffinity => self.sys_sched_getaffinity(args, mem),
            Sysno::SchedYield => Ok(0),
            Sysno::Setregid
            | Sysno::Setgid
            | Sysno::Setreuid
            | Sysno::Setuid
            | Sysno::Setresuid
            | Sysno::Setresgid
            | Sysno::Setfsuid
            | Sysno::Setfsgid => self.sys_set_identity(sysno, args),
            Sysno::Getresuid | Sysno::Getresgid => self.sys_getres(sysno, args, mem),
            Sysno::Uname => self.sys_uname(args, mem),
            Sysno::Getrlimit => self.sys_getrlimit(args, mem),
            Sysno::Setrlimit => self.sys_setrlimit(args, mem),
            Sysno::Umask => {
                let old = u64::from(self.active_process().umask);
                self.active_process_mut().umask = (args[0] as u32) & 0o777;
                Ok(old)
            }
            Sysno::Prctl => Ok(0),
            Sysno::Gettimeofday => self.sys_gettimeofday(args, mem),
            Sysno::Getpid => Ok(self.active_tgid()),
            Sysno::Gettid => Ok(self.active_tid),
            Sysno::Getppid => Ok(self.active_process().ppid),
            Sysno::Getuid => Ok(u64::from(self.active_credentials().uid)),
            Sysno::Geteuid => Ok(u64::from(self.active_credentials().euid)),
            Sysno::Getgid => Ok(u64::from(self.active_credentials().gid)),
            Sysno::Getegid => Ok(u64::from(self.active_credentials().egid)),
            Sysno::Brk => self.sys_brk(args, mem, total_pages),
            Sysno::Munmap => self.sys_munmap(args, mem),
            Sysno::Mmap => self.sys_mmap(args, mem, total_pages),
            Sysno::Mprotect => self.sys_mprotect(args, mem),
            Sysno::Msync => self.sys_msync(args, mem),
            Sysno::Mlock | Sysno::Mlockall | Sysno::Madvise | Sysno::Membarrier => Ok(0),
            Sysno::Prlimit64 => self.sys_prlimit64(args, mem),
            Sysno::Getrandom => self.sys_getrandom(args, mem),
            // Process/signal/pipe syscalls are routed by `dispatch`; this arm
            // is unreachable for them.
            Sysno::Clone
            | Sysno::Eventfd2
            | Sysno::EpollCreate1
            | Sysno::EpollCtl
            | Sysno::EpollPwait
            | Sysno::EpollPwait2
            | Sysno::Futex
            | Sysno::Execve
            | Sysno::Wait4
            | Sysno::Exit
            | Sysno::ExitGroup
            | Sysno::Pipe2
            | Sysno::Ppoll
            | Sysno::TimerfdCreate
            | Sysno::TimerfdSettime
            | Sysno::TimerfdGettime
            | Sysno::Getitimer
            | Sysno::Setitimer
            | Sysno::TimerCreate
            | Sysno::TimerGettime
            | Sysno::TimerGetoverrun
            | Sysno::TimerSettime
            | Sysno::TimerDelete
            | Sysno::Nanosleep
            | Sysno::ClockNanosleep
            | Sysno::Read
            | Sysno::Write
            | Sysno::Readv
            | Sysno::Writev
            | Sysno::RtSigreturn
            | Sysno::RtSigaction
            | Sysno::RtSigsuspend
            | Sysno::RtSigprocmask
            | Sysno::Sigaltstack
            | Sysno::Kill
            | Sysno::Tkill
            | Sysno::Tgkill
            | Sysno::Setpgid
            | Sysno::Getpgid
            | Sysno::Setsid
            | Sysno::Getsid
            | Sysno::Socket
            | Sysno::Socketpair
            | Sysno::Bind
            | Sysno::Listen
            | Sysno::Accept
            | Sysno::Connect
            | Sysno::Getsockname
            | Sysno::Getpeername
            | Sysno::Setsockopt
            | Sysno::Getsockopt
            | Sysno::Shutdown
            | Sysno::Accept4
            | Sysno::Sendto
            | Sysno::Recvfrom => Err(Errno::NoSys),
        }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    pub(crate) fn resolve_at(
        &self,
        dirfd: i32,
        raw: &str,
        follow_final: bool,
    ) -> Result<String, Errno> {
        self.resolve_at_with_context(dirfd, raw, follow_final, false)
    }

    pub(crate) fn resolve_at_with_context(
        &self,
        dirfd: i32,
        raw: &str,
        follow_final: bool,
        real_access: bool,
    ) -> Result<String, Errno> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(Errno::NoEnt);
        }
        // A trailing slash (other than the root itself) requires the final
        // resolved object to be a directory and forces a final symlink to be
        // followed. Model it by appending a virtual `.` component.
        let trailing_slash = raw_has_trailing_slash(raw);
        let credentials = self.active_credentials();
        let context = if real_access {
            credentials.real_access()
        } else {
            credentials.effective_access()
        };
        let mut stack: Vec<String> = Vec::new();
        if !raw.starts_with('/') {
            let base = if i64::from(dirfd) == AT_FDCWD {
                self.active_process().cwd.clone()
            } else {
                let fd = u32::try_from(dirfd).map_err(|_| Errno::BadF)?;
                match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
                    FdEntry::Dir(dir) => dir.path.clone(),
                    FdEntry::File(_)
                    | FdEntry::Stdin
                    | FdEntry::Stdout
                    | FdEntry::Stderr
                    | FdEntry::PipeRead { .. }
                    | FdEntry::PipeWrite { .. }
                    | FdEntry::EventFd { .. }
                    | FdEntry::TimerFd { .. }
                    | FdEntry::Epoll { .. }
                    | FdEntry::CharDevice(_)
                    | FdEntry::Pty { .. }
                    | FdEntry::ProcFile(_)
                    | FdEntry::Socket { .. }
                    | FdEntry::NetSocket { .. } => return Err(Errno::NotDir),
                }
            };
            for part in base.split('/') {
                if !part.is_empty() && part != "." && part != ".." {
                    stack.push(part.to_string());
                }
            }
        }
        let mut pending: VecDeque<String> = VecDeque::new();
        for part in raw.split('/') {
            if !part.is_empty() {
                pending.push_back(part.to_string());
            }
        }
        if trailing_slash {
            pending.push_back(".".to_string());
        }
        let mut links = 0usize;
        while let Some(part) = pending.pop_front() {
            let dir_path = if stack.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", stack.join("/"))
            };
            let dir_info = self.path_node_info(&dir_path)?.ok_or(Errno::NoEnt)?;
            if dir_info.kind != FileKind::Dir {
                return Err(Errno::NotDir);
            }
            if !may_access(&dir_info, &context, MAY_EXEC) {
                return Err(Errno::Acces);
            }
            match part.as_str() {
                "." => continue,
                ".." => {
                    stack.pop();
                    continue;
                }
                _ => {}
            }
            let is_last = pending.is_empty();
            let child_path = if dir_path == "/" {
                format!("/{part}")
            } else {
                format!("{dir_path}/{part}")
            };
            if child_path.len() > PATH_MAX {
                return Err(Errno::NameTooLong);
            }
            let child_info = if is_proc_path(&child_path) {
                self.proc_node_info(&child_path)?
            } else {
                self.fs.node_info(&child_path)
            };
            match child_info {
                Some(info) if info.kind == FileKind::Symlink => {
                    if follow_final || !is_last {
                        links += 1;
                        if links > crate::vfs::MAX_SYMLINK_DEPTH {
                            return Err(Errno::Loop);
                        }
                        let mut non_path = false;
                        let target = if is_proc_path(&child_path) {
                            let node = self.proc_lookup(&child_path)?.ok_or(Errno::NoEnt)?;
                            match self.proc_follow(&node)? {
                                ProcFollow::Text(target) => target,
                                ProcFollow::NonPathFd { .. } => {
                                    non_path = true;
                                    String::new()
                                }
                            }
                        } else {
                            self.fs.read_link(&child_path).map_err(fs_errno)?
                        };
                        if non_path {
                            if !is_last {
                                return Err(Errno::NotDir);
                            }
                            stack.push(part);
                            continue;
                        }
                        if target.is_empty() || target.contains('\0') {
                            return Err(Errno::Inval);
                        }
                        if target.starts_with('/') {
                            stack.clear();
                        }
                        if raw_has_trailing_slash(&target) {
                            pending.push_front(".".to_string());
                        }
                        let parts: Vec<String> = target
                            .split('/')
                            .filter(|p| !p.is_empty())
                            .map(str::to_string)
                            .collect();
                        for p in parts.into_iter().rev() {
                            pending.push_front(p);
                        }
                    } else {
                        stack.push(part);
                    }
                }
                Some(info) => {
                    if !is_last && info.kind != FileKind::Dir {
                        return Err(Errno::NotDir);
                    }
                    stack.push(part);
                }
                None => {
                    if is_last {
                        stack.push(part);
                    } else {
                        return Err(Errno::NoEnt);
                    }
                }
            }
            let approx = 1 + stack.iter().map(|part| part.len() + 1).sum::<usize>();
            if approx > PATH_MAX {
                return Err(Errno::NameTooLong);
            }
        }
        let out = if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        };
        if out.len() > PATH_MAX {
            return Err(Errno::NameTooLong);
        }
        Ok(out)
    }

    pub(crate) fn may_access_info(&self, info: &NodeInfo, mask: u8) -> bool {
        may_access(info, &self.active_credentials().effective_access(), mask)
    }

    pub(crate) fn require_access_info(&self, info: &NodeInfo, mask: u8) -> Result<(), Errno> {
        if self.may_access_info(info, mask) {
            Ok(())
        } else {
            Err(Errno::Acces)
        }
    }

    /// Check write+execute permission on an existing directory path.
    pub(crate) fn require_dir_modify(&self, dir: &str) -> Result<NodeInfo, Errno> {
        let info = self.path_node_info(dir)?.ok_or(Errno::NoEnt)?;
        if info.kind != FileKind::Dir {
            return Err(Errno::NotDir);
        }
        self.require_access_info(&info, MAY_WRITE | MAY_EXEC)?;
        Ok(info)
    }

    fn sticky_forbids(&self, parent: &NodeInfo, victim: Option<&NodeInfo>) -> bool {
        if parent.mode & S_ISVTX == 0 {
            return false;
        }
        let credentials = self.active_credentials();
        if credentials.is_privileged() || credentials.fsuid == parent.uid {
            return false;
        }
        if let Some(victim) = victim {
            if credentials.fsuid == victim.uid {
                return false;
            }
        }
        true
    }

    /// Protected-hardlink source check: privileged users and the inode owner
    /// may link any non-directory source; other callers need a regular file
    /// without setuid or executable-setgid bits that they can read and write.
    fn link_source_allowed(&self, info: &NodeInfo) -> bool {
        let credentials = self.active_credentials();
        if credentials.owns_inode(info.uid) {
            return true;
        }
        if info.kind != FileKind::File {
            return false;
        }
        if info.mode & S_ISUID != 0 || (info.mode & S_ISGID != 0 && info.mode & S_IXGRP != 0) {
            return false;
        }
        self.may_access_info(info, MAY_READ | MAY_WRITE)
    }

    pub(crate) fn new_child_meta(
        &self,
        parent: &NodeInfo,
        requested_mode: u32,
        is_dir: bool,
        now: Timestamp,
    ) -> NodeMeta {
        let credentials = self.active_credentials();
        let mut mode = requested_mode & MODE_MASK;
        let gid = if parent.mode & S_ISGID != 0 {
            if is_dir {
                mode |= S_ISGID;
            }
            parent.gid
        } else {
            credentials.fsgid
        };
        NodeMeta::new(mode, credentials.fsuid, gid, now)
    }

    fn clear_privileged_bits_after_write(
        &mut self,
        path: &str,
        now: Timestamp,
    ) -> Result<(), Errno> {
        let Some(info) = self.fs.node_info(path) else {
            return Ok(());
        };
        let mode = self
            .active_credentials()
            .strip_write_privilege_bits(info.mode, info.gid);
        if mode != info.mode {
            self.fs.set_mode(path, mode, now).map_err(fs_errno)?;
        }
        Ok(())
    }

    pub(crate) fn now_timestamp(&self) -> Result<Timestamp, Errno> {
        let ns = self.clock_value(CLOCK_REALTIME)?;
        Ok(Timestamp::from_unix_ns(ns))
    }

    /// Canonical path backing a regular-file or directory descriptor. Returns
    /// `None` for descriptors without filesystem inode metadata (stdio, pipes,
    /// eventfds, epoll instances).
    fn fd_target_path(&self, fd: u32) -> Result<Option<String>, Errno> {
        match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::File(file) => Ok(Some(file.path.clone())),
            FdEntry::Dir(dir) => Ok(Some(dir.path.clone())),
            FdEntry::CharDevice(device) => Ok(Some(device.path.clone())),
            FdEntry::ProcFile(_) => Err(Errno::Acces),
            FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::PipeRead { .. }
            | FdEntry::PipeWrite { .. }
            | FdEntry::EventFd { .. }
            | FdEntry::TimerFd { .. }
            | FdEntry::Epoll { .. }
            | FdEntry::Pty { .. }
            | FdEntry::Socket { .. }
            | FdEntry::NetSocket { .. } => Ok(None),
        }
    }

    /// Resolve a `dirfd` operand for `AT_EMPTY_PATH`/futimens-style calls:
    /// `AT_FDCWD` means the process cwd, otherwise the descriptor must reference
    /// a regular file or directory.
    fn fd_or_cwd_path(&self, dirfd: i32) -> Result<Option<String>, Errno> {
        if i64::from(dirfd) == AT_FDCWD {
            return Ok(Some(self.active_process().cwd.clone()));
        }
        let fd = u32::try_from(dirfd).map_err(|_| Errno::BadF)?;
        self.fd_target_path(fd)
    }

    pub(crate) fn alloc_fd_from(&self, start: u32) -> Result<u32, Errno> {
        if start as usize >= MAX_OPEN_FDS {
            return Err(Errno::Inval);
        }
        let fds = &self
            .processes
            .get(&self.active_tgid())
            .ok_or(Errno::Srch)?
            .fds;
        if fds.len() >= MAX_OPEN_FDS {
            return Err(Errno::MFile);
        }
        let mut fd = start;
        while fds.contains_key(&fd) {
            fd = fd.checked_add(1).ok_or(Errno::MFile)?;
            if fd as usize >= MAX_OPEN_FDS {
                return Err(Errno::MFile);
            }
        }
        Ok(fd)
    }

    // -----------------------------------------------------------------
    // File descriptors and basic I/O
    // -----------------------------------------------------------------

    fn sys_getcwd(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let bytes = self.active_process().cwd.as_bytes();
        let need = bytes.len() + 1;
        if args[1] < need as u64 {
            return Err(Errno::Range);
        }
        let mut buf = bytes.to_vec();
        buf.push(0);
        mem.write(args[0], &buf).map_err(|_| Errno::Fault)?;
        Ok(args[0])
    }

    fn sys_dup(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let oldfd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let entry = self
            .active_process()
            .fds
            .get(&oldfd)
            .ok_or(Errno::BadF)?
            .clone();
        let newfd = self.alloc_fd_from(0)?;
        let entry = self.clone_fd_entry(&entry);
        let process = self.active_process_mut();
        process.fds.insert(newfd, entry);
        process.cloexec.remove(&newfd);
        Ok(u64::from(newfd))
    }

    fn sys_dup3(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let oldfd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let newfd = u32::try_from(args[1]).map_err(|_| Errno::BadF)?;
        let flags = args[2] as u32;
        if flags & !O_CLOEXEC != 0 {
            return Err(Errno::Inval);
        }
        if oldfd == newfd {
            return Err(Errno::Inval);
        }
        if newfd as usize >= MAX_OPEN_FDS {
            return Err(Errno::BadF);
        }
        let entry = self
            .active_process()
            .fds
            .get(&oldfd)
            .ok_or(Errno::BadF)?
            .clone();
        if self.active_process().fds.contains_key(&newfd) {
            self.remove_active_fd(newfd);
        }
        let entry = self.clone_fd_entry(&entry);
        let process = self.active_process_mut();
        process.fds.insert(newfd, entry);
        if flags & O_CLOEXEC != 0 {
            process.cloexec.insert(newfd);
        } else {
            process.cloexec.remove(&newfd);
        }
        Ok(u64::from(newfd))
    }

    fn sys_fcntl(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let cmd = args[1] as u32;
        match cmd {
            0 | 1030 => {
                // F_DUPFD / F_DUPFD_CLOEXEC
                let min = u32::try_from(args[2]).map_err(|_| Errno::Inval)?;
                let entry = self
                    .active_process()
                    .fds
                    .get(&fd)
                    .ok_or(Errno::BadF)?
                    .clone();
                let newfd = self.alloc_fd_from(min)?;
                let entry = self.clone_fd_entry(&entry);
                let process = self.active_process_mut();
                process.fds.insert(newfd, entry);
                if cmd == 1030 {
                    process.cloexec.insert(newfd);
                } else {
                    process.cloexec.remove(&newfd);
                }
                Ok(u64::from(newfd))
            }
            1 => {
                // F_GETFD
                let process = self.active_process();
                process.fds.get(&fd).ok_or(Errno::BadF)?;
                Ok(u64::from(process.cloexec.contains(&fd)))
            }
            2 => {
                // F_SETFD (FD_CLOEXEC = 1)
                let process = self.active_process_mut();
                process.fds.get(&fd).ok_or(Errno::BadF)?;
                if args[2] & 1 != 0 {
                    process.cloexec.insert(fd);
                } else {
                    process.cloexec.remove(&fd);
                }
                Ok(0)
            }
            3 => {
                // F_GETFL
                let entry = self.active_process().fds.get(&fd).ok_or(Errno::BadF)?;
                Ok(u64::from(self.fd_status_flags(entry)))
            }
            4 => {
                // F_SETFL: O_NONBLOCK applies to pipes and eventfds; ignored for files/epoll.
                let nonblock = args[2] as u32 & O_NONBLOCK != 0;
                let entry = self
                    .active_process()
                    .fds
                    .get(&fd)
                    .ok_or(Errno::BadF)?
                    .clone();
                match entry {
                    FdEntry::PipeRead { .. } | FdEntry::PipeWrite { .. } => {
                        if let Some(
                            FdEntry::PipeRead { nonblock: nb, .. }
                            | FdEntry::PipeWrite { nonblock: nb, .. },
                        ) = self.active_process_mut().fds.get_mut(&fd)
                        {
                            *nb = nonblock;
                        }
                    }
                    FdEntry::EventFd { id } => {
                        if let Some(eventfd) = self.eventfds.get_mut(&id) {
                            eventfd.nonblock = nonblock;
                        }
                    }
                    FdEntry::TimerFd { id } => {
                        if let Some(timer) = self.timerfds.get_mut(&id) {
                            timer.nonblock = nonblock;
                        }
                    }
                    FdEntry::CharDevice(_) => {
                        if let Some(FdEntry::CharDevice(device)) =
                            self.active_process_mut().fds.get_mut(&fd)
                        {
                            device.nonblock = nonblock;
                        }
                    }
                    FdEntry::Pty { .. } => {
                        if let Some(FdEntry::Pty { nonblock: nb, .. }) =
                            self.active_process_mut().fds.get_mut(&fd)
                        {
                            *nb = nonblock;
                        }
                    }
                    FdEntry::Socket { id } => {
                        if let Some(socket) = self.sockets.get_mut(&id) {
                            socket.nonblock = nonblock;
                        }
                    }
                    FdEntry::NetSocket { id } => {
                        if let Some(socket) = self.net_sockets.get_mut(&id) {
                            socket.nonblock = nonblock;
                        }
                    }
                    _ => {}
                }
                Ok(0)
            }
            _ => Err(Errno::Inval),
        }
    }

    fn sys_flock(&self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.active_process().fds.get(&fd).ok_or(Errno::BadF)?;
        let operation = args[1] as u32;
        match operation & !LOCK_NB {
            LOCK_SH | LOCK_EX | LOCK_UN => Ok(0),
            _ => Err(Errno::Inval),
        }
    }

    fn sys_statfs(&self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let raw = read_path(mem, args[0])?;
        if raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let path = self.resolve_at(AT_FDCWD as i32, &raw, true)?;
        self.path_node_info(&path)?.ok_or(Errno::NoEnt)?;
        self.write_statfs(args[1], mem)?;
        Ok(0)
    }

    fn sys_fstatfs(&self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.active_process().fds.get(&fd).ok_or(Errno::BadF)?;
        self.write_statfs(args[1], mem)?;
        Ok(0)
    }

    fn write_statfs(&self, buf: u64, mem: &mut GuestMemory) -> Result<(), Errno> {
        let mut out = [0u8; STATFS_SIZE];
        let block_size = STATFS_BSIZE;
        let total_blocks = self.limits.max_fs_bytes.div_ceil(block_size);
        let used_blocks = self.fs.total_bytes().div_ceil(block_size).min(total_blocks);
        let free_blocks = total_blocks.saturating_sub(used_blocks);
        let total_files = (self.limits.max_files as u64).saturating_add(1);
        let used_entries = (self.fs.entry_count() as u64).saturating_add(1);
        let free_files = total_files.saturating_sub(used_entries);
        out[0..8].copy_from_slice(&TMPFS_MAGIC.to_le_bytes());
        out[8..16].copy_from_slice(&block_size.to_le_bytes());
        out[16..24].copy_from_slice(&total_blocks.to_le_bytes());
        out[24..32].copy_from_slice(&free_blocks.to_le_bytes());
        out[32..40].copy_from_slice(&free_blocks.to_le_bytes());
        out[40..48].copy_from_slice(&total_files.to_le_bytes());
        out[48..56].copy_from_slice(&free_files.to_le_bytes());
        out[56..60].copy_from_slice(&0x6469_6e6fu32.to_le_bytes());
        out[60..64].copy_from_slice(&1u32.to_le_bytes());
        out[64..72].copy_from_slice(&STATFS_NAMELEN.to_le_bytes());
        out[72..80].copy_from_slice(&block_size.to_le_bytes());
        // f_flags (offset 80) and f_spare[4] (offsets 88..120) remain zero.
        mem.write(buf, &out).map_err(|_| Errno::Fault)?;
        Ok(())
    }

    fn sys_ioctl(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let entry = self
            .active_process()
            .fds
            .get(&fd)
            .ok_or(Errno::BadF)?
            .clone();
        let FdEntry::Pty { id, side, .. } = entry else {
            // Non-tty descriptors keep reporting ENOTTY (isatty() == false).
            return Err(Errno::NotTy);
        };
        let request = args[1] as u32;
        let arg = args[2];
        match request {
            TCGETS => {
                let bytes = self.ptys.get(&id).ok_or(Errno::BadF)?.termios.to_bytes();
                mem.write(arg, &bytes).map_err(|_| Errno::Fault)?;
                Ok(0)
            }
            TCSETS | TCSETSW | TCSETSF => {
                let raw = mem.read(arg, TERMIOS_SIZE).map_err(|_| Errno::Fault)?;
                let new = Termios::from_bytes(&raw).ok_or(Errno::Inval)?;
                if !new.is_supported() {
                    return Err(Errno::Inval);
                }
                let pty = self.ptys.get_mut(&id).ok_or(Errno::BadF)?;
                if !pty.set_termios(new) {
                    return Err(Errno::Inval);
                }
                if request == TCSETSF {
                    pty.flush_pending_input();
                }
                Ok(0)
            }
            TIOCGWINSZ => {
                let bytes = self.ptys.get(&id).ok_or(Errno::BadF)?.winsize.to_bytes();
                mem.write(arg, &bytes).map_err(|_| Errno::Fault)?;
                Ok(0)
            }
            TIOCSWINSZ => {
                let raw = mem.read(arg, WINSIZE_SIZE).map_err(|_| Errno::Fault)?;
                let new = Winsize::from_bytes(&raw).ok_or(Errno::Inval)?;
                let old = {
                    let pty = self.ptys.get_mut(&id).ok_or(Errno::BadF)?;
                    let old = pty.winsize;
                    pty.winsize = new;
                    old
                };
                self.pty_signal_if_changed(id, old, new);
                Ok(0)
            }
            TIOCGPGRP => {
                let pgrp = self
                    .ptys
                    .get(&id)
                    .ok_or(Errno::BadF)?
                    .fg_pgrp
                    .ok_or(Errno::NotTy)?;
                let pgrp = i32::try_from(pgrp).map_err(|_| Errno::Overflow)?;
                mem.write(arg, &pgrp.to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
                Ok(0)
            }
            TIOCSPGRP => {
                let raw = mem.read(arg, 4).map_err(|_| Errno::Fault)?;
                let raw = i32::from_le_bytes(raw.try_into().unwrap_or([0; 4]));
                if raw <= 0 {
                    return Err(Errno::Inval);
                }
                let pgrp = raw as u64;
                let active_sid = self.active_process().sid;
                let session = self.ptys.get(&id).ok_or(Errno::BadF)?.session;
                if session != Some(active_sid) {
                    return Err(Errno::NotTy);
                }
                let exists = self.processes.values().any(|process| {
                    process.pgid == pgrp && process.sid == active_sid && !process.is_zombie()
                });
                if !exists {
                    return Err(Errno::Perm);
                }
                self.ptys.get_mut(&id).ok_or(Errno::BadF)?.fg_pgrp = Some(pgrp);
                Ok(0)
            }
            TIOCGSID => {
                let sid = self
                    .ptys
                    .get(&id)
                    .ok_or(Errno::BadF)?
                    .session
                    .ok_or(Errno::NotTy)?;
                let sid = i32::try_from(sid).map_err(|_| Errno::Overflow)?;
                mem.write(arg, &sid.to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
                Ok(0)
            }
            TIOCSCTTY => {
                if side != PtySide::Slave {
                    return Err(Errno::NotTy);
                }
                let (pid, sid, pgid) = {
                    let process = self.active_process();
                    (process.pid, process.sid, process.pgid)
                };
                if pid != sid {
                    return Err(Errno::Perm);
                }
                if !self.ptys.contains_key(&id) {
                    return Err(Errno::NoXio);
                }
                let existing = self.active_process().ctty;
                if existing == Some(id) {
                    return Ok(0);
                }
                let steal = arg == 1 && self.active_credentials().is_privileged();
                if existing.is_some() && !steal {
                    return Err(Errno::Perm);
                }
                let owner = self.ptys.get(&id).and_then(|pty| pty.session);
                if owner.is_some_and(|other| other != sid) && !steal {
                    return Err(Errno::Perm);
                }
                if let Some(old) = existing {
                    if old != id {
                        self.detach_pty_ctty(old);
                    }
                }
                if owner.is_some() {
                    // Detach any previous session controlling this terminal
                    // (including a privileged steal with arg == 1).
                    self.detach_pty_ctty(id);
                }
                self.active_process_mut().ctty = Some(id);
                let pty = self.ptys.get_mut(&id).ok_or(Errno::NoXio)?;
                pty.session = Some(sid);
                pty.fg_pgrp = Some(pgid);
                Ok(0)
            }
            TIOCNOTTY => {
                if side != PtySide::Slave {
                    return Err(Errno::NotTy);
                }
                let (pid, sid) = {
                    let process = self.active_process();
                    (process.pid, process.sid)
                };
                if self.active_process().ctty != Some(id) {
                    return Err(Errno::NotTy);
                }
                if pid == sid {
                    let tids: Vec<u64> = self
                        .processes
                        .values()
                        .filter(|process| process.sid == sid && process.ctty == Some(id))
                        .map(|process| process.pid)
                        .collect();
                    for pid in tids {
                        if let Some(process) = self.process_mut(pid) {
                            process.ctty = None;
                        }
                    }
                    if let Some(pty) = self.ptys.get_mut(&id) {
                        pty.session = None;
                        pty.fg_pgrp = None;
                    }
                } else {
                    self.active_process_mut().ctty = None;
                }
                Ok(0)
            }
            TIOCGPTN => {
                if side != PtySide::Master {
                    return Err(Errno::NotTy);
                }
                let minor = u32::try_from(id).map_err(|_| Errno::Overflow)?;
                mem.write(arg, &minor.to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
                Ok(0)
            }
            TIOCSPTLCK => {
                if side != PtySide::Master {
                    return Err(Errno::NotTy);
                }
                let raw = mem.read(arg, 4).map_err(|_| Errno::Fault)?;
                let value = i32::from_le_bytes(raw.try_into().unwrap_or([0; 4]));
                self.ptys.get_mut(&id).ok_or(Errno::BadF)?.locked = value != 0;
                Ok(0)
            }
            FIONREAD => {
                let bytes = self.ptys.get(&id).ok_or(Errno::BadF)?.readable_bytes(side);
                mem.write(arg, &bytes.to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
                Ok(0)
            }
            _ => Err(Errno::NotTy),
        }
    }

    fn sys_sched_getaffinity(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let pid = args[0] as u32 as i32;
        if pid != 0 && self.process_id_for(pid as u64).is_none() {
            return Err(Errno::Srch);
        }
        let len = usize::try_from(args[1]).map_err(|_| Errno::Inval)?;
        if len < 8 {
            return Err(Errno::Inval);
        }
        // One CPU: bit 0 set, remaining bytes zeroed up to 128 (kernel cpumask).
        let mut mask = [0u8; 128];
        mask[0] = 1;
        let write_len = len.min(mask.len());
        mem.write(args[2], &mask[..write_len])
            .map_err(|_| Errno::Fault)?;
        Ok(write_len as u64)
    }

    fn sys_openat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw_path = read_path(mem, args[1])?;
        if raw_path.is_empty() {
            return Err(Errno::NoEnt);
        }
        let flags = args[2] as u32;
        let allowed = O_ACCMODE
            | O_CREAT
            | O_EXCL
            | O_TRUNC
            | O_APPEND
            | O_NONBLOCK
            | O_DIRECTORY
            | O_CLOEXEC
            | O_NOCTTY
            | O_DSYNC
            | O_DIRECT
            | O_LARGEFILE
            | O_SYNC
            | O_NOFOLLOW;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let access = match flags & O_ACCMODE {
            O_RDONLY => Access::ReadOnly,
            O_WRONLY => Access::WriteOnly,
            O_RDWR => Access::ReadWrite,
            _ => return Err(Errno::Inval),
        };
        let follow = flags & O_NOFOLLOW == 0;
        let exclusive_create = flags & O_CREAT != 0 && flags & O_EXCL != 0;
        // O_CREAT|O_EXCL never follows a final symlink: an existing entry
        // (including a dangling symlink) yields EEXIST instead of creating
        // the symlink target.
        let follow_final = follow && !exclusive_create;
        let path = match self.resolve_at(dirfd, &raw_path, follow_final) {
            Ok(path) => path,
            Err(err @ Errno::NoEnt)
                if flags & O_CREAT != 0 && raw_has_trailing_slash(&raw_path) =>
            {
                let stripped = raw_path.trim_end_matches('/');
                if let Ok(candidate) = self.resolve_at(dirfd, stripped, true) {
                    let parent = parent_of(&candidate);
                    if self
                        .path_node_info(parent)?
                        .is_some_and(|info| info.kind == FileKind::Dir)
                    {
                        return Err(Errno::IsDir);
                    }
                }
                return Err(err);
            }
            Err(Errno::NotDir) if flags & O_CREAT != 0 && raw_has_trailing_slash(&raw_path) => {
                return Err(Errno::IsDir);
            }
            Err(err) => return Err(err),
        };
        if exclusive_create {
            let exists = if is_proc_path(&path) {
                self.proc_node_info(&path)?.is_some()
            } else {
                self.fs.node_info(&path).is_some()
            };
            if exists {
                return Err(Errno::Exists);
            }
        }
        let now = self.now_timestamp()?;
        let umask = self.active_process().umask & 0o777;
        let requested_mode = (args[3] as u32) & MODE_MASK;

        if is_proc_path(&path) {
            let Some(node) = self.proc_lookup(&path)? else {
                return Err(Errno::NoEnt);
            };
            if matches!(node.target, ProcTarget::FdLink { .. }) {
                if !follow {
                    return Err(Errno::Loop);
                }
                return self.open_proc_fd_link(&path, flags);
            }
            let info = self.proc_node_info(&path)?.ok_or(Errno::NoEnt)?;
            match info.kind {
                FileKind::Dir => {
                    match node.target {
                        ProcTarget::FdDir { pid, .. } | ProcTarget::FdinfoDir { pid, .. }
                            if !self.proc_can_inspect(pid) =>
                        {
                            return Err(Errno::Acces);
                        }
                        _ => {}
                    }
                    if flags & O_CREAT != 0 {
                        return Err(if flags & O_EXCL != 0 {
                            Errno::Exists
                        } else {
                            Errno::IsDir
                        });
                    }
                    if flags & O_TRUNC != 0 || access != Access::ReadOnly {
                        return Err(Errno::IsDir);
                    }
                    self.require_access_info(&info, MAY_READ)?;
                    let fd = self.alloc_fd_from(0)?;
                    let process = self.active_process_mut();
                    process
                        .fds
                        .insert(fd, FdEntry::Dir(OpenDir { path, pos: 0 }));
                    if flags & O_CLOEXEC != 0 {
                        process.cloexec.insert(fd);
                    }
                    return Ok(u64::from(fd));
                }
                FileKind::File => {
                    if flags & O_DIRECTORY != 0 {
                        return Err(Errno::NotDir);
                    }
                    if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                        return Err(Errno::Exists);
                    }
                    if access != Access::ReadOnly || flags & O_TRUNC != 0 {
                        return Err(Errno::Acces);
                    }
                    match node.target {
                        ProcTarget::PidFile {
                            pid,
                            kind: PidFileKind::Maps | PidFileKind::Environ,
                            ..
                        }
                        | ProcTarget::FdinfoFile { pid, .. }
                            if !self.proc_can_inspect(pid) =>
                        {
                            return Err(Errno::Acces);
                        }
                        _ => {}
                    }
                    self.require_access_info(&info, MAY_READ)?;
                    let fd = self.alloc_fd_from(0)?;
                    let process = self.active_process_mut();
                    process
                        .fds
                        .insert(fd, FdEntry::ProcFile(OpenProcFile { path, offset: 0 }));
                    if flags & O_CLOEXEC != 0 {
                        process.cloexec.insert(fd);
                    }
                    return Ok(u64::from(fd));
                }
                FileKind::Symlink => return Err(Errno::Loop),
                FileKind::CharDevice | FileKind::Socket => return Err(Errno::Inval),
            }
        }

        let info = self.fs.node_info(&path);
        match info {
            Some(info) if info.kind == FileKind::Dir => {
                if flags & O_CREAT != 0 {
                    return Err(if flags & O_EXCL != 0 {
                        Errno::Exists
                    } else {
                        Errno::IsDir
                    });
                }
                if flags & O_TRUNC != 0 || access != Access::ReadOnly {
                    return Err(Errno::IsDir);
                }
                self.require_access_info(&info, MAY_READ)?;
                let fd = self.alloc_fd_from(0)?;
                let process = self.active_process_mut();
                process
                    .fds
                    .insert(fd, FdEntry::Dir(OpenDir { path, pos: 0 }));
                if flags & O_CLOEXEC != 0 {
                    process.cloexec.insert(fd);
                }
                Ok(u64::from(fd))
            }
            Some(info) if info.kind == FileKind::File => {
                if flags & O_DIRECTORY != 0 {
                    return Err(Errno::NotDir);
                }
                if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                    return Err(Errno::Exists);
                }
                let mut mask = 0u8;
                if access.can_read() {
                    mask |= MAY_READ;
                }
                if access.can_write() || flags & O_TRUNC != 0 {
                    mask |= MAY_WRITE;
                }
                self.require_access_info(&info, mask)?;
                if flags & O_TRUNC != 0 {
                    self.fs.truncate_at(&path, now).map_err(fs_errno)?;
                    self.bump_fs_generation();
                    self.clear_privileged_bits_after_write(&path, now)?;
                }
                let fd = self.open_file(path, access, flags & O_APPEND != 0)?;
                if flags & O_CLOEXEC != 0 {
                    self.active_process_mut().cloexec.insert(fd as u32);
                }
                Ok(fd)
            }
            Some(info) if info.kind == FileKind::CharDevice => {
                if flags & O_DIRECTORY != 0 {
                    return Err(Errno::NotDir);
                }
                if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                    return Err(Errno::Exists);
                }
                let mut mask = 0u8;
                if access.can_read() {
                    mask |= MAY_READ;
                }
                if access.can_write() {
                    mask |= MAY_WRITE;
                }
                self.require_access_info(&info, mask)?;
                let device = info.device.ok_or(Errno::NoXio)?;
                if device.major == crate::pty::PTY_PTMX_MAJOR
                    && device.minor == crate::pty::PTY_PTMX_MINOR
                {
                    return self.open_ptmx(access, flags);
                }
                if let Some(minor) = pts_device_minor(device.major, device.minor) {
                    return self.open_pts(minor, access, flags);
                }
                if device.kind() == Some(CharDeviceKind::Tty) {
                    return self.open_ctty(access, flags);
                }
                if !matches!(
                    device.kind(),
                    Some(
                        CharDeviceKind::Null
                            | CharDeviceKind::Zero
                            | CharDeviceKind::Full
                            | CharDeviceKind::Random
                            | CharDeviceKind::Urandom
                    )
                ) {
                    return Err(Errno::NoXio);
                }
                let fd = self.alloc_fd_from(0)?;
                let process = self.active_process_mut();
                process.fds.insert(
                    fd,
                    FdEntry::CharDevice(OpenDevice {
                        path,
                        access,
                        nonblock: flags & O_NONBLOCK != 0,
                    }),
                );
                if flags & O_CLOEXEC != 0 {
                    process.cloexec.insert(fd);
                }
                Ok(u64::from(fd))
            }
            Some(info) if info.kind == FileKind::Socket => Err(Errno::NoXio),
            Some(_) => Err(Errno::Loop),
            None => {
                if flags & O_CREAT == 0 || flags & O_DIRECTORY != 0 {
                    return Err(Errno::NoEnt);
                }
                if is_devpts_path(&path) {
                    // Synthetic devpts entries are kernel-managed and never
                    // created by guest open(O_CREAT).
                    return Err(Errno::Acces);
                }
                let parent = self.require_dir_modify(parent_of(&path))?;
                if self.fs.entry_count() >= self.limits.max_files {
                    return Err(Errno::NoSpc);
                }
                let create_mode = self.active_credentials().strip_create_sgid(
                    requested_mode,
                    parent.mode,
                    parent.gid,
                ) & !umask;
                let meta = self.new_child_meta(&parent, create_mode, false, now);
                self.fs.create_file_at(&path, meta, now).map_err(fs_errno)?;
                let fd = self.open_file(path, access, flags & O_APPEND != 0)?;
                if flags & O_CLOEXEC != 0 {
                    self.active_process_mut().cloexec.insert(fd as u32);
                }
                Ok(fd)
            }
        }
    }

    fn open_proc_fd_link(&mut self, path: &str, flags: u32) -> Result<u64, Errno> {
        let node = self.proc_lookup(path)?.ok_or(Errno::NoEnt)?;
        let ProcTarget::FdLink { pid, fd, .. } = node.target else {
            return Err(Errno::Loop);
        };
        if !self.proc_can_inspect(pid) {
            return Err(Errno::Acces);
        }
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::NotDir);
        }
        if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
            return Err(Errno::Exists);
        }
        let entry = self
            .processes
            .get(&pid)
            .and_then(|process| process.fds.get(&fd))
            .cloned()
            .ok_or(Errno::NoEnt)?;
        if matches!(
            entry,
            FdEntry::File(_) | FdEntry::Dir(_) | FdEntry::CharDevice(_) | FdEntry::ProcFile(_)
        ) {
            return Err(Errno::NoEnt);
        }
        let newfd = self.alloc_fd_from(0)?;
        let cloned = self.clone_fd_entry(&entry);
        let process = self.active_process_mut();
        process.fds.insert(newfd, cloned);
        if flags & O_CLOEXEC != 0 {
            process.cloexec.insert(newfd);
        } else {
            process.cloexec.remove(&newfd);
        }
        Ok(u64::from(newfd))
    }

    fn install_pty_fd(&mut self, fd: u32, id: u64, side: PtySide, access: Access, flags: u32) {
        let process = self.active_process_mut();
        process.fds.insert(
            fd,
            FdEntry::Pty {
                id,
                side,
                access,
                nonblock: flags & O_NONBLOCK != 0,
            },
        );
        if flags & O_CLOEXEC != 0 {
            process.cloexec.insert(fd);
        } else {
            process.cloexec.remove(&fd);
        }
    }

    fn open_ptmx(&mut self, access: Access, flags: u32) -> Result<u64, Errno> {
        let fd = self.alloc_fd_from(0)?;
        let now = self.now_timestamp()?;
        let credentials = self.active_credentials().clone();
        let id = self.create_pty_pair(24, 80, false, credentials.fsuid, credentials.fsgid, now)?;
        if let Some(pty) = self.ptys.get_mut(&id) {
            pty.master_refs = 1;
        }
        self.install_pty_fd(fd, id, PtySide::Master, access, flags);
        Ok(u64::from(fd))
    }

    fn open_pts(&mut self, id: u64, access: Access, flags: u32) -> Result<u64, Errno> {
        let fd = self.alloc_fd_from(0)?;
        let pty = self.ptys.get_mut(&id).ok_or(Errno::NoEnt)?;
        if pty.locked || !pty.master_exists() {
            return Err(Errno::Io);
        }
        pty.slave_refs = pty.slave_refs.saturating_add(1);
        pty.slave_opened = true;
        self.install_pty_fd(fd, id, PtySide::Slave, access, flags);
        Ok(u64::from(fd))
    }

    fn open_ctty(&mut self, access: Access, flags: u32) -> Result<u64, Errno> {
        let Some(id) = self.active_process().ctty else {
            return Err(Errno::NoXio);
        };
        if !self.ptys.contains_key(&id) {
            return Err(Errno::NoXio);
        }
        self.open_pts(id, access, flags)
    }

    fn open_file(&mut self, path: String, access: Access, append: bool) -> Result<u64, Errno> {
        let fd = self.alloc_fd_from(0)?;
        let offset = if append {
            self.fs.file_len(&path).ok_or(Errno::NoEnt)?
        } else {
            0
        };
        self.active_process_mut().fds.insert(
            fd,
            FdEntry::File(OpenFile {
                path,
                offset,
                access,
                append,
            }),
        );
        Ok(u64::from(fd))
    }

    fn sys_close(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.remove_active_fd(fd).ok_or(Errno::BadF)?;
        Ok(0)
    }

    fn sys_mknodat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw = read_path(mem, args[1])?;
        if raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let trailing_slash = raw_has_trailing_slash(&raw);
        let resolve_raw = if trailing_slash {
            raw.trim_end_matches('/')
        } else {
            raw.as_str()
        };
        let path = self.resolve_at(dirfd, resolve_raw, false)?;
        if is_proc_path(&path) || is_devpts_path(&path) {
            return Err(Errno::Acces);
        }
        if self.fs.node_info(&path).is_some() {
            return Err(Errno::Exists);
        }
        if trailing_slash {
            // Trailing-slash creation of a non-directory fails even when the
            // leaf is absent; existing leaves were handled as EEXIST above.
            return Err(Errno::NoEnt);
        }
        let mode = args[2] as u32;
        let file_type = mode & 0o170000;
        let parent = self.require_dir_modify(parent_of(&path))?;
        let now = self.now_timestamp()?;
        let umask = self.active_process().umask & 0o777;
        let requested =
            self.active_credentials()
                .strip_create_sgid(mode & MODE_MASK, parent.mode, parent.gid)
                & !umask;
        match file_type {
            0o020000 => {
                if !self.active_credentials().is_privileged() {
                    return Err(Errno::Perm);
                }
                let raw_dev = u32::try_from(args[3]).map_err(|_| Errno::Inval)?;
                let device = crate::vfs::DeviceId::decode_rdev(raw_dev);
                if self.fs.entry_count() >= self.limits.max_files {
                    return Err(Errno::NoSpc);
                }
                let meta = self.new_child_meta(&parent, requested, false, now);
                self.fs
                    .create_char_device_at(&path, device, meta, now)
                    .map_err(fs_errno)?;
                Ok(0)
            }
            0o100000 => {
                if self.fs.entry_count() >= self.limits.max_files {
                    return Err(Errno::NoSpc);
                }
                let meta = self.new_child_meta(&parent, requested, false, now);
                self.fs.create_file_at(&path, meta, now).map_err(fs_errno)?;
                Ok(0)
            }
            0o060000 | 0o010000 | 0o140000 => Err(Errno::NotSup),
            0 => Err(Errno::Inval),
            _ => Err(Errno::Inval),
        }
    }

    fn sys_mkdirat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw = read_path(mem, args[1])?;
        if raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let resolve_raw = if raw_has_trailing_slash(&raw) {
            raw.trim_end_matches('/')
        } else {
            raw.as_str()
        };
        let path = self.resolve_at(dirfd, resolve_raw, false)?;
        if is_proc_path(&path) || is_devpts_path(&path) {
            return Err(Errno::Acces);
        }
        if self.fs.node_info(&path).is_some() {
            return Err(Errno::Exists);
        }
        let parent = self.require_dir_modify(parent_of(&path))?;
        if self.fs.entry_count() >= self.limits.max_files {
            return Err(Errno::NoSpc);
        }
        let now = self.now_timestamp()?;
        let raw_mode = (args[2] as u32) & MODE_MASK;
        let umask = self.active_process().umask & 0o777;
        let mode = (raw_mode & DIR_MODE_MASK) & !umask;
        let meta = self.new_child_meta(&parent, mode, true, now);
        match self.fs.create_dir_at(&path, meta, now) {
            Ok(()) => Ok(0),
            Err(FsError::Exists) => Err(Errno::Exists),
            Err(err) => Err(fs_errno(err)),
        }
    }

    fn sys_unlinkat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw = read_path(mem, args[1])?;
        if raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let flags = args[2];
        if flags & !AT_REMOVEDIR != 0 {
            return Err(Errno::Inval);
        }
        let trailing_slash = raw_has_trailing_slash(&raw);
        let path = self.resolve_at(dirfd, &raw, false)?;
        if is_proc_path(&path) || is_devpts_path(&path) {
            return Err(Errno::Acces);
        }
        if trailing_slash {
            let stripped = raw.trim_end_matches('/');
            if let Ok(unfollowed) = self.resolve_at(dirfd, stripped, false) {
                if self
                    .fs
                    .node_info(&unfollowed)
                    .is_some_and(|info| info.kind == FileKind::Symlink)
                {
                    return Err(Errno::NotDir);
                }
            }
        }
        if path == "/" || path == "/tmp" {
            // /tmp is a base directory of the sandbox; keep it present.
            return Err(if flags & AT_REMOVEDIR != 0 {
                Errno::Busy
            } else {
                Errno::IsDir
            });
        }
        let victim = self.fs.node_info(&path).ok_or(Errno::NoEnt)?;
        let parent = self.require_dir_modify(parent_of(&path))?;
        if self.sticky_forbids(&parent, Some(&victim)) {
            return Err(Errno::Perm);
        }
        let now = self.now_timestamp()?;
        if flags & AT_REMOVEDIR != 0 {
            self.fs.remove_dir_at(&path, now).map_err(fs_errno)?;
        } else {
            self.fs.unlink_file_at(&path, now).map_err(fs_errno)?;
        }
        self.bump_fs_generation();
        Ok(0)
    }

    fn sys_ftruncate(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let length = args[1] as i64;
        if length < 0 {
            return Err(Errno::Inval);
        }
        let path = match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::File(file) => {
                if !file.access.can_write() {
                    return Err(Errno::Inval);
                }
                file.path.clone()
            }
            FdEntry::Dir(_) => return Err(Errno::IsDir),
            FdEntry::CharDevice(_)
            | FdEntry::Pty { .. }
            | FdEntry::ProcFile(_)
            | FdEntry::Socket { .. }
            | FdEntry::NetSocket { .. } => {
                return Err(Errno::Inval);
            }
            FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::PipeRead { .. }
            | FdEntry::PipeWrite { .. }
            | FdEntry::EventFd { .. }
            | FdEntry::TimerFd { .. }
            | FdEntry::Epoll { .. } => return Err(Errno::Inval),
        };
        let now = self.now_timestamp()?;
        self.fs
            .set_len_at(
                &path,
                length as u64,
                self.limits.max_file_bytes,
                self.limits.max_fs_bytes,
                now,
            )
            .map_err(fs_errno)?;
        self.bump_fs_generation();
        self.clear_privileged_bits_after_write(&path, now)?;
        Ok(0)
    }

    fn sys_faccessat(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        check_flags: bool,
    ) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw = read_path(mem, args[1])?;
        let mode = args[2];
        if mode & !7 != 0 {
            return Err(Errno::Inval);
        }
        let flags = if check_flags { args[3] } else { 0 };
        let allowed = AT_SYMLINK_NOFOLLOW | AT_EACCESS | AT_EMPTY_PATH;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let path = if raw.is_empty() {
            if flags & AT_EMPTY_PATH != 0 {
                let Some(path) = self.fd_or_cwd_path(dirfd)? else {
                    return Err(Errno::NoEnt);
                };
                path
            } else {
                return Err(Errno::NoEnt);
            }
        } else {
            self.resolve_at_with_context(
                dirfd,
                &raw,
                flags & AT_SYMLINK_NOFOLLOW == 0,
                flags & AT_EACCESS == 0,
            )?
        };
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        let info = if is_proc_path(&path) && follow {
            if let Some(info) = self.proc_fd_link_info(&path)? {
                info
            } else {
                self.proc_node_info(&path)?.ok_or(Errno::NoEnt)?
            }
        } else {
            self.path_node_info(&path)?.ok_or(Errno::NoEnt)?
        };
        let credentials = self.active_credentials();
        let context = if flags & AT_EACCESS != 0 {
            credentials.effective_access()
        } else {
            credentials.real_access()
        };
        if may_access(&info, &context, mode as u8) {
            Ok(0)
        } else {
            Err(Errno::Acces)
        }
    }

    fn sys_chdir(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let raw = read_path(mem, args[0])?;
        if raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let path = self.resolve_at(AT_FDCWD as i32, &raw, true)?;
        let info = self.path_node_info(&path)?.ok_or(Errno::NoEnt)?;
        if info.kind != FileKind::Dir {
            return Err(Errno::NotDir);
        }
        self.require_access_info(&info, MAY_EXEC)?;
        self.active_process_mut().cwd = path;
        Ok(0)
    }

    fn sys_fchdir(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let path = match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::Dir(dir) => dir.path.clone(),
            FdEntry::File(_)
            | FdEntry::PipeRead { .. }
            | FdEntry::PipeWrite { .. }
            | FdEntry::EventFd { .. }
            | FdEntry::TimerFd { .. }
            | FdEntry::Epoll { .. }
            | FdEntry::CharDevice(_)
            | FdEntry::Pty { .. }
            | FdEntry::ProcFile(_)
            | FdEntry::Socket { .. }
            | FdEntry::NetSocket { .. } => return Err(Errno::NotDir),
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => return Err(Errno::BadF),
        };
        let info = self.path_node_info(&path)?.ok_or(Errno::NoEnt)?;
        if info.kind != FileKind::Dir {
            return Err(Errno::NotDir);
        }
        self.require_access_info(&info, MAY_EXEC)?;
        self.active_process_mut().cwd = path;
        Ok(0)
    }

    fn apply_chmod(&mut self, path: &str, requested: u32, now: Timestamp) -> Result<(), Errno> {
        if is_proc_path(path) || is_devpts_path(path) {
            return Err(Errno::Acces);
        }
        let info = self.fs.node_info(path).ok_or(Errno::NoEnt)?;
        let credentials = self.active_credentials();
        if !credentials.owns_inode(info.uid) {
            return Err(Errno::Perm);
        }
        let mode = credentials.chmod_mode(requested, info.gid);
        self.fs.set_mode(path, mode, now).map_err(fs_errno)?;
        Ok(())
    }

    fn sys_fchmod(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let Some(path) = self.fd_target_path(fd)? else {
            return Ok(0);
        };
        let now = self.now_timestamp()?;
        self.apply_chmod(&path, (args[1] as u32) & MODE_MASK, now)?;
        Ok(0)
    }

    fn sys_fchmodat(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        with_flags: bool,
    ) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let flags = if with_flags { args[3] } else { 0 };
        if with_flags && flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
            return Err(Errno::Inval);
        }
        let raw = read_path(mem, args[1])?;
        let nofollow = with_flags && flags & AT_SYMLINK_NOFOLLOW != 0;
        let path = if raw.is_empty() {
            if with_flags && flags & AT_EMPTY_PATH != 0 {
                let Some(path) = self.fd_or_cwd_path(dirfd)? else {
                    return Ok(0);
                };
                path
            } else {
                return Err(Errno::NoEnt);
            }
        } else {
            let path = self.resolve_at(dirfd, &raw, !nofollow)?;
            if nofollow
                && self
                    .path_node_info(&path)?
                    .is_some_and(|info| info.kind == FileKind::Symlink)
            {
                // Linux filesystems do not support changing symlink modes.
                return Err(Errno::NotSup);
            }
            path
        };
        let now = self.now_timestamp()?;
        self.apply_chmod(&path, (args[2] as u32) & MODE_MASK, now)?;
        Ok(0)
    }

    fn sys_fchownat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let flags = args[4];
        let allowed = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let raw = read_path(mem, args[1])?;
        let path = if raw.is_empty() {
            if flags & AT_EMPTY_PATH != 0 {
                let Some(path) = self.fd_or_cwd_path(dirfd)? else {
                    return Ok(0);
                };
                path
            } else {
                return Err(Errno::NoEnt);
            }
        } else {
            self.resolve_at(dirfd, &raw, flags & AT_SYMLINK_NOFOLLOW == 0)?
        };
        let uid = owner_from_arg(args[2]);
        let gid = owner_from_arg(args[3]);
        let now = self.now_timestamp()?;
        self.apply_chown(&path, uid, gid, now)?;
        Ok(0)
    }

    fn apply_chown(
        &mut self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
        now: Timestamp,
    ) -> Result<(), Errno> {
        if is_proc_path(path) || is_devpts_path(path) {
            return Err(Errno::Acces);
        }
        let info = self.fs.node_info(path).ok_or(Errno::NoEnt)?;
        let credentials = self.active_credentials();
        let privileged = credentials.is_privileged();
        if !privileged {
            if !credentials.owns_inode(info.uid) {
                return Err(Errno::Perm);
            }
            if let Some(new_uid) = uid {
                if new_uid != info.uid {
                    return Err(Errno::Perm);
                }
            }
            if let Some(new_gid) = gid {
                if new_gid != info.gid && !credentials.in_group_fs(new_gid) {
                    return Err(Errno::Perm);
                }
            }
        }
        let new_mode = if info.kind == FileKind::Dir {
            info.mode
        } else {
            credentials.strip_chown_privilege_bits(info.mode, info.gid)
        };
        self.fs.set_owner(path, uid, gid, now).map_err(fs_errno)?;
        if new_mode != info.mode {
            self.fs.set_mode(path, new_mode, now).map_err(fs_errno)?;
        }
        Ok(())
    }

    fn sys_fchown(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let Some(path) = self.fd_target_path(fd)? else {
            return Ok(0);
        };
        let uid = owner_from_arg(args[1]);
        let gid = owner_from_arg(args[2]);
        let now = self.now_timestamp()?;
        self.apply_chown(&path, uid, gid, now)?;
        Ok(0)
    }

    fn sys_read(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        match self.do_read(fd, args[1], args[2], mem)? {
            IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
            IoOutcome::Blocked(reason) => {
                self.set_blocked_reason(reason);
                Ok(SyscallReply::Blocked)
            }
        }
    }

    fn sys_write(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        match self.do_write(fd, args[1], args[2], mem)? {
            IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
            IoOutcome::Blocked(reason) => {
                self.set_blocked_reason(reason);
                Ok(SyscallReply::Blocked)
            }
        }
    }

    fn do_read(
        &mut self,
        fd: u32,
        buf: u64,
        count: u64,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        enum Plan {
            Stdin,
            File {
                path: String,
                offset: u64,
            },
            ProcFile {
                path: String,
                offset: u64,
            },
            CharDevice {
                path: String,
            },
            Pty {
                id: u64,
                side: PtySide,
                nonblock: bool,
            },
            PipeRead {
                id: u64,
                nonblock: bool,
            },
            EventFd {
                id: u64,
            },
            TimerFd {
                id: u64,
            },
            Socket {
                id: u64,
            },
            NetSocket {
                id: u64,
            },
        }
        let plan = match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::Stdin => Plan::Stdin,
            FdEntry::File(file) => {
                if !file.access.can_read() {
                    return Err(Errno::BadF);
                }
                Plan::File {
                    path: file.path.clone(),
                    offset: file.offset,
                }
            }
            FdEntry::PipeRead { id, nonblock } => Plan::PipeRead {
                id: *id,
                nonblock: *nonblock,
            },
            FdEntry::EventFd { id } => Plan::EventFd { id: *id },
            FdEntry::TimerFd { id } => Plan::TimerFd { id: *id },
            FdEntry::Socket { id } => Plan::Socket { id: *id },
            FdEntry::NetSocket { id } => Plan::NetSocket { id: *id },
            FdEntry::ProcFile(file) => Plan::ProcFile {
                path: file.path.clone(),
                offset: file.offset,
            },
            FdEntry::CharDevice(device) => {
                if !device.access.can_read() {
                    return Err(Errno::BadF);
                }
                Plan::CharDevice {
                    path: device.path.clone(),
                }
            }
            FdEntry::Pty {
                id,
                side,
                access,
                nonblock,
            } => {
                if !access.can_read() {
                    return Err(Errno::BadF);
                }
                Plan::Pty {
                    id: *id,
                    side: *side,
                    nonblock: *nonblock,
                }
            }
            FdEntry::Dir(_) => return Err(Errno::IsDir),
            FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::PipeWrite { .. }
            | FdEntry::Epoll { .. } => return Err(Errno::BadF),
        };
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        match plan {
            Plan::Socket { id } => self.socket_recv_io(id, buf, count, 0, 0, 0, mem),
            Plan::NetSocket { id } => self.net_socket_recv_io(id, buf, count, 0, 0, 0, mem),
            Plan::Stdin => {
                let start = usize::try_from(self.stdin_offset.min(self.stdin.len() as u64))
                    .unwrap_or(self.stdin.len());
                let available = self.stdin.len() - start;
                let take = want.min(available);
                let data = self.stdin[start..start + take].to_vec();
                mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                self.stdin_offset += take as u64;
                Ok(IoOutcome::Done(take as u64))
            }
            Plan::File { path, offset } => {
                let data = self
                    .fs
                    .read_at(&path, offset, want)
                    .ok_or(Errno::NoEnt)?
                    .to_vec();
                mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                if let Some(FdEntry::File(file)) = self.active_process_mut().fds.get_mut(&fd) {
                    file.offset = offset + data.len() as u64;
                }
                Ok(IoOutcome::Done(data.len() as u64))
            }
            Plan::ProcFile { path, offset } => {
                let want = want.min(MAX_IO_CHUNK);
                let data = self.proc_read_file(&path)?;
                let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
                let slice = if offset_usize >= data.len() {
                    &[][..]
                } else {
                    &data[offset_usize..offset_usize + want.min(data.len() - offset_usize)]
                };
                mem.write(buf, slice).map_err(|_| Errno::Fault)?;
                if let Some(FdEntry::ProcFile(file)) = self.active_process_mut().fds.get_mut(&fd) {
                    file.offset = offset.saturating_add(slice.len() as u64);
                }
                Ok(IoOutcome::Done(slice.len() as u64))
            }
            Plan::CharDevice { path } => {
                let info = self.fs.node_info(&path).ok_or(Errno::NoEnt)?;
                if info.kind != FileKind::CharDevice {
                    return Err(Errno::NoDev);
                }
                let device = info.device.ok_or(Errno::NoDev)?;
                match device.kind() {
                    Some(CharDeviceKind::Null) => Ok(IoOutcome::Done(0)),
                    Some(CharDeviceKind::Zero | CharDeviceKind::Full) => {
                        let want = count.min(MAX_IO_CHUNK as u64) as usize;
                        if want == 0 {
                            return Ok(IoOutcome::Done(0));
                        }
                        let zeros = vec![0u8; want];
                        mem.write(buf, &zeros).map_err(|_| Errno::Fault)?;
                        Ok(IoOutcome::Done(want as u64))
                    }
                    Some(CharDeviceKind::Random | CharDeviceKind::Urandom) => {
                        let want =
                            count.min(MAX_IO_CHUNK as u64).min(MAX_RANDOM_CHUNK as u64) as usize;
                        if want == 0 {
                            return Ok(IoOutcome::Done(0));
                        }
                        let mut state = self.rng;
                        let mut bytes = vec![0u8; want];
                        let mut offset = 0usize;
                        while offset < want {
                            let word = splitmix_next(&mut state).to_le_bytes();
                            let chunk = (want - offset).min(8);
                            bytes[offset..offset + chunk].copy_from_slice(&word[..chunk]);
                            offset += chunk;
                        }
                        mem.write(buf, &bytes).map_err(|_| Errno::Fault)?;
                        self.rng = state;
                        Ok(IoOutcome::Done(want as u64))
                    }
                    Some(CharDeviceKind::Tty) | None => Err(Errno::NoXio),
                }
            }
            Plan::Pty { id, side, nonblock } => {
                if count == 0 {
                    return Ok(IoOutcome::Done(0));
                }
                let pty = self.ptys.get(&id).ok_or(Errno::BadF)?;
                let plan = pty.plan_read(side, want);
                match plan {
                    PtyReadPlan::Empty => {
                        if nonblock {
                            Err(Errno::Again)
                        } else {
                            Ok(IoOutcome::Blocked(BlockReason::PtyRead { pty: id, side }))
                        }
                    }
                    PtyReadPlan::Eof { .. } => {
                        let _ = self
                            .ptys
                            .get_mut(&id)
                            .ok_or(Errno::BadF)?
                            .commit_read(side, plan);
                        Ok(IoOutcome::Done(0))
                    }
                    PtyReadPlan::Data(n) => {
                        let data = match side {
                            PtySide::Master => pty.output[..n].to_vec(),
                            PtySide::Slave => pty.input[..n].to_vec(),
                        };
                        mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                        let _ = self
                            .ptys
                            .get_mut(&id)
                            .ok_or(Errno::BadF)?
                            .commit_read(side, plan);
                        Ok(IoOutcome::Done(n as u64))
                    }
                }
            }
            Plan::PipeRead { id, nonblock } => {
                if count == 0 {
                    return Ok(IoOutcome::Done(0));
                }
                let Some(pipe) = self.pipes.get(&id) else {
                    return Ok(IoOutcome::Done(0));
                };
                if pipe.buffer.is_empty() {
                    if pipe.writers == 0 {
                        return Ok(IoOutcome::Done(0));
                    }
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::PipeRead { pipe: id }));
                }
                let take = want.min(pipe.buffer.len());
                let data = pipe.buffer[..take].to_vec();
                mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    pipe.buffer.drain(..take);
                }
                Ok(IoOutcome::Done(take as u64))
            }
            Plan::EventFd { id } => {
                if count < 8 {
                    return Err(Errno::Inval);
                }
                let Some(eventfd) = self.eventfds.get(&id) else {
                    return Err(Errno::BadF);
                };
                let (counter, semaphore, nonblock) =
                    (eventfd.counter, eventfd.semaphore, eventfd.nonblock);
                if counter == 0 {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::EventFdRead { eventfd: id }));
                }
                let returned = if semaphore { 1u64 } else { counter };
                mem.write(buf, &returned.to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
                if let Some(eventfd) = self.eventfds.get_mut(&id) {
                    if semaphore {
                        eventfd.counter -= 1;
                    } else {
                        eventfd.counter = 0;
                    }
                }
                Ok(IoOutcome::Done(8))
            }
            Plan::TimerFd { id } => {
                if count < 8 {
                    return Err(Errno::Inval);
                }
                let Some(timer) = self.timerfds.get(&id) else {
                    return Err(Errno::BadF);
                };
                if timer.ticks == 0 {
                    if timer.nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::TimerFdRead { timerfd: id }));
                }
                let ticks = self.timerfds.get_mut(&id).map_or(0, TimerFd::take_ticks);
                mem.write(buf, &ticks.to_le_bytes())
                    .map_err(|_| Errno::Fault)?;
                Ok(IoOutcome::Done(8))
            }
        }
    }

    fn do_write(
        &mut self,
        fd: u32,
        buf: u64,
        count: u64,
        mem: &mut GuestMemory,
    ) -> Result<IoOutcome, Errno> {
        enum Plan {
            Stream(bool),
            File {
                path: String,
                offset: u64,
                append: bool,
            },
            PipeWrite {
                id: u64,
                nonblock: bool,
            },
            EventFd {
                id: u64,
            },
            CharDevice {
                path: String,
            },
            Pty {
                id: u64,
                side: PtySide,
                nonblock: bool,
            },
            Socket {
                id: u64,
            },
            NetSocket {
                id: u64,
            },
        }
        let plan = match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::Stdin => return Err(Errno::BadF),
            FdEntry::Stdout => Plan::Stream(true),
            FdEntry::Stderr => Plan::Stream(false),
            FdEntry::File(file) => {
                if !file.access.can_write() {
                    return Err(Errno::BadF);
                }
                Plan::File {
                    path: file.path.clone(),
                    offset: file.offset,
                    append: file.append,
                }
            }
            FdEntry::PipeWrite { id, nonblock } => Plan::PipeWrite {
                id: *id,
                nonblock: *nonblock,
            },
            FdEntry::EventFd { id } => Plan::EventFd { id: *id },
            FdEntry::Socket { id } => Plan::Socket { id: *id },
            FdEntry::NetSocket { id } => Plan::NetSocket { id: *id },
            FdEntry::CharDevice(device) => {
                if !device.access.can_write() {
                    return Err(Errno::BadF);
                }
                Plan::CharDevice {
                    path: device.path.clone(),
                }
            }
            FdEntry::Pty {
                id,
                side,
                access,
                nonblock,
            } => {
                if !access.can_write() {
                    return Err(Errno::BadF);
                }
                Plan::Pty {
                    id: *id,
                    side: *side,
                    nonblock: *nonblock,
                }
            }
            FdEntry::TimerFd { .. } => return Err(Errno::Inval),
            FdEntry::ProcFile(_)
            | FdEntry::Dir(_)
            | FdEntry::PipeRead { .. }
            | FdEntry::Epoll { .. } => {
                return Err(Errno::BadF);
            }
        };
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        match plan {
            Plan::Socket { id } => self.socket_send_io(id, buf, count, 0, 0, 0, mem),
            Plan::NetSocket { id } => self.net_socket_send_io(id, buf, count, 0, 0, 0, mem),
            Plan::Stream(is_stdout) => {
                if count == 0 {
                    return Ok(IoOutcome::Done(0));
                }
                let used = self.stdout.len().saturating_add(self.stderr.len());
                let available = self.limits.max_output_bytes.saturating_sub(used);
                if available == 0 {
                    return Err(Errno::NoSpc);
                }
                let take = want.min(available);
                let data = mem.read(buf, take).map_err(|_| Errno::Fault)?;
                if is_stdout {
                    self.stdout.extend_from_slice(&data);
                } else {
                    self.stderr.extend_from_slice(&data);
                }
                Ok(IoOutcome::Done(take as u64))
            }
            Plan::File {
                path,
                offset,
                append,
            } => {
                let data = mem.read(buf, want).map_err(|_| Errno::Fault)?;
                let write_offset = if append {
                    self.fs.file_len(&path).ok_or(Errno::NoEnt)?
                } else {
                    offset
                };
                let now = self.now_timestamp()?;
                let written = self
                    .fs
                    .write_at_time(
                        &path,
                        write_offset,
                        &data,
                        self.limits.max_file_bytes,
                        self.limits.max_fs_bytes,
                        now,
                    )
                    .map_err(fs_errno)?;
                if let Some(FdEntry::File(file)) = self.active_process_mut().fds.get_mut(&fd) {
                    file.offset = write_offset + written as u64;
                }
                if written > 0 {
                    self.bump_fs_generation();
                    self.clear_privileged_bits_after_write(&path, now)?;
                }
                Ok(IoOutcome::Done(written as u64))
            }
            Plan::CharDevice { path } => {
                let info = self.fs.node_info(&path).ok_or(Errno::NoEnt)?;
                if info.kind != FileKind::CharDevice {
                    return Err(Errno::NoDev);
                }
                let device = info.device.ok_or(Errno::NoDev)?;
                match device.kind() {
                    Some(CharDeviceKind::Null | CharDeviceKind::Zero) => {
                        let want = count.min(MAX_IO_CHUNK as u64);
                        Ok(IoOutcome::Done(want))
                    }
                    Some(CharDeviceKind::Full) => Err(Errno::NoSpc),
                    Some(CharDeviceKind::Random | CharDeviceKind::Urandom) => {
                        let want = count.min(MAX_IO_CHUNK as u64) as usize;
                        if want == 0 {
                            return Ok(IoOutcome::Done(0));
                        }
                        let _ = mem.read(buf, want).map_err(|_| Errno::Fault)?;
                        Ok(IoOutcome::Done(want as u64))
                    }
                    Some(CharDeviceKind::Tty) | None => Err(Errno::NoXio),
                }
            }
            Plan::Pty { id, side, nonblock } => {
                if count == 0 {
                    return Ok(IoOutcome::Done(0));
                }
                let pty = self.ptys.get(&id).ok_or(Errno::BadF)?;
                match side {
                    PtySide::Master => {
                        if !pty.input_open || pty.slave_closed() {
                            return Err(Errno::Io);
                        }
                    }
                    PtySide::Slave => {
                        if !pty.master_exists() {
                            return Err(Errno::Io);
                        }
                    }
                }
                let data = mem.read(buf, want).map_err(|_| Errno::Fault)?;
                let (written, signals) = match side {
                    PtySide::Master => self
                        .ptys
                        .get_mut(&id)
                        .ok_or(Errno::BadF)?
                        .write_master(&data),
                    PtySide::Slave => {
                        let n = self
                            .ptys
                            .get_mut(&id)
                            .ok_or(Errno::BadF)?
                            .write_slave(&data);
                        (n, Vec::new())
                    }
                };
                if side == PtySide::Master {
                    self.deliver_pty_signals(id, &signals);
                }
                if written == 0 {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    let needed = self
                        .ptys
                        .get(&id)
                        .map_or(1, |pty| pty.write_needed(side, data.first().copied()));
                    return Ok(IoOutcome::Blocked(BlockReason::PtyWrite {
                        pty: id,
                        side,
                        needed,
                    }));
                }
                Ok(IoOutcome::Done(written as u64))
            }
            Plan::PipeWrite { id, nonblock } => {
                if count == 0 {
                    return Ok(IoOutcome::Done(0));
                }
                let Some(pipe) = self.pipes.get(&id) else {
                    self.active_thread_mut().signal.queue(SIGPIPE);
                    return Err(Errno::Pipe);
                };
                if pipe.readers == 0 {
                    self.active_thread_mut().signal.queue(SIGPIPE);
                    return Err(Errno::Pipe);
                }
                let free = pipe.free();
                let small_atomic = want <= 4096;
                if (small_atomic && free < want) || (!small_atomic && free == 0) {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    let needed = if small_atomic { want } else { 1 };
                    return Ok(IoOutcome::Blocked(BlockReason::PipeWrite {
                        pipe: id,
                        needed,
                    }));
                }
                let take = want.min(free);
                let data = mem.read(buf, take).map_err(|_| Errno::Fault)?;
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    pipe.buffer.extend_from_slice(&data);
                }
                Ok(IoOutcome::Done(take as u64))
            }
            Plan::EventFd { id } => {
                if count < 8 {
                    return Err(Errno::Inval);
                }
                let value = mem.read_u64(buf).map_err(|_| Errno::Fault)?;
                if value == u64::MAX {
                    return Err(Errno::Inval);
                }
                let Some(eventfd) = self.eventfds.get(&id) else {
                    return Err(Errno::BadF);
                };
                let (nonblock, can_write) = (eventfd.nonblock, eventfd.can_write(value));
                if !can_write {
                    if nonblock {
                        return Err(Errno::Again);
                    }
                    return Ok(IoOutcome::Blocked(BlockReason::EventFdWrite {
                        eventfd: id,
                        value,
                    }));
                }
                if let Some(eventfd) = self.eventfds.get_mut(&id) {
                    eventfd.counter = eventfd.counter.saturating_add(value);
                }
                Ok(IoOutcome::Done(8))
            }
        }
    }

    fn validate_fd(&self, fd: u32, for_write: bool) -> Result<(), Errno> {
        match self.active_process().fds.get(&fd) {
            None => Err(Errno::BadF),
            Some(FdEntry::File(file)) => {
                if (for_write && !file.access.can_write())
                    || (!for_write && !file.access.can_read())
                {
                    Err(Errno::BadF)
                } else {
                    Ok(())
                }
            }
            Some(FdEntry::Dir(_)) => {
                if for_write {
                    Err(Errno::BadF)
                } else {
                    Err(Errno::IsDir)
                }
            }
            Some(FdEntry::CharDevice(device)) => {
                if (for_write && !device.access.can_write())
                    || (!for_write && !device.access.can_read())
                {
                    Err(Errno::BadF)
                } else {
                    Ok(())
                }
            }
            Some(FdEntry::ProcFile(_)) => {
                if for_write {
                    Err(Errno::BadF)
                } else {
                    Ok(())
                }
            }
            Some(FdEntry::PipeRead { .. }) if for_write => Err(Errno::BadF),
            Some(FdEntry::PipeWrite { .. }) if !for_write => Err(Errno::BadF),
            Some(FdEntry::Stdin) if for_write => Err(Errno::BadF),
            Some(FdEntry::Stdout | FdEntry::Stderr) if !for_write => Err(Errno::BadF),
            Some(FdEntry::Epoll { .. }) => Err(Errno::BadF),
            Some(FdEntry::EventFd { .. } | FdEntry::TimerFd { .. }) => Ok(()),
            Some(_) => Ok(()),
        }
    }

    fn sys_readv(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.validate_fd(fd, false)?;
        let count = iovec_count(args[2])?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            let outcome = self.net_socket_readv_io(id, args[1], count, mem)?;
            return match outcome {
                IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
                IoOutcome::Blocked(reason) => {
                    self.set_blocked_reason(reason);
                    Ok(SyscallReply::Blocked)
                }
            };
        }
        if let Some(FdEntry::Socket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            let packet = self
                .sockets
                .get(&id)
                .is_some_and(|socket| socket.kind != crate::socket::SocketKind::Stream);
            if packet {
                let outcome = self.socket_readv_packet_io(id, args[1], count, mem)?;
                return match outcome {
                    IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
                    IoOutcome::Blocked(reason) => {
                        self.set_blocked_reason(reason);
                        Ok(SyscallReply::Blocked)
                    }
                };
            }
        }
        if let Some(FdEntry::TimerFd { id }) = self.active_process().fds.get(&fd) {
            let timer_id = *id;
            let mut total_bytes = 0u64;
            for idx in 0..count {
                let (_, len) = read_iovec(mem, args[1], idx)?;
                total_bytes = total_bytes.saturating_add(len);
            }
            if total_bytes < 8 {
                return Err(Errno::Inval);
            }
            let Some(timer) = self.timerfds.get(&timer_id) else {
                return Err(Errno::BadF);
            };
            if timer.ticks == 0 {
                if timer.nonblock {
                    return Err(Errno::Again);
                }
                self.set_blocked_reason(BlockReason::TimerFdRead { timerfd: timer_id });
                return Ok(SyscallReply::Blocked);
            }
            let ticks = self
                .timerfds
                .get_mut(&timer_id)
                .map_or(0, TimerFd::take_ticks)
                .to_le_bytes();
            let mut written = 0usize;
            for idx in 0..count {
                if written >= 8 {
                    break;
                }
                let (base, len) = read_iovec(mem, args[1], idx)?;
                let take = usize::try_from(len.min((8 - written) as u64)).unwrap_or(0);
                if take > 0 {
                    mem.write(base, &ticks[written..written + take])
                        .map_err(|_| Errno::Fault)?;
                    written += take;
                }
            }
            return Ok(SyscallReply::Value(8));
        }
        let mut total = 0u64;
        for idx in 0..count {
            let (base, len) = read_iovec(mem, args[1], idx)?;
            if len == 0 {
                continue;
            }
            let remaining = (MAX_IO_CHUNK as u64).saturating_sub(total);
            if remaining == 0 {
                break;
            }
            let request_len = len.min(remaining);
            match self.do_read(fd, base, request_len, mem) {
                Ok(IoOutcome::Done(0)) => break,
                Ok(IoOutcome::Done(n)) => {
                    total = total.saturating_add(n);
                    if n < request_len || total >= MAX_IO_CHUNK as u64 {
                        break;
                    }
                }
                Ok(IoOutcome::Blocked(reason)) => {
                    if total > 0 {
                        return Ok(SyscallReply::Value(total));
                    }
                    self.set_blocked_reason(reason);
                    return Ok(SyscallReply::Blocked);
                }
                Err(err) => {
                    if total > 0 {
                        return Ok(SyscallReply::Value(total));
                    }
                    return Err(err);
                }
            }
        }
        Ok(SyscallReply::Value(total))
    }

    fn sys_writev(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<SyscallReply, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.validate_fd(fd, true)?;
        let count = iovec_count(args[2])?;
        if let Some(FdEntry::NetSocket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            let outcome = self.net_socket_writev_io(id, args[1], count, mem)?;
            return match outcome {
                IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
                IoOutcome::Blocked(reason) => {
                    self.set_blocked_reason(reason);
                    Ok(SyscallReply::Blocked)
                }
            };
        }
        if let Some(FdEntry::Socket { id }) = self.active_process().fds.get(&fd) {
            let id = *id;
            let outcome = self.socket_writev_io(id, args[1], count, mem)?;
            return match outcome {
                IoOutcome::Done(n) => Ok(SyscallReply::Value(n)),
                IoOutcome::Blocked(reason) => {
                    self.set_blocked_reason(reason);
                    Ok(SyscallReply::Blocked)
                }
            };
        }
        let mut total = 0u64;
        for idx in 0..count {
            let (base, len) = read_iovec(mem, args[1], idx)?;
            if len == 0 {
                continue;
            }
            let remaining = (MAX_IO_CHUNK as u64).saturating_sub(total);
            if remaining == 0 {
                break;
            }
            let request_len = len.min(remaining);
            match self.do_write(fd, base, request_len, mem) {
                Ok(IoOutcome::Done(0)) => break,
                Ok(IoOutcome::Done(n)) => {
                    total = total.saturating_add(n);
                    if n < request_len || total >= MAX_IO_CHUNK as u64 {
                        break;
                    }
                }
                Ok(IoOutcome::Blocked(reason)) => {
                    if total > 0 {
                        return Ok(SyscallReply::Value(total));
                    }
                    self.set_blocked_reason(reason);
                    return Ok(SyscallReply::Blocked);
                }
                Err(err) => {
                    if total > 0 {
                        return Ok(SyscallReply::Value(total));
                    }
                    return Err(err);
                }
            }
        }
        Ok(SyscallReply::Value(total))
    }

    fn sys_lseek(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if let Some(FdEntry::Pty { .. }) = self.active_process().fds.get(&fd) {
            return Err(Errno::SPipe);
        }
        if let Some(FdEntry::TimerFd { .. } | FdEntry::CharDevice(_)) =
            self.active_process().fds.get(&fd)
        {
            return Ok(0);
        }
        let offset = args[1] as i64;
        let whence = args[2];
        if let Some(FdEntry::Dir(dir)) = self.active_process().fds.get(&fd) {
            let base: i128 = match whence {
                0 => 0,
                1 => i128::from(dir.pos),
                _ => return Err(Errno::Inval),
            };
            let target = base + i128::from(offset);
            if target < 0 {
                return Err(Errno::Inval);
            }
            let pos = u64::try_from(target).map_err(|_| Errno::Overflow)?;
            if let Some(FdEntry::Dir(dir)) = self.active_process_mut().fds.get_mut(&fd) {
                dir.pos = pos;
            }
            return Ok(pos);
        }
        enum SeekTarget {
            File { path: String, offset: u64 },
            ProcFile { offset: u64 },
        }
        let target_state = match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::File(file) => SeekTarget::File {
                path: file.path.clone(),
                offset: file.offset,
            },
            FdEntry::ProcFile(file) => SeekTarget::ProcFile {
                offset: file.offset,
            },
            FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::PipeRead { .. }
            | FdEntry::PipeWrite { .. }
            | FdEntry::EventFd { .. }
            | FdEntry::TimerFd { .. }
            | FdEntry::Epoll { .. }
            | FdEntry::CharDevice(_)
            | FdEntry::Pty { .. }
            | FdEntry::Socket { .. }
            | FdEntry::NetSocket { .. } => return Err(Errno::SPipe),
            FdEntry::Dir(_) => unreachable!(),
        };
        let (base, is_proc) = match &target_state {
            SeekTarget::File { path, offset } => {
                let base = match whence {
                    0 => 0,
                    1 => i128::from(*offset),
                    2 => i128::from(self.fs.file_len(path).ok_or(Errno::NoEnt)?),
                    _ => return Err(Errno::Inval),
                };
                (base, false)
            }
            SeekTarget::ProcFile { offset } => {
                let base = match whence {
                    0 => 0,
                    1 => i128::from(*offset),
                    2 => return Err(Errno::Inval),
                    _ => return Err(Errno::Inval),
                };
                (base, true)
            }
        };
        let _ = is_proc;
        let target = base + i128::from(offset);
        if target < 0 {
            return Err(Errno::Inval);
        }
        let target = u64::try_from(target).map_err(|_| Errno::Overflow)?;
        match target_state {
            SeekTarget::File { .. } => {
                if let Some(FdEntry::File(file)) = self.active_process_mut().fds.get_mut(&fd) {
                    file.offset = target;
                }
            }
            SeekTarget::ProcFile { .. } => {
                if let Some(FdEntry::ProcFile(file)) = self.active_process_mut().fds.get_mut(&fd) {
                    file.offset = target;
                }
            }
        }
        Ok(target)
    }

    fn sys_getdents64(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let (path, mut pos) = match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::Dir(dir) => (dir.path.clone(), dir.pos),
            FdEntry::File(_)
            | FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::PipeRead { .. }
            | FdEntry::PipeWrite { .. }
            | FdEntry::EventFd { .. }
            | FdEntry::TimerFd { .. }
            | FdEntry::Epoll { .. }
            | FdEntry::CharDevice(_)
            | FdEntry::Pty { .. }
            | FdEntry::ProcFile(_)
            | FdEntry::Socket { .. }
            | FdEntry::NetSocket { .. } => {
                return Err(Errno::NotDir);
            }
        };
        let limit = args[2].min(MAX_IO_CHUNK as u64) as usize;
        let dir_info = self.path_node_info(&path)?.ok_or(Errno::NoEnt)?;
        let parent_ino = self
            .path_node_info(parent_of(&path))?
            .map_or(dir_info.ino, |info| info.ino);
        let children = if is_proc_path(&path) {
            self.proc_list_dir(&path)?.ok_or(Errno::NoEnt)?
        } else {
            self.fs.list_dir_with_ino(&path).ok_or(Errno::NoEnt)?
        };
        // Virtual entries first, then sorted children.
        let total_entries = 2usize.saturating_add(children.len());
        let mut out: Vec<u8> = Vec::new();
        while (pos as usize) < total_entries {
            let idx = pos as usize;
            let (name, kind, ino) = match idx {
                0 => (".".to_string(), FileKind::Dir, dir_info.ino),
                1 => ("..".to_string(), FileKind::Dir, parent_ino),
                n => {
                    let (name, kind, ino) = &children[n - 2];
                    (name.clone(), *kind, *ino)
                }
            };
            let name_bytes = name.as_bytes();
            let reclen = (19 + name_bytes.len() + 1 + 7) & !7;
            if out.len() + reclen > limit {
                if out.is_empty() {
                    return Err(Errno::Inval);
                }
                break;
            }
            let mut entry = vec![0u8; reclen];
            entry[0..8].copy_from_slice(&ino.to_le_bytes());
            entry[8..16].copy_from_slice(&((pos + 1) as i64).to_le_bytes());
            entry[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            entry[18] = match kind {
                FileKind::Dir => 4,
                FileKind::File => 8,
                FileKind::Symlink => 10,
                FileKind::CharDevice => 2,
                FileKind::Socket => 12,
            };
            entry[19..19 + name_bytes.len()].copy_from_slice(name_bytes);
            out.extend_from_slice(&entry);
            pos += 1;
        }
        mem.write(args[1], &out).map_err(|_| Errno::Fault)?;
        if let Some(FdEntry::Dir(dir)) = self.active_process_mut().fds.get_mut(&fd) {
            dir.pos = pos;
        }
        Ok(out.len() as u64)
    }

    fn sys_sendfile(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let out_fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let in_fd = u32::try_from(args[1]).map_err(|_| Errno::BadF)?;
        let offset_ptr = args[2];
        let count = args[3];
        if count == 0 {
            return Ok(0);
        }
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        let (in_path, mut in_offset) =
            match self.active_process().fds.get(&in_fd).ok_or(Errno::BadF)? {
                FdEntry::File(file) => {
                    if !file.access.can_read() {
                        return Err(Errno::BadF);
                    }
                    (file.path.clone(), file.offset)
                }
                FdEntry::Dir(_) => return Err(Errno::IsDir),
                FdEntry::CharDevice(_)
                | FdEntry::Pty { .. }
                | FdEntry::ProcFile(_)
                | FdEntry::Socket { .. }
                | FdEntry::NetSocket { .. } => {
                    return Err(Errno::Inval);
                }
                FdEntry::Stdin
                | FdEntry::Stdout
                | FdEntry::Stderr
                | FdEntry::PipeRead { .. }
                | FdEntry::PipeWrite { .. }
                | FdEntry::EventFd { .. }
                | FdEntry::TimerFd { .. }
                | FdEntry::Epoll { .. } => return Err(Errno::Inval),
            };
        if offset_ptr != 0 {
            in_offset = mem.read_u64(offset_ptr).map_err(|_| Errno::Fault)?;
        }
        let data = self
            .fs
            .read_at(&in_path, in_offset, want)
            .ok_or(Errno::NoEnt)?
            .to_vec();
        if data.is_empty() {
            return Ok(0);
        }
        enum Out {
            Stdout,
            Stderr,
            File {
                path: String,
                offset: u64,
                append: bool,
            },
        }
        let out = match self.active_process().fds.get(&out_fd).ok_or(Errno::BadF)? {
            FdEntry::Stdout => Out::Stdout,
            FdEntry::Stderr => Out::Stderr,
            FdEntry::File(file) => {
                if !file.access.can_write() {
                    return Err(Errno::BadF);
                }
                Out::File {
                    path: file.path.clone(),
                    offset: file.offset,
                    append: file.append,
                }
            }
            FdEntry::Dir(_)
            | FdEntry::Stdin
            | FdEntry::PipeRead { .. }
            | FdEntry::PipeWrite { .. }
            | FdEntry::EventFd { .. }
            | FdEntry::TimerFd { .. }
            | FdEntry::Epoll { .. }
            | FdEntry::CharDevice(_)
            | FdEntry::Pty { .. }
            | FdEntry::ProcFile(_)
            | FdEntry::Socket { .. }
            | FdEntry::NetSocket { .. } => return Err(Errno::BadF),
        };
        let written = match out {
            Out::Stdout => self.write_stream(&data, true)?,
            Out::Stderr => self.write_stream(&data, false)?,
            Out::File {
                path,
                offset,
                append,
            } => {
                let write_offset = if append {
                    self.fs.file_len(&path).ok_or(Errno::NoEnt)?
                } else {
                    offset
                };
                let now = self.now_timestamp()?;
                let n = self
                    .fs
                    .write_at_time(
                        &path,
                        write_offset,
                        &data,
                        self.limits.max_file_bytes,
                        self.limits.max_fs_bytes,
                        now,
                    )
                    .map_err(fs_errno)?;
                if let Some(FdEntry::File(file)) = self.active_process_mut().fds.get_mut(&out_fd) {
                    file.offset = write_offset + n as u64;
                }
                if n > 0 {
                    self.bump_fs_generation();
                    self.clear_privileged_bits_after_write(&path, now)?;
                }
                n
            }
        };
        let new_in_offset = in_offset + written as u64;
        if offset_ptr != 0 {
            mem.write_u64(offset_ptr, new_in_offset)
                .map_err(|_| Errno::Fault)?;
        } else if let Some(FdEntry::File(file)) = self.active_process_mut().fds.get_mut(&in_fd) {
            file.offset = new_in_offset;
        }
        Ok(written as u64)
    }

    fn write_stream(&mut self, data: &[u8], is_stdout: bool) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        let used = self.stdout.len().saturating_add(self.stderr.len());
        let available = self.limits.max_output_bytes.saturating_sub(used);
        if available == 0 {
            return Err(Errno::NoSpc);
        }
        let take = data.len().min(available);
        if is_stdout {
            self.stdout.extend_from_slice(&data[..take]);
        } else {
            self.stderr.extend_from_slice(&data[..take]);
        }
        Ok(take)
    }

    fn sys_symlinkat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let target = read_path(mem, args[0])?;
        if target.is_empty() {
            return Err(Errno::NoEnt);
        }
        let newdirfd = args[1] as u32 as i32;
        let raw_link = read_path(mem, args[2])?;
        if raw_link.is_empty() {
            return Err(Errno::NoEnt);
        }
        let trailing_slash = raw_has_trailing_slash(&raw_link);
        let resolve_raw = if trailing_slash {
            raw_link.trim_end_matches('/')
        } else {
            raw_link.as_str()
        };
        let path = self.resolve_at(newdirfd, resolve_raw, false)?;
        if is_proc_path(&path) || is_devpts_path(&path) {
            return Err(Errno::Acces);
        }
        if self.fs.node_info(&path).is_some() {
            return Err(Errno::Exists);
        }
        if trailing_slash {
            return Err(Errno::NoEnt);
        }
        let parent = self.require_dir_modify(parent_of(&path))?;
        if self.fs.entry_count() >= self.limits.max_files {
            return Err(Errno::NoSpc);
        }
        let now = self.now_timestamp()?;
        let meta = self.new_child_meta(&parent, crate::vfs::DEFAULT_SYMLINK_MODE, false, now);
        self.fs
            .create_symlink_at(&path, &target, meta, now)
            .map_err(fs_errno)?;
        Ok(0)
    }

    fn sys_linkat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let olddirfd = args[0] as u32 as i32;
        let old_raw = read_path(mem, args[1])?;
        let newdirfd = args[2] as u32 as i32;
        let new_raw = read_path(mem, args[3])?;
        let flags = args[4];
        let allowed = AT_SYMLINK_FOLLOW | AT_EMPTY_PATH;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let old_path = if old_raw.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(Errno::NoEnt);
            }
            let Some(path) = self.fd_or_cwd_path(olddirfd)? else {
                return Err(Errno::NoEnt);
            };
            path
        } else {
            let follow = flags & AT_SYMLINK_FOLLOW != 0;
            self.resolve_at(olddirfd, &old_raw, follow)?
        };
        if new_raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let new_trailing = raw_has_trailing_slash(&new_raw);
        let new_path = if new_trailing {
            let stripped = new_raw.trim_end_matches('/');
            let stripped_path = self.resolve_at(newdirfd, stripped, false)?;
            if is_proc_path(&stripped_path) || is_devpts_path(&stripped_path) {
                return Err(Errno::XDev);
            }
            if self.fs.node_info(&stripped_path).is_some() {
                return Err(Errno::Exists);
            }
            return Err(Errno::NoEnt);
        } else {
            self.resolve_at(newdirfd, &new_raw, false)?
        };
        if is_proc_path(&old_path)
            || is_proc_path(&new_path)
            || is_devpts_path(&old_path)
            || is_devpts_path(&new_path)
        {
            return Err(Errno::XDev);
        }
        let info = self.fs.node_info(&old_path).ok_or(Errno::NoEnt)?;
        // Linux's filename_create(new) runs before may_linkat(old): an existing
        // destination is EEXIST even when the source is a directory.
        if self.fs.node_info(&new_path).is_some() {
            return Err(Errno::Exists);
        }
        self.require_dir_modify(parent_of(&new_path))?;
        if matches!(info.kind, FileKind::Dir) {
            return Err(Errno::Perm);
        }
        if !self.link_source_allowed(&info) {
            return Err(Errno::Perm);
        }
        if self.fs.entry_count() >= self.limits.max_files {
            return Err(Errno::NoSpc);
        }
        let now = self.now_timestamp()?;
        self.fs.link(&old_path, &new_path, now).map_err(fs_errno)?;
        Ok(0)
    }

    fn sys_renameat(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        flags: Option<u64>,
    ) -> Result<u64, Errno> {
        let olddirfd = args[0] as u32 as i32;
        let old_raw = read_path(mem, args[1])?;
        let newdirfd = args[2] as u32 as i32;
        let new_raw = read_path(mem, args[3])?;
        if old_raw.is_empty() || new_raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let flags = flags.unwrap_or(0);
        if flags & !1 != 0 {
            return Err(Errno::Inval);
        }
        let old_trailing = raw_has_trailing_slash(&old_raw);
        let new_trailing = raw_has_trailing_slash(&new_raw);
        let old = self.resolve_at(olddirfd, &old_raw, false)?;
        let old_final_symlink = old_trailing
            && self
                .resolve_at(olddirfd, old_raw.trim_end_matches('/'), false)
                .ok()
                .and_then(|path| self.fs.node_info(&path))
                .is_some_and(|info| info.kind == FileKind::Symlink);
        let (new, new_missing_trailing) = if new_trailing {
            match self.resolve_at(newdirfd, &new_raw, false) {
                Ok(path) => (path, false),
                Err(Errno::NoEnt) => {
                    let stripped = new_raw.trim_end_matches('/');
                    (self.resolve_at(newdirfd, stripped, false)?, true)
                }
                Err(err) => return Err(err),
            }
        } else {
            (self.resolve_at(newdirfd, &new_raw, false)?, false)
        };
        if is_proc_path(&old) || is_proc_path(&new) || is_devpts_path(&old) || is_devpts_path(&new)
        {
            return Err(Errno::XDev);
        }
        if old_final_symlink {
            return Err(Errno::NotDir);
        }
        let noreplace = flags & 1 != 0;
        let old_victim = self.fs.node_info(&old).ok_or(Errno::NoEnt)?;
        if new_missing_trailing && old_victim.kind != FileKind::Dir {
            return Err(Errno::NotDir);
        }
        let old_parent = self.require_dir_modify(parent_of(&old))?;
        if self.sticky_forbids(&old_parent, Some(&old_victim)) {
            return Err(Errno::Perm);
        }
        let new_parent = self.require_dir_modify(parent_of(&new))?;
        if old_victim.kind == FileKind::Dir && parent_of(&old) != parent_of(&new) {
            self.require_access_info(&old_victim, MAY_WRITE)?;
        }
        if let Some(new_victim) = self.fs.node_info(&new) {
            if !noreplace && self.sticky_forbids(&new_parent, Some(&new_victim)) {
                return Err(Errno::Perm);
            }
        }
        let now = self.now_timestamp()?;
        self.fs
            .rename_at(&old, &new, noreplace, now)
            .map_err(fs_errno)?;
        self.bump_fs_generation();
        Ok(0)
    }

    fn sys_getres(
        &mut self,
        sysno: Sysno,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let (first, second, third) = match sysno {
            Sysno::Getresuid => {
                let creds = self.active_credentials();
                (creds.uid, creds.euid, creds.suid)
            }
            Sysno::Getresgid => {
                let creds = self.active_credentials();
                (creds.gid, creds.egid, creds.sgid)
            }
            _ => return Err(Errno::Inval),
        };
        let values = [first, second, third];
        for (pointer, value) in args[0..3].iter().zip(values.iter()) {
            mem.write(*pointer, &value.to_le_bytes())
                .map_err(|_| Errno::Fault)?;
        }
        Ok(0)
    }

    fn sys_set_identity(&mut self, sysno: Sysno, args: [u64; 6]) -> Result<u64, Errno> {
        let credentials = &mut self.active_thread_mut().credentials;
        let result = match sysno {
            Sysno::Setuid => credentials.set_uid(args[0] as u32),
            Sysno::Setgid => credentials.set_gid(args[0] as u32),
            Sysno::Setreuid => credentials.setreuid(args[0] as u32, args[1] as u32),
            Sysno::Setregid => credentials.setregid(args[0] as u32, args[1] as u32),
            Sysno::Setresuid => {
                credentials.setresuid(args[0] as u32, args[1] as u32, args[2] as u32)
            }
            Sysno::Setresgid => {
                credentials.setresgid(args[0] as u32, args[1] as u32, args[2] as u32)
            }
            Sysno::Setfsuid => return Ok(u64::from(credentials.setfsuid(args[0] as u32))),
            Sysno::Setfsgid => return Ok(u64::from(credentials.setfsgid(args[0] as u32))),
            _ => return Err(Errno::Inval),
        };
        result.map(|()| 0)
    }

    fn sys_getgroups(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let size = args[0] as u32 as i32;
        if size < 0 {
            return Err(Errno::Inval);
        }
        let mut groups = self.active_credentials().groups.clone();
        groups.sort_unstable();
        if size == 0 {
            return Ok(groups.len() as u64);
        }
        if (size as usize) < groups.len() {
            return Err(Errno::Inval);
        }
        if groups.is_empty() {
            return Ok(0);
        }
        if args[1] == 0 {
            return Err(Errno::Fault);
        }
        let mut bytes = Vec::with_capacity(groups.len().saturating_mul(4));
        for gid in groups {
            bytes.extend_from_slice(&gid.to_le_bytes());
        }
        mem.write(args[1], &bytes).map_err(|_| Errno::Fault)?;
        Ok((bytes.len() / 4) as u64)
    }

    fn sys_setgroups(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        if !self.active_credentials().is_privileged() {
            return Err(Errno::Perm);
        }
        if args[0] > MAX_SUPPLEMENTARY_GROUPS as u64 {
            return Err(Errno::Inval);
        }
        let count = args[0] as usize;
        let groups = if count == 0 {
            Vec::new()
        } else {
            if args[1] == 0 {
                return Err(Errno::Fault);
            }
            let raw = mem
                .read(args[1], count.saturating_mul(4))
                .map_err(|_| Errno::Fault)?;
            let mut groups = Vec::with_capacity(count);
            for chunk in raw.chunks_exact(4) {
                groups.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            groups
        };
        self.active_thread_mut().credentials.set_groups(groups)?;
        Ok(0)
    }

    fn sys_readlinkat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw = read_path(mem, args[1])?;
        if raw.is_empty() {
            return Err(Errno::NoEnt);
        }
        let bufsiz = usize::try_from(args[3]).map_err(|_| Errno::Inval)?;
        if bufsiz == 0 {
            return Err(Errno::Inval);
        }
        let path = self.resolve_at(dirfd, &raw, false)?;
        let target = if is_proc_path(&path) {
            self.proc_read_link(&path)?
        } else {
            self.fs.read_link(&path).map_err(fs_errno)?
        };
        let bytes = target.as_bytes();
        let take = bytes.len().min(bufsiz);
        mem.write(args[2], &bytes[..take])
            .map_err(|_| Errno::Fault)?;
        Ok(take as u64)
    }

    fn sys_newfstatat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let raw = read_path(mem, args[1])?;
        let flags = args[3];
        let allowed = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        if raw.is_empty() {
            if flags & AT_EMPTY_PATH != 0 {
                let fd = u32::try_from(dirfd).map_err(|_| Errno::BadF)?;
                return self.fstat_fd(fd, args[2], mem);
            }
            return Err(Errno::NoEnt);
        }
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        let path = self.resolve_at(dirfd, &raw, follow)?;
        let stat = if is_proc_path(&path) && follow {
            let now = Timestamp::from_unix_ns(self.clock_value(CLOCK_REALTIME)?);
            if let Some(stat) = self.proc_fd_link_stat(&path, now)? {
                stat
            } else {
                let info = self.proc_node_info(&path)?.ok_or(Errno::NoEnt)?;
                encode_stat(&info)
            }
        } else {
            let info = self.path_node_info(&path)?.ok_or(Errno::NoEnt)?;
            encode_stat(&info)
        };
        mem.write(args[2], &stat).map_err(|_| Errno::Fault)?;
        Ok(0)
    }

    fn sys_fstat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.fstat_fd(fd, args[1], mem)
    }

    fn fstat_fd(&self, fd: u32, buf: u64, mem: &mut GuestMemory) -> Result<u64, Errno> {
        let entry = self.active_process().fds.get(&fd).ok_or(Errno::BadF)?;
        let now = Timestamp::from_unix_ns(self.clock_value(CLOCK_REALTIME)?);
        let stat = match entry {
            FdEntry::File(file) => encode_stat(&self.fs.node_info(&file.path).ok_or(Errno::NoEnt)?),
            FdEntry::Dir(dir) => encode_stat(&self.path_node_info(&dir.path)?.ok_or(Errno::NoEnt)?),
            FdEntry::ProcFile(proc) => {
                encode_stat(&self.proc_node_info(&proc.path)?.ok_or(Errno::NoEnt)?)
            }
            FdEntry::CharDevice(device) => {
                encode_stat(&self.fs.node_info(&device.path).ok_or(Errno::NoEnt)?)
            }
            FdEntry::Pty { id, side, .. } => {
                let (major, minor, mode) = match side {
                    PtySide::Master => (
                        crate::pty::PTY_PTMX_MAJOR,
                        crate::pty::PTY_PTMX_MINOR,
                        0o666,
                    ),
                    PtySide::Slave => (
                        crate::pty::PTY_PTS_MAJOR,
                        u32::try_from(*id).unwrap_or(0),
                        0o620,
                    ),
                };
                let rdev = crate::vfs::DeviceId::new(major, minor)
                    .map_or(0, |device| u64::from(device.encode_rdev()));
                encode_stat_raw_with_rdev(
                    S_IFCHR | mode,
                    0x900u64 + *id * 2 + u64::from(*side == PtySide::Slave),
                    1,
                    GUEST_UID as u32,
                    GUEST_GID as u32,
                    0,
                    rdev,
                    now,
                    now,
                    now,
                )
            }
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => encode_stat_raw(
                0o010000 | 0o600,
                0x100u64 + u64::from(fd),
                1,
                GUEST_UID as u32,
                GUEST_GID as u32,
                0,
                now,
                now,
                now,
            ),
            FdEntry::PipeRead { id, .. } | FdEntry::PipeWrite { id, .. } => encode_stat_raw(
                0o010000 | 0o600,
                0x500u64 + *id,
                1,
                GUEST_UID as u32,
                GUEST_GID as u32,
                0,
                now,
                now,
                now,
            ),
            FdEntry::EventFd { id } | FdEntry::Epoll { id } => encode_stat_raw(
                S_IFREG | 0o600,
                0x200u64 + *id,
                1,
                GUEST_UID as u32,
                GUEST_GID as u32,
                0,
                now,
                now,
                now,
            ),
            FdEntry::TimerFd { id } => encode_stat_raw(
                S_IFREG | 0o600,
                0x300u64 + *id,
                1,
                GUEST_UID as u32,
                GUEST_GID as u32,
                0,
                now,
                now,
                now,
            ),
            FdEntry::Socket { id } => encode_stat_raw(
                S_IFSOCK | 0o777,
                0x700u64 + *id,
                1,
                GUEST_UID as u32,
                GUEST_GID as u32,
                0,
                now,
                now,
                now,
            ),
            FdEntry::NetSocket { id } => encode_stat_raw(
                S_IFSOCK | 0o777,
                0x800u64 + *id,
                1,
                GUEST_UID as u32,
                GUEST_GID as u32,
                0,
                now,
                now,
                now,
            ),
        };
        mem.write(buf, &stat).map_err(|_| Errno::Fault)?;
        Ok(0)
    }

    fn proc_fd_link_stat(
        &self,
        path: &str,
        now: Timestamp,
    ) -> Result<Option<[u8; STAT_SIZE]>, Errno> {
        let Some(node) = self.proc_lookup(path)? else {
            return Ok(None);
        };
        let ProcTarget::FdLink { pid, fd, .. } = node.target else {
            return Ok(None);
        };
        if !self.proc_can_inspect(pid) {
            return Err(Errno::Acces);
        }
        let Some(process) = self.processes.get(&pid) else {
            return Ok(None);
        };
        let Some(entry) = process.fds.get(&fd) else {
            return Ok(None);
        };
        if let FdEntry::Pty { id, side, .. } = entry {
            let (major, minor, mode) = match side {
                PtySide::Master => (
                    crate::pty::PTY_PTMX_MAJOR,
                    crate::pty::PTY_PTMX_MINOR,
                    0o666,
                ),
                PtySide::Slave => (
                    crate::pty::PTY_PTS_MAJOR,
                    u32::try_from(*id).unwrap_or(0),
                    0o620,
                ),
            };
            let rdev = crate::vfs::DeviceId::new(major, minor)
                .map_or(0, |device| u64::from(device.encode_rdev()));
            return Ok(Some(encode_stat_raw_with_rdev(
                S_IFCHR | mode,
                0x900u64 + *id * 2 + u64::from(*side == PtySide::Slave),
                1,
                node.uid,
                node.gid,
                0,
                rdev,
                now,
                now,
                now,
            )));
        }
        let (type_mode, ino) = match entry {
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => {
                (0o010000u32, 0x100u64 + u64::from(fd))
            }
            FdEntry::PipeRead { id, .. } | FdEntry::PipeWrite { id, .. } => {
                (0o010000u32, 0x500u64 + *id)
            }
            FdEntry::EventFd { id } | FdEntry::Epoll { id } => (S_IFREG, 0x200u64 + *id),
            FdEntry::TimerFd { id } => (S_IFREG, 0x300u64 + *id),
            FdEntry::Socket { id } => (S_IFSOCK, 0x700u64 + *id),
            FdEntry::NetSocket { id } => (S_IFSOCK, 0x800u64 + *id),
            FdEntry::File(_)
            | FdEntry::Dir(_)
            | FdEntry::CharDevice(_)
            | FdEntry::Pty { .. }
            | FdEntry::ProcFile(_) => {
                return Ok(None);
            }
        };
        Ok(Some(encode_stat_raw(
            type_mode | 0o600,
            ino,
            1,
            node.uid,
            node.gid,
            0,
            now,
            now,
            now,
        )))
    }

    fn sys_utimensat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        let path_ptr = args[1];
        let times_ptr = args[2];
        let flags = args[3];
        let now = self.now_timestamp()?;
        // Linux validates/copies the timespec pair first and returns immediately
        // for both-UTIME_OMIT before checking flags, the path, or the fd.
        let (atime_update, mtime_update) = if times_ptr == 0 {
            (
                TimeUpdate::Set {
                    ts: now,
                    explicit: false,
                },
                TimeUpdate::Set {
                    ts: now,
                    explicit: false,
                },
            )
        } else {
            let raw = mem.read(times_ptr, 32).map_err(|_| Errno::Fault)?;
            (
                parse_time_update(&raw[0..16], now)?,
                parse_time_update(&raw[16..32], now)?,
            )
        };
        if matches!(
            (atime_update, mtime_update),
            (TimeUpdate::Omit, TimeUpdate::Omit)
        ) {
            return Ok(0);
        }
        let allowed = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let operand = if path_ptr == 0 {
            // futimens(fd, times): Linux rejects any nonzero flags (including
            // AT_EMPTY_PATH) when pathname is NULL.
            if flags != 0 {
                return Err(Errno::Inval);
            }
            let fd = u32::try_from(dirfd).map_err(|_| Errno::BadF)?;
            self.fd_target_path(fd)?
        } else {
            let raw = read_path(mem, path_ptr)?;
            if raw.is_empty() {
                if flags & AT_EMPTY_PATH != 0 {
                    self.fd_or_cwd_path(dirfd)?
                } else {
                    return Err(Errno::NoEnt);
                }
            } else {
                Some(self.resolve_at(dirfd, &raw, flags & AT_SYMLINK_NOFOLLOW == 0)?)
            }
        };
        let Some(path) = operand else {
            return Ok(0);
        };
        if is_proc_path(&path) || is_devpts_path(&path) {
            return Err(Errno::Acces);
        }
        let any_explicit = matches!(atime_update, TimeUpdate::Set { explicit: true, .. })
            || matches!(mtime_update, TimeUpdate::Set { explicit: true, .. });
        let info = self.fs.node_info(&path).ok_or(Errno::NoEnt)?;
        let credentials = self.active_credentials();
        let owner = credentials.owns_inode(info.uid);
        if any_explicit {
            if !owner {
                return Err(Errno::Perm);
            }
        } else if !owner && !self.may_access_info(&info, MAY_WRITE) {
            return Err(Errno::Acces);
        }
        let atime = match atime_update {
            TimeUpdate::Set { ts, .. } => Some(ts),
            TimeUpdate::Omit => None,
        };
        let mtime = match mtime_update {
            TimeUpdate::Set { ts, .. } => Some(ts),
            TimeUpdate::Omit => None,
        };
        self.fs
            .set_times(&path, atime, mtime, now)
            .map_err(fs_errno)?;
        Ok(0)
    }

    // -----------------------------------------------------------------
    // Memory
    // -----------------------------------------------------------------

    fn sys_brk(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        total_pages: usize,
    ) -> Result<u64, Errno> {
        let requested = args[0];
        let old = self.active_process().heap_end;
        if requested == 0 || requested < self.active_process().heap_start || requested == old {
            return Ok(old);
        }
        if requested > old {
            if requested > MMAP_BASE {
                return Ok(old);
            }
            let Some(new_mapped_end) = align_up_page(requested) else {
                return Ok(old);
            };
            if new_mapped_end > self.active_process().heap_mapped_end {
                let pages =
                    (new_mapped_end - self.active_process().heap_mapped_end) / PAGE_SIZE_U64;
                let Ok(pages) = usize::try_from(pages) else {
                    return Ok(old);
                };
                if pages > self.limits.max_guest_pages
                    || total_pages.saturating_add(pages) > self.limits.max_guest_pages
                {
                    return Ok(old);
                }
                let old_mapped = self.active_process().heap_mapped_end;
                let Ok(len) = usize::try_from(new_mapped_end - old_mapped) else {
                    return Ok(old);
                };
                let mut new_regions = self.active_process().vm_regions.clone();
                if !vm_insert_region(
                    &mut new_regions,
                    VmRegion {
                        start: old_mapped,
                        end: new_mapped_end,
                        prot: Prot::READ_WRITE,
                        offset: 0,
                        name: "[heap]".to_string(),
                        shared: false,
                        file_inode: None,
                        may_write: true,
                    },
                ) {
                    return Ok(old);
                }
                if mem.map(old_mapped, len, Prot::READ_WRITE).is_err() {
                    return Ok(old);
                }
                let process = self.active_process_mut();
                process.vm_regions = new_regions;
                process.heap_mapped_end = new_mapped_end;
            }
            self.active_process_mut().heap_end = requested;
            return Ok(requested);
        }
        let Some(new_mapped_end) = align_up_page(requested) else {
            return Ok(old);
        };
        let old_mapped = self.active_process().heap_mapped_end;
        if new_mapped_end < old_mapped {
            if let Ok(len) = usize::try_from(old_mapped - new_mapped_end) {
                let mut new_regions = self.active_process().vm_regions.clone();
                if !vm_remove_range(&mut new_regions, new_mapped_end, old_mapped) {
                    return Ok(old);
                }
                let _ = mem.unmap(new_mapped_end, len);
                let process = self.active_process_mut();
                process.vm_regions = new_regions;
                process.heap_mapped_end = new_mapped_end;
            }
        }
        self.active_process_mut().heap_end = requested;
        Ok(requested)
    }

    fn sys_mmap(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
        total_pages: usize,
    ) -> Result<u64, Errno> {
        let hint = args[0];
        let length = args[1];
        let prot_bits = args[2];
        let flags = args[3];
        let fd_arg = args[4];
        let offset = args[5];
        if length == 0 {
            return Err(Errno::Inval);
        }
        let allowed = MAP_SHARED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE;
        if flags & !allowed != 0 {
            return Err(Errno::Inval);
        }
        let shared = match flags & (MAP_SHARED | MAP_PRIVATE) {
            MAP_PRIVATE => false,
            MAP_SHARED => true,
            MAP_SHARED_VALIDATE => {
                if flags & MAP_ANONYMOUS != 0 {
                    return Err(Errno::Inval);
                }
                true
            }
            _ => return Err(Errno::Inval),
        };
        if !offset.is_multiple_of(PAGE_SIZE_U64) {
            return Err(Errno::Inval);
        }
        let prot = Prot::from_mmap_bits(prot_bits).ok_or(Errno::Inval)?;
        if prot.contains(Prot::WRITE) && prot.contains(Prot::EXEC) {
            return Err(Errno::Acces);
        }
        enum Mapping {
            Anonymous,
            ZeroDevice,
            File {
                path: String,
                offset: u64,
                inode: u64,
                writable: bool,
            },
        }
        let anonymous = flags & MAP_ANONYMOUS != 0;
        let mapping = if anonymous {
            Mapping::Anonymous
        } else {
            if fd_arg > u64::from(u32::MAX) {
                return Err(Errno::BadF);
            }
            let fd = fd_arg as u32;
            match self.active_process().fds.get(&fd).ok_or(Errno::BadF)? {
                FdEntry::File(file) => {
                    if !file.access.can_read() {
                        return Err(Errno::Acces);
                    }
                    if shared && prot.contains(Prot::WRITE) && !file.access.can_write() {
                        return Err(Errno::Acces);
                    }
                    let info = self.fs.node_info(&file.path).ok_or(Errno::NoEnt)?;
                    if info.kind != FileKind::File {
                        return Err(Errno::NoEnt);
                    }
                    let writable = file.access.can_write();
                    Mapping::File {
                        path: file.path.clone(),
                        offset,
                        inode: info.ino,
                        writable,
                    }
                }
                FdEntry::CharDevice(device) => {
                    if !device.access.can_read() {
                        return Err(Errno::Acces);
                    }
                    if shared && prot.contains(Prot::WRITE) && !device.access.can_write() {
                        return Err(Errno::Acces);
                    }
                    let info = self.fs.node_info(&device.path).ok_or(Errno::NoEnt)?;
                    if info.kind != FileKind::CharDevice {
                        return Err(Errno::NoDev);
                    }
                    let id = info.device.ok_or(Errno::NoDev)?;
                    if id.kind() != Some(CharDeviceKind::Zero) {
                        return Err(Errno::NoDev);
                    }
                    Mapping::ZeroDevice
                }
                FdEntry::ProcFile(_) | FdEntry::Pty { .. } => return Err(Errno::NoDev),
                FdEntry::Dir(_)
                | FdEntry::Stdin
                | FdEntry::Stdout
                | FdEntry::Stderr
                | FdEntry::PipeRead { .. }
                | FdEntry::PipeWrite { .. }
                | FdEntry::EventFd { .. }
                | FdEntry::TimerFd { .. }
                | FdEntry::Epoll { .. }
                | FdEntry::Socket { .. }
                | FdEntry::NetSocket { .. } => {
                    return Err(Errno::BadF);
                }
            }
        };
        let pages_u64 = length.checked_add(PAGE_SIZE_U64 - 1).ok_or(Errno::NoMem)? / PAGE_SIZE_U64;
        if pages_u64 > self.limits.max_guest_pages as u64 {
            return Err(Errno::NoMem);
        }
        let pages = usize::try_from(pages_u64).map_err(|_| Errno::NoMem)?;
        if total_pages.saturating_add(pages) > self.limits.max_guest_pages {
            return Err(Errno::NoMem);
        }
        let bytes_u64 = pages_u64.checked_mul(PAGE_SIZE_U64).ok_or(Errno::NoMem)?;
        let bytes = usize::try_from(bytes_u64).map_err(|_| Errno::NoMem)?;
        let file_backed = matches!(mapping, Mapping::File { .. });
        let map_prot = if file_backed && !shared {
            Prot::READ_WRITE
        } else {
            prot
        };
        let fixed = flags & MAP_FIXED != 0;
        let addr = if fixed {
            if hint == 0 || !hint.is_multiple_of(PAGE_SIZE_U64) {
                return Err(Errno::Inval);
            }
            let end = hint.checked_add(bytes_u64).ok_or(Errno::NoMem)?;
            if end > (1u64 << 48) {
                return Err(Errno::NoMem);
            }
            hint
        } else {
            mem.find_free(MMAP_BASE, bytes, MMAP_TOP)
                .map_err(|_| Errno::NoMem)?
        };
        let Some(region_end) = addr.checked_add(bytes_u64) else {
            return Err(Errno::NoMem);
        };
        let (name, region_offset) = match &mapping {
            Mapping::File { path, offset, .. } => (sanitize_vm_name(path), *offset),
            Mapping::Anonymous | Mapping::ZeroDevice => (String::new(), 0),
        };
        let file_inode = match &mapping {
            Mapping::File { inode, .. } => Some(*inode),
            Mapping::Anonymous | Mapping::ZeroDevice => None,
        };
        let may_write = match &mapping {
            Mapping::File { writable, .. } if shared => *writable || prot.contains(Prot::WRITE),
            _ => true,
        };
        let mut new_regions = self.active_process().vm_regions.clone();
        if !vm_insert_region(
            &mut new_regions,
            VmRegion {
                start: addr,
                end: region_end,
                prot,
                offset: region_offset,
                name,
                shared,
                file_inode,
                may_write,
            },
        ) {
            return Err(Errno::NoMem);
        }
        // Validate fallible file prerequisites before touching memory so a
        // failed MAP_FIXED replacement leaves the old mapping intact.
        if let Mapping::File {
            inode,
            offset: file_offset,
            ..
        } = &mapping
        {
            if file_offset.checked_add(bytes_u64).is_none() {
                return Err(Errno::Overflow);
            }
            match self.fs.inode_info(*inode) {
                Some(info) if info.kind == FileKind::File => {}
                _ => return Err(Errno::NoEnt),
            }
        }
        let backing = if shared {
            Some(match &mapping {
                Mapping::File { inode, .. } => SharedBacking::File {
                    inode: *inode,
                    detached: false,
                },
                Mapping::Anonymous | Mapping::ZeroDevice => SharedBacking::Anonymous {
                    id: self.allocate_anon_shared_id()?,
                },
            })
        } else {
            None
        };
        if fixed {
            let writer = self.writer_tid();
            self.flush_shared_dirty_range(mem, addr, region_end, writer);
        }
        // Read initial file bytes after any fixed-range flush (which can write
        // back dirty pages of the same file) and before replacing memory.
        let file_data = match &mapping {
            Mapping::File {
                path,
                offset: file_offset,
                inode,
                ..
            } => {
                let data = if shared {
                    self.fs.read_inode_at(*inode, *file_offset, bytes)
                } else {
                    self.fs.read_at(path, *file_offset, bytes)
                };
                match data {
                    Some(data) => Some(data.to_vec()),
                    None => return Err(Errno::NoEnt),
                }
            }
            Mapping::Anonymous | Mapping::ZeroDevice => None,
        };
        if let Some(backing) = backing {
            if fixed {
                mem.unmap(addr, bytes).map_err(|_| Errno::Inval)?;
            }
            mem.map_shared(addr, bytes, prot, backing, region_offset)
                .map_err(mem_map_errno)?;
            if let Some(data) = &file_data {
                // Shared mappings expose final permissions immediately; initial
                // bytes are filled host-side without marking pages dirty.
                let mut page = addr;
                let mut data_pos = 0usize;
                while page < region_end {
                    let mut frame = [0u8; PAGE_SIZE_U64 as usize];
                    if data_pos < data.len() {
                        let take = (data.len() - data_pos).min(frame.len());
                        frame[..take].copy_from_slice(&data[data_pos..data_pos + take]);
                        data_pos += take;
                    }
                    mem.refresh_shared_page(page, &frame, backing)
                        .map_err(|_| Errno::Inval)?;
                    page = page.saturating_add(PAGE_SIZE_U64);
                }
            }
        } else {
            if fixed {
                mem.unmap(addr, bytes).map_err(|_| Errno::Inval)?;
            }
            mem.map(addr, bytes, map_prot).map_err(mem_map_errno)?;
            if let Some(data) = &file_data {
                mem.write(addr, data).map_err(mem_map_errno)?;
                mem.protect(addr, bytes, prot).map_err(mem_map_errno)?;
            }
        }
        self.active_process_mut().vm_regions = new_regions;
        Ok(addr)
    }

    fn sys_munmap(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let addr = args[0];
        let length = args[1];
        if length == 0 || addr == 0 || !addr.is_multiple_of(PAGE_SIZE_U64) {
            return Err(Errno::Inval);
        }
        let len = usize::try_from(length).map_err(|_| Errno::Inval)?;
        let end = addr
            .checked_add(length)
            .and_then(align_up_page)
            .ok_or(Errno::Inval)?;
        let mut new_regions = self.active_process().vm_regions.clone();
        if !vm_remove_range(&mut new_regions, addr, end) {
            return Err(Errno::NoMem);
        }
        let writer = self.writer_tid();
        self.flush_shared_dirty_range(mem, addr, end, writer);
        mem.unmap(addr, len).map_err(|_| Errno::Inval)?;
        self.active_process_mut().vm_regions = new_regions;
        Ok(0)
    }

    fn sys_mprotect(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let addr = args[0];
        let length = args[1];
        let prot = Prot::from_mmap_bits(args[2]).ok_or(Errno::Inval)?;
        if prot.contains(Prot::WRITE) && prot.contains(Prot::EXEC) {
            return Err(Errno::Acces);
        }
        if length == 0 {
            return Ok(0);
        }
        if addr == 0 || !addr.is_multiple_of(PAGE_SIZE_U64) {
            return Err(Errno::Inval);
        }
        let len = usize::try_from(length).map_err(|_| Errno::Inval)?;
        let end = addr
            .checked_add(length)
            .and_then(align_up_page)
            .ok_or(Errno::Inval)?;
        if prot.contains(Prot::WRITE) {
            // Linux VM_MAYWRITE: mprotect cannot add write permission to a
            // shared file mapping created from a read-only descriptor.
            let denied = self.active_process().vm_regions.iter().any(|region| {
                region.start < end
                    && region.end > addr
                    && !region.prot.contains(Prot::WRITE)
                    && !region.may_write
            });
            if denied {
                return Err(Errno::Acces);
            }
        }
        let mut new_regions = self.active_process().vm_regions.clone();
        if !vm_protect_range(&mut new_regions, addr, end, prot) {
            return Err(Errno::NoMem);
        }
        mem.protect(addr, len, prot).map_err(|err| match err {
            MemError::Unmapped(_) => Errno::NoMem,
            _ => Errno::Inval,
        })?;
        self.active_process_mut().vm_regions = new_regions;
        Ok(0)
    }

    fn writer_tid(&self) -> Option<u64> {
        self.threads
            .contains_key(&self.active_tid)
            .then_some(self.active_tid)
    }

    /// Read one zero-padded 4 KiB page of a live regular-file inode for shared
    /// mapping initialization/refresh. Returns `None` if the inode vanished or
    /// is not a regular file (detached backing).
    #[must_use]
    pub fn shared_file_page_read(&self, inode: u64, offset: u64) -> Option<Vec<u8>> {
        if !offset.is_multiple_of(PAGE_SIZE_U64) {
            return None;
        }
        if self.fs.inode_info(inode)?.kind != FileKind::File {
            return None;
        }
        let available = self
            .fs
            .read_inode_at(inode, offset, PAGE_SIZE_U64 as usize)?;
        let mut page = vec![0u8; PAGE_SIZE_U64 as usize];
        let take = available.len().min(page.len());
        page[..take].copy_from_slice(&available[..take]);
        Some(page)
    }

    /// Write a dirty shared-file page back to its inode, clamped to the
    /// file's current length (mapping writes never extend the file). Updates
    /// mtime/ctime, clears setuid/setgid privilege bits using the writer
    /// task's credentials, and returns `false` when the inode is detached.
    pub fn shared_file_page_write(
        &mut self,
        inode: u64,
        offset: u64,
        data: &[u8],
        writer_tid: Option<u64>,
    ) -> bool {
        if !offset.is_multiple_of(PAGE_SIZE_U64) {
            return false;
        }
        let Some(info) = self.fs.inode_info(inode) else {
            return false;
        };
        if info.kind != FileKind::File {
            return false;
        }
        let Some(available) = info.size.checked_sub(offset) else {
            return true;
        };
        if available == 0 || data.is_empty() {
            return true;
        }
        let take = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(data.len())
            .min(PAGE_SIZE_U64 as usize);
        if take == 0 {
            return true;
        }
        let now = Timestamp::from_unix_ns(REALTIME_EPOCH_NS.saturating_add(self.clock_ns));
        if self
            .fs
            .write_inode_existing_at(inode, offset, &data[..take], now)
            .is_err()
        {
            return false;
        }
        if let Some(credentials) = writer_tid.and_then(|tid| {
            self.threads
                .get(&tid)
                .map(|thread| thread.credentials.clone())
        }) {
            if let Some(info) = self.fs.inode_info(inode) {
                let mode = credentials.strip_write_privilege_bits(info.mode, info.gid);
                if mode != info.mode {
                    let _ = self.fs.set_inode_mode(inode, mode, now);
                }
            }
        }
        self.bump_fs_generation();
        true
    }

    /// Flush dirty shared pages in `[start, end)` of one address space and
    /// propagate the data to aliases present in the same address space.
    /// File-backed pages are written back through [`Self::shared_file_page_write`];
    /// anonymous pages propagate in memory; detached backings stay detached.
    fn flush_shared_dirty_range(
        &mut self,
        mem: &mut GuestMemory,
        start: u64,
        end: u64,
        writer_tid: Option<u64>,
    ) {
        let mut page = start;
        while page < end {
            let Some(meta) = mem.shared_page_at(page) else {
                let Some(next) = page.checked_add(PAGE_SIZE_U64) else {
                    break;
                };
                page = next;
                continue;
            };
            if !meta.dirty {
                let Some(next) = page.checked_add(PAGE_SIZE_U64) else {
                    break;
                };
                page = next;
                continue;
            }
            let Some(data) = mem.shared_page_copy(page) else {
                let Some(next) = page.checked_add(PAGE_SIZE_U64) else {
                    break;
                };
                page = next;
                continue;
            };
            let old_backing = meta.backing;
            let offset = meta.offset;
            let new_backing = match old_backing {
                SharedBacking::File {
                    inode,
                    detached: false,
                } => {
                    if self.shared_file_page_write(inode, offset, &data, writer_tid) {
                        old_backing
                    } else {
                        SharedBacking::File {
                            inode,
                            detached: true,
                        }
                    }
                }
                other => other,
            };
            let aliases: Vec<u64> = mem
                .shared_entries()
                .into_iter()
                .filter(|(_, alias)| alias.backing == old_backing && alias.offset == offset)
                .map(|(addr, _)| addr)
                .collect();
            for addr in aliases {
                let _ = mem.refresh_shared_page(addr, &data, new_backing);
            }
            let Some(next) = page.checked_add(PAGE_SIZE_U64) else {
                break;
            };
            page = next;
        }
    }

    fn sys_msync(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let addr = args[0];
        let length = args[1];
        let flags = args[2] as u32;
        if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
            || (flags & MS_SYNC != 0 && flags & MS_ASYNC != 0)
        {
            return Err(Errno::Inval);
        }
        if !addr.is_multiple_of(PAGE_SIZE_U64) {
            return Err(Errno::Inval);
        }
        if length == 0 {
            return Ok(0);
        }
        let end = addr
            .checked_add(length)
            .and_then(align_up_page)
            .ok_or(Errno::NoMem)?;
        let regions = self.active_process().vm_regions.clone();
        let mut cur = addr;
        let mut matched = false;
        let mut idx = 0usize;
        while cur < end {
            while idx < regions.len() && regions[idx].end <= cur {
                idx += 1;
            }
            let Some(region) = regions.get(idx) else {
                return if matched { Ok(0) } else { Err(Errno::NoMem) };
            };
            if region.start > cur {
                return Err(Errno::NoMem);
            }
            matched = true;
            let stop = region.end.min(end);
            let writer = self.writer_tid();
            self.flush_shared_dirty_range(mem, cur, stop, writer);
            cur = stop;
            idx += 1;
        }
        Ok(0)
    }

    // -----------------------------------------------------------------
    // Time, resources, identity
    // -----------------------------------------------------------------

    fn sys_set_robust_list(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        // sizeof(struct robust_list) is 24 bytes on 64-bit Linux.
        if args[1] != 24 {
            return Err(Errno::Inval);
        }
        Ok(0)
    }

    fn sys_uname(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fields: [&[u8]; 6] = [
            b"Linux",
            b"dinoe",
            b"6.6.0-dinoe",
            b"#1 SMP Dinoe",
            b"aarch64",
            b"(none)",
        ];
        let mut buf = [0u8; 6 * UTSNAME_LEN];
        for (idx, value) in fields.iter().enumerate() {
            let start = idx * UTSNAME_LEN;
            let end = start + value.len();
            buf[start..end].copy_from_slice(value);
        }
        mem.write(args[0], &buf).map_err(|_| Errno::Fault)?;
        Ok(0)
    }

    fn sys_clock_gettime(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let ns = self.clock_value(args[0])?;
        let timespec = encode_timespec(ns);
        mem.write(args[1], &timespec).map_err(|_| Errno::Fault)?;
        Ok(0)
    }

    fn sys_clock_getres(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let _ = self.clock_value(args[0])?;
        if args[1] != 0 {
            // Resolution is 1 ns.
            let mut buf = [0u8; 16];
            buf[8..16].copy_from_slice(&1i64.to_le_bytes());
            mem.write(args[1], &buf).map_err(|_| Errno::Fault)?;
        }
        Ok(0)
    }

    fn clock_value(&self, clock_id: u64) -> Result<u64, Errno> {
        match clock_id {
            CLOCK_REALTIME => Ok(REALTIME_EPOCH_NS.saturating_add(self.clock_ns)),
            CLOCK_MONOTONIC | CLOCK_BOOTTIME => Ok(self.clock_ns),
            CLOCK_PROCESS_CPUTIME_ID => Ok(self.active_process().cpu_time_ns),
            CLOCK_THREAD_CPUTIME_ID => Ok(self.active_thread().cpu_time_ns),
            _ => Err(Errno::Inval),
        }
    }

    fn sys_gettimeofday(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        if args[0] != 0 {
            let ns = self.clock_value(CLOCK_REALTIME)?;
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&((ns / NANOS_PER_SEC) as i64).to_le_bytes());
            tv[8..16].copy_from_slice(&(((ns % NANOS_PER_SEC) / 1000) as i64).to_le_bytes());
            mem.write(args[0], &tv).map_err(|_| Errno::Fault)?;
        }
        if args[1] != 0 {
            mem.write(args[1], &[0u8; 8]).map_err(|_| Errno::Fault)?;
        }
        Ok(0)
    }

    fn rlimit_for(&self, resource: u64) -> Result<(u64, u64), Errno> {
        match resource {
            0 => Ok((RLIM_INFINITY, RLIM_INFINITY)), // RLIMIT_CPU
            1 => Ok((self.limits.max_file_bytes, self.limits.max_file_bytes)), // RLIMIT_FSIZE
            2 => Ok((RLIM_INFINITY, RLIM_INFINITY)), // RLIMIT_DATA
            3 => Ok((8 * 1024 * 1024, 8 * 1024 * 1024)), // RLIMIT_STACK
            4 => Ok((0, 0)),                         // RLIMIT_CORE
            5 => Ok((RLIM_INFINITY, RLIM_INFINITY)), // RLIMIT_RSS
            6 => Ok((1, 1)),                         // RLIMIT_NPROC
            7 => Ok((MAX_OPEN_FDS as u64, MAX_OPEN_FDS as u64)), // RLIMIT_NOFILE
            8 => Ok((RLIM_INFINITY, RLIM_INFINITY)), // RLIMIT_MEMLOCK
            9 => Ok((
                self.limits.max_guest_pages as u64 * PAGE_SIZE_U64,
                self.limits.max_guest_pages as u64 * PAGE_SIZE_U64,
            )), // RLIMIT_AS
            10..=15 => Ok((RLIM_INFINITY, RLIM_INFINITY)),
            _ => Err(Errno::Inval),
        }
    }

    fn sys_getrlimit(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let (cur, max) = self.rlimit_for(args[0])?;
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&cur.to_le_bytes());
        buf[8..16].copy_from_slice(&max.to_le_bytes());
        mem.write(args[1], &buf).map_err(|_| Errno::Fault)?;
        Ok(0)
    }

    fn sys_setrlimit(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let _ = self.rlimit_for(args[0])?;
        let raw = mem.read(args[1], 16).map_err(|_| Errno::Fault)?;
        let cur = u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
        let max = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        if cur > max {
            return Err(Errno::Inval);
        }
        // Limits are fixed to the sandbox configuration; report success so
        // programs that raise or lower soft limits proceed predictably.
        Ok(0)
    }

    fn sys_prlimit64(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let pid = args[0] as u32 as i32;
        if pid != 0 && self.process_id_for(pid as u64).is_none() {
            return Err(Errno::Srch);
        }
        let (cur, max) = self.rlimit_for(args[1])?;
        if args[2] != 0 {
            let raw = mem.read(args[2], 16).map_err(|_| Errno::Fault)?;
            let new_cur = u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let new_max = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            if new_cur > new_max {
                return Err(Errno::Inval);
            }
        }
        if args[3] != 0 {
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&cur.to_le_bytes());
            buf[8..16].copy_from_slice(&max.to_le_bytes());
            mem.write(args[3], &buf).map_err(|_| Errno::Fault)?;
        }
        Ok(0)
    }

    fn sys_getrandom(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let len = args[1];
        let flags = args[2];
        if flags & !0x7 != 0 {
            return Err(Errno::Inval);
        }
        let take = len.min(MAX_RANDOM_CHUNK as u64) as usize;
        if take == 0 {
            return Ok(0);
        }
        let mut state = self.rng;
        let mut bytes = vec![0u8; take];
        let mut offset = 0usize;
        while offset < take {
            let word = splitmix_next(&mut state).to_le_bytes();
            let chunk = (take - offset).min(8);
            bytes[offset..offset + chunk].copy_from_slice(&word[..chunk]);
            offset += chunk;
        }
        mem.write(args[0], &bytes).map_err(|_| Errno::Fault)?;
        self.rng = state;
        Ok(take as u64)
    }
}

fn owner_from_arg(raw: u64) -> Option<u32> {
    let value = raw as u32;
    if value == u32::MAX { None } else { Some(value) }
}

fn encode_stat(info: &NodeInfo) -> [u8; STAT_SIZE] {
    let mode_type = match info.kind {
        FileKind::Dir => S_IFDIR,
        FileKind::File => S_IFREG,
        FileKind::Symlink => S_IFLNK,
        FileKind::CharDevice => S_IFCHR,
        FileKind::Socket => S_IFSOCK,
    };
    encode_stat_raw_with_rdev(
        mode_type | (info.mode & MODE_MASK),
        info.ino,
        info.nlink,
        info.uid,
        info.gid,
        info.size,
        u64::from(info.device.map_or(0, |device| device.encode_rdev())),
        info.atime,
        info.mtime,
        info.ctime,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_stat_raw(
    mode: u32,
    ino: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    atime: Timestamp,
    mtime: Timestamp,
    ctime: Timestamp,
) -> [u8; STAT_SIZE] {
    encode_stat_raw_with_rdev(mode, ino, nlink, uid, gid, size, 0, atime, mtime, ctime)
}

#[allow(clippy::too_many_arguments)]
fn encode_stat_raw_with_rdev(
    mode: u32,
    ino: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    rdev: u64,
    atime: Timestamp,
    mtime: Timestamp,
    ctime: Timestamp,
) -> [u8; STAT_SIZE] {
    let mut out = [0u8; STAT_SIZE];
    out[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    out[8..16].copy_from_slice(&ino.to_le_bytes());
    out[16..20].copy_from_slice(&mode.to_le_bytes());
    out[20..24].copy_from_slice(&nlink.to_le_bytes());
    out[24..28].copy_from_slice(&uid.to_le_bytes());
    out[28..32].copy_from_slice(&gid.to_le_bytes());
    out[32..40].copy_from_slice(&rdev.to_le_bytes());
    // pad (40..48) stays zero.
    out[48..56].copy_from_slice(&(size as i64).to_le_bytes());
    out[56..60].copy_from_slice(&4096i32.to_le_bytes()); // st_blksize
    let blocks = size.div_ceil(512) as i64;
    out[64..72].copy_from_slice(&blocks.to_le_bytes());
    for (base, ts) in [(72usize, atime), (88, mtime), (104, ctime)] {
        out[base..base + 8].copy_from_slice(&ts.sec.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&i64::from(ts.nsec).to_le_bytes());
    }
    out
}

fn raw_has_trailing_slash(raw: &str) -> bool {
    raw.ends_with('/') && raw.bytes().any(|b| b != b'/')
}

fn sanitize_vm_name(path: &str) -> String {
    path.chars()
        .map(|ch| {
            if ch == '\0' || ch == '\n' || ch == '\r' || ch.is_control() {
                '?'
            } else {
                ch
            }
        })
        .take(PATH_MAX)
        .collect()
}

fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
    }
}

fn align_up_page(value: u64) -> Option<u64> {
    value
        .checked_add(PAGE_SIZE_U64 - 1)
        .map(|v| v & !(PAGE_SIZE_U64 - 1))
}

#[derive(Clone, Copy)]
enum TimeUpdate {
    Set { ts: Timestamp, explicit: bool },
    Omit,
}

fn parse_time_update(raw: &[u8], now: Timestamp) -> Result<TimeUpdate, Errno> {
    if raw.len() != 16 {
        return Err(Errno::Inval);
    }
    let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
    let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
    if nsec == UTIME_NOW {
        Ok(TimeUpdate::Set {
            ts: now,
            explicit: false,
        })
    } else if nsec == UTIME_OMIT {
        Ok(TimeUpdate::Omit)
    } else if (0..NANOS_PER_SEC as i64).contains(&nsec) {
        Ok(TimeUpdate::Set {
            ts: Timestamp {
                sec,
                nsec: nsec as u32,
            },
            explicit: true,
        })
    } else {
        Err(Errno::Inval)
    }
}

fn encode_timespec(ns: u64) -> [u8; 16] {
    let sec = (ns / NANOS_PER_SEC) as i64;
    let nsec = (ns % NANOS_PER_SEC) as i64;
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&sec.to_le_bytes());
    out[8..16].copy_from_slice(&nsec.to_le_bytes());
    out
}

pub(crate) fn read_path(mem: &GuestMemory, addr: u64) -> Result<String, Errno> {
    let bytes = mem.read_cstr(addr, PATH_MAX).map_err(|err| match err {
        MemError::StringTooLong => Errno::NameTooLong,
        _ => Errno::Fault,
    })?;
    String::from_utf8(bytes).map_err(|_| Errno::Inval)
}

pub(crate) fn fs_errno(err: FsError) -> Errno {
    match err {
        FsError::Exists => Errno::Exists,
        FsError::NotFound => Errno::NoEnt,
        FsError::NotDir => Errno::NotDir,
        FsError::IsDir => Errno::IsDir,
        FsError::NoSpace => Errno::NoSpc,
        FsError::TooBig => Errno::FBig,
        FsError::InvalidPath => Errno::Inval,
        FsError::SymlinkLoop => Errno::Loop,
        FsError::NotEmpty => Errno::NotEmpty,
        FsError::NotSymlink => Errno::Inval,
        FsError::NameTooLong => Errno::NameTooLong,
        FsError::Perm => Errno::Perm,
        FsError::Access => Errno::Acces,
        FsError::NotFile => Errno::Inval,
    }
}

fn mem_map_errno(err: MemError) -> Errno {
    match err {
        MemError::AlreadyMapped(_) | MemError::InvalidRange | MemError::Unaligned(_) => {
            Errno::Inval
        }
        _ => Errno::NoMem,
    }
}

fn iovec_count(raw: u64) -> Result<usize, Errno> {
    let count = raw as u32 as i32;
    if count < 0 || count as usize > MAX_IOVECS {
        return Err(Errno::Inval);
    }
    Ok(count as usize)
}

fn read_iovec(mem: &GuestMemory, iov: u64, index: usize) -> Result<(u64, u64), Errno> {
    let offset = (index as u64).checked_mul(16).ok_or(Errno::Fault)?;
    let entry = iov.checked_add(offset).ok_or(Errno::Fault)?;
    let base = mem.read_u64(entry).map_err(|_| Errno::Fault)?;
    let len = mem
        .read_u64(entry.checked_add(8).ok_or(Errno::Fault)?)
        .map_err(|_| Errno::Fault)?;
    Ok((base, len))
}

/// SplitMix64 step used for deterministic, sandbox-local guest entropy.
fn splitmix_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
