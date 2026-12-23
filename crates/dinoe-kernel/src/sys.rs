//! Syscall dispatch and handlers for Dinoe's M0 Linux ABI.
//!
//! Every handler returns `Ok(value)` for a successful syscall or `Err(errno)`
//! for a Linux error. Guest pointers are never dereferenced directly; all
//! access goes through `GuestMemory`'s checked methods. Host-side allocations
//! in these handlers are bounded by `MAX_IO_CHUNK`, the configured limits, and
//! the maximum iovec count.

use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECT, O_DIRECTORY, O_DSYNC, O_EXCL, O_LARGEFILE,
    O_NOCTTY, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, O_SYNC, O_TRUNC, O_WRONLY,
};
use dinoe_abi::mman::{MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, NANOS_PER_SEC, REALTIME_EPOCH_NS,
};
use dinoe_abi::{AT_FDCWD, PAGE_SIZE_U64, UTSNAME_LEN};
use dinoe_mem::{GuestMemory, MemError, Prot};

use crate::vfs::{FileKind, FsError, MemFs};
use crate::{
    Access, FdEntry, GUEST_GID, GUEST_UID, Kernel, MAX_IO_CHUNK, MAX_IOVECS, MAX_OPEN_FDS,
    MAX_RANDOM_CHUNK, MMAP_BASE, MMAP_TOP, OpenFile, PATH_MAX,
};

impl Kernel {
    pub(crate) fn dispatch(
        &mut self,
        sysno: Sysno,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        match sysno {
            Sysno::Getcwd => self.sys_getcwd(args, mem),
            Sysno::Fcntl => self.sys_fcntl(args),
            Sysno::Ioctl => self.sys_ioctl(args),
            Sysno::Openat => self.sys_openat(args, mem),
            Sysno::Close => self.sys_close(args),
            Sysno::Lseek => self.sys_lseek(args),
            Sysno::Read => self.sys_read(args, mem),
            Sysno::Write => self.sys_write(args, mem),
            Sysno::Readv => self.sys_readv(args, mem),
            Sysno::Writev => self.sys_writev(args, mem),
            Sysno::Exit | Sysno::ExitGroup => self.sys_exit(args),
            Sysno::SetTidAddress => Ok(1),
            Sysno::SetRobustList => self.sys_set_robust_list(args),
            Sysno::Nanosleep => self.sys_nanosleep(args, mem),
            Sysno::ClockGettime => self.sys_clock_gettime(args, mem),
            Sysno::ClockGetres => self.sys_clock_getres(args, mem),
            Sysno::SchedGetaffinity => self.sys_sched_getaffinity(args, mem),
            Sysno::SchedYield => Ok(0),
            Sysno::RtSigaction => self.sys_rt_sigaction(args, mem),
            Sysno::RtSigprocmask => self.sys_rt_sigprocmask(args, mem),
            Sysno::Setregid
            | Sysno::Setgid
            | Sysno::Setreuid
            | Sysno::Setuid
            | Sysno::Setresuid
            | Sysno::Setresgid
            | Sysno::Setfsgid => Ok(0),
            Sysno::Setfsuid => Ok(GUEST_UID),
            Sysno::Uname => self.sys_uname(args, mem),
            Sysno::Umask => Ok(0o022),
            Sysno::Prctl => Ok(0),
            Sysno::Getpid | Sysno::Gettid => Ok(1),
            Sysno::Getppid => Ok(0),
            Sysno::Getuid | Sysno::Geteuid => Ok(GUEST_UID),
            Sysno::Getgid | Sysno::Getegid => Ok(GUEST_GID),
            Sysno::Brk => self.sys_brk(args, mem),
            Sysno::Munmap => self.sys_munmap(args, mem),
            Sysno::Mmap => self.sys_mmap(args, mem),
            Sysno::Mprotect => self.sys_mprotect(args, mem),
            Sysno::Mlock | Sysno::Mlockall | Sysno::Madvise | Sysno::Membarrier => Ok(0),
            Sysno::Getrandom => self.sys_getrandom(args, mem),
        }
    }

    fn sys_getcwd(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        // M1 has a fixed cwd of "/". The buffer must hold "/\0" (2 bytes).
        let size = args[1];
        if size < 2 {
            return Err(Errno::Range);
        }
        mem.write(args[0], b"/\0").map_err(|_| Errno::Fault)?;
        Ok(args[0])
    }

    fn sys_fcntl(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let cmd = args[1] as u32;
        let entry = self.fds.get(&fd).ok_or(Errno::BadF)?;
        match cmd {
            1 => Ok(0), // F_GETFD: no close-on-exec bits tracked in M1
            2 => Ok(0), // F_SETFD
            3 => {
                // F_GETFL
                let flags = match entry {
                    FdEntry::File(file) => {
                        let access = match file.access {
                            Access::ReadOnly => O_RDONLY,
                            Access::WriteOnly => O_WRONLY,
                            Access::ReadWrite => O_RDWR,
                        };
                        u64::from(access | if file.append { O_APPEND } else { 0 })
                    }
                    FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => u64::from(O_RDWR),
                };
                Ok(flags)
            }
            4 => Ok(0), // F_SETFL: O_NONBLOCK has no effect in M1; accept
            _ => Err(Errno::Inval),
        }
    }

    fn sys_ioctl(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        if !self.fds.contains_key(&fd) {
            return Err(Errno::BadF);
        }
        // No terminal/device ioctls are modelled: ENOTTY makes isatty() false,
        // which is the correct answer for captured pipes.
        Err(Errno::NotTy)
    }

    fn sys_sched_getaffinity(
        &mut self,
        args: [u64; 6],
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        let pid = args[0] as u32 as i32;
        if pid != 0 && pid != 1 {
            return Err(Errno::NoEnt);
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

    fn sys_rt_sigaction(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        // M1 has no signal delivery. Keep the ABI shape: a 32-byte
        // kernel_sigaction is reported as "all default handlers" when queried.
        if args[2] != 0 {
            mem.write(args[2], &[0u8; 32]).map_err(|_| Errno::Fault)?;
        }
        Ok(0)
    }

    fn sys_rt_sigprocmask(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        if args[3] != 8 {
            return Err(Errno::Inval);
        }
        if args[2] != 0 {
            mem.write(args[2], &[0u8; 8]).map_err(|_| Errno::Fault)?;
        }
        Ok(0)
    }

    fn sys_openat(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let dirfd = args[0] as u32 as i32;
        if i64::from(dirfd) != AT_FDCWD {
            return Err(Errno::BadF);
        }
        let raw_path = read_path(mem, args[1])?;
        if raw_path.is_empty() {
            return Err(Errno::NoEnt);
        }
        let flags = args[2] as u32;
        // Flags that carry no semantics for the in-memory filesystem are
        // accepted and ignored (O_NOCTTY, O_DSYNC, O_DIRECT, O_LARGEFILE,
        // O_SYNC, O_NOFOLLOW), matching how Linux ignores hints it does not
        // need. O_PATH/O_TMPFILE/O_DIRECT-after-open edge cases stay rejected.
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
        let path = MemFs::normalize("/", &raw_path);
        match self.fs.kind(&path) {
            Some(FileKind::Dir) => {
                if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                    return Err(Errno::Exists);
                }
                // M0 has no directory descriptors (getdents is not implemented).
                return Err(Errno::IsDir);
            }
            Some(FileKind::File) => {
                if flags & O_DIRECTORY != 0 {
                    return Err(Errno::NotDir);
                }
                if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                    return Err(Errno::Exists);
                }
                if flags & O_TRUNC != 0 {
                    if !access.can_write() {
                        return Err(Errno::Acces);
                    }
                    self.fs.truncate(&path).map_err(fs_errno)?;
                }
            }
            None => {
                if flags & O_CREAT == 0 {
                    return Err(Errno::NoEnt);
                }
                if flags & O_DIRECTORY != 0 {
                    return Err(Errno::NoEnt);
                }
                if self.fs.entry_count() >= self.limits.max_files {
                    return Err(Errno::NoSpc);
                }
                self.fs.create_file(&path).map_err(fs_errno)?;
            }
        }
        if self.fds.len() >= MAX_OPEN_FDS {
            return Err(Errno::MFile);
        }
        let mut fd = 3u32;
        while self.fds.contains_key(&fd) {
            fd = fd.checked_add(1).ok_or(Errno::MFile)?;
        }
        let append = flags & O_APPEND != 0;
        let offset = if append {
            self.fs.file_len(&path).ok_or(Errno::NoEnt)?
        } else {
            0
        };
        self.fds.insert(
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
        self.fds.remove(&fd).ok_or(Errno::BadF)?;
        Ok(0)
    }

    fn sys_read(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.do_read(fd, args[1], args[2], mem)
    }

    fn sys_write(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.do_write(fd, args[1], args[2], mem)
    }

    fn do_read(
        &mut self,
        fd: u32,
        buf: u64,
        count: u64,
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        enum Plan {
            Stdin,
            File { path: String, offset: u64 },
        }
        let plan = match self.fds.get(&fd).ok_or(Errno::BadF)? {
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
            FdEntry::Stdout | FdEntry::Stderr => return Err(Errno::BadF),
        };
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        match plan {
            Plan::Stdin => {
                let start = usize::try_from(self.stdin_offset.min(self.stdin.len() as u64))
                    .unwrap_or(self.stdin.len());
                let available = self.stdin.len() - start;
                let take = want.min(available);
                let data = self.stdin[start..start + take].to_vec();
                mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                self.stdin_offset += take as u64;
                Ok(take as u64)
            }
            Plan::File { path, offset } => {
                let data = self
                    .fs
                    .read_at(&path, offset, want)
                    .ok_or(Errno::NoEnt)?
                    .to_vec();
                mem.write(buf, &data).map_err(|_| Errno::Fault)?;
                if let Some(FdEntry::File(file)) = self.fds.get_mut(&fd) {
                    file.offset = offset + data.len() as u64;
                }
                Ok(data.len() as u64)
            }
        }
    }

    fn do_write(
        &mut self,
        fd: u32,
        buf: u64,
        count: u64,
        mem: &mut GuestMemory,
    ) -> Result<u64, Errno> {
        enum Plan {
            Stream(bool), // true = stdout, false = stderr
            File {
                path: String,
                offset: u64,
                append: bool,
            },
        }
        let plan = match self.fds.get(&fd).ok_or(Errno::BadF)? {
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
        };
        let want = count.min(MAX_IO_CHUNK as u64) as usize;
        match plan {
            Plan::Stream(is_stdout) => {
                if count == 0 {
                    return Ok(0);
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
                Ok(take as u64)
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
                let written = self
                    .fs
                    .write_at(
                        &path,
                        write_offset,
                        &data,
                        self.limits.max_file_bytes,
                        self.limits.max_fs_bytes,
                    )
                    .map_err(fs_errno)?;
                if let Some(FdEntry::File(file)) = self.fds.get_mut(&fd) {
                    file.offset = write_offset + written as u64;
                }
                Ok(written as u64)
            }
        }
    }

    fn validate_fd(&self, fd: u32, for_write: bool) -> Result<(), Errno> {
        match self.fds.get(&fd) {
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
            Some(FdEntry::Stdin) if for_write => Err(Errno::BadF),
            Some(FdEntry::Stdout | FdEntry::Stderr) if !for_write => Err(Errno::BadF),
            Some(_) => Ok(()),
        }
    }

    fn sys_readv(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.validate_fd(fd, false)?;
        let count = iovec_count(args[2])?;
        let mut total = 0u64;
        for idx in 0..count {
            let (base, len) = read_iovec(mem, args[1], idx)?;
            if len == 0 {
                continue;
            }
            match self.do_read(fd, base, len, mem) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if n < len {
                        break;
                    }
                }
                Err(err) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    return Err(err);
                }
            }
        }
        Ok(total)
    }

    fn sys_writev(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        self.validate_fd(fd, true)?;
        let count = iovec_count(args[2])?;
        let mut total = 0u64;
        for idx in 0..count {
            let (base, len) = read_iovec(mem, args[1], idx)?;
            if len == 0 {
                continue;
            }
            match self.do_write(fd, base, len, mem) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if n < len {
                        break;
                    }
                }
                Err(err) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    return Err(err);
                }
            }
        }
        Ok(total)
    }

    fn sys_lseek(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        let fd = u32::try_from(args[0]).map_err(|_| Errno::BadF)?;
        let offset = args[1] as i64;
        let whence = args[2];
        let (path, current_offset) = match self.fds.get(&fd).ok_or(Errno::BadF)? {
            FdEntry::File(file) => (file.path.clone(), file.offset),
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => return Err(Errno::SPipe),
        };
        let base: i128 = match whence {
            0 => 0,
            1 => i128::from(current_offset),
            2 => i128::from(self.fs.file_len(&path).ok_or(Errno::NoEnt)?),
            _ => return Err(Errno::Inval),
        };
        let target = base + i128::from(offset);
        if target < 0 {
            return Err(Errno::Inval);
        }
        let target = u64::try_from(target).map_err(|_| Errno::Overflow)?;
        if let Some(FdEntry::File(file)) = self.fds.get_mut(&fd) {
            file.offset = target;
        }
        Ok(target)
    }

    fn sys_brk(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let requested = args[0];
        let old = self.heap_end;
        if requested == 0 || requested < self.heap_start || requested == old {
            return Ok(old);
        }
        if requested > old {
            if requested > MMAP_BASE {
                return Ok(old);
            }
            let Some(new_mapped_end) = align_up_page(requested) else {
                return Ok(old);
            };
            if new_mapped_end > self.heap_mapped_end {
                let pages = (new_mapped_end - self.heap_mapped_end) / PAGE_SIZE_U64;
                let Ok(pages) = usize::try_from(pages) else {
                    return Ok(old);
                };
                if pages > self.limits.max_guest_pages
                    || mem.page_count().saturating_add(pages) > self.limits.max_guest_pages
                {
                    return Ok(old);
                }
                let Ok(len) = usize::try_from(new_mapped_end - self.heap_mapped_end) else {
                    return Ok(old);
                };
                if mem
                    .map(self.heap_mapped_end, len, Prot::READ_WRITE)
                    .is_err()
                {
                    return Ok(old);
                }
                self.heap_mapped_end = new_mapped_end;
            }
            self.heap_end = requested;
            return Ok(requested);
        }
        // Shrinking the break never fails. Pages fully above the new break are
        // returned to the address space.
        let Some(new_mapped_end) = align_up_page(requested) else {
            return Ok(old);
        };
        if new_mapped_end < self.heap_mapped_end {
            if let Ok(len) = usize::try_from(self.heap_mapped_end - new_mapped_end) {
                let _ = mem.unmap(new_mapped_end, len);
            }
            self.heap_mapped_end = new_mapped_end;
        }
        self.heap_end = requested;
        Ok(requested)
    }

    fn sys_mmap(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let hint = args[0];
        let length = args[1];
        let prot_bits = args[2];
        let flags = args[3];
        if length == 0 {
            return Err(Errno::Inval);
        }
        let allowed = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE;
        if flags & !allowed != 0 || flags & MAP_ANONYMOUS == 0 || flags & MAP_PRIVATE == 0 {
            return Err(Errno::Inval);
        }
        let prot = Prot::from_mmap_bits(prot_bits).ok_or(Errno::Inval)?;
        if prot.contains(Prot::WRITE) && prot.contains(Prot::EXEC) {
            return Err(Errno::Acces);
        }
        let pages_u64 = length.checked_add(PAGE_SIZE_U64 - 1).ok_or(Errno::NoMem)? / PAGE_SIZE_U64;
        if pages_u64 > self.limits.max_guest_pages as u64 {
            return Err(Errno::NoMem);
        }
        let pages = usize::try_from(pages_u64).map_err(|_| Errno::NoMem)?;
        if mem.page_count().saturating_add(pages) > self.limits.max_guest_pages {
            return Err(Errno::NoMem);
        }
        let bytes_u64 = pages_u64.checked_mul(PAGE_SIZE_U64).ok_or(Errno::NoMem)?;
        let bytes = usize::try_from(bytes_u64).map_err(|_| Errno::NoMem)?;
        if flags & MAP_FIXED != 0 {
            if hint == 0 || !hint.is_multiple_of(PAGE_SIZE_U64) {
                return Err(Errno::Inval);
            }
            let end = hint.checked_add(bytes_u64).ok_or(Errno::NoMem)?;
            if end > (1u64 << 48) {
                return Err(Errno::NoMem);
            }
            mem.unmap(hint, bytes).map_err(|_| Errno::Inval)?;
            mem.map(hint, bytes, prot).map_err(|_| Errno::NoMem)?;
            Ok(hint)
        } else {
            let addr = mem
                .find_free(MMAP_BASE, bytes, MMAP_TOP)
                .map_err(|_| Errno::NoMem)?;
            mem.map(addr, bytes, prot).map_err(|_| Errno::NoMem)?;
            Ok(addr)
        }
    }

    fn sys_munmap(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let addr = args[0];
        let length = args[1];
        if length == 0 || addr == 0 || !addr.is_multiple_of(PAGE_SIZE_U64) {
            return Err(Errno::Inval);
        }
        let len = usize::try_from(length).map_err(|_| Errno::Inval)?;
        mem.unmap(addr, len).map_err(|_| Errno::Inval)?;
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
        mem.protect(addr, len, prot).map_err(|err| match err {
            MemError::Unmapped(_) => Errno::NoMem,
            _ => Errno::Inval,
        })?;
        Ok(0)
    }

    fn sys_exit(&mut self, args: [u64; 6]) -> Result<u64, Errno> {
        // Linux exposes only the low 8 bits of the exit status to the parent.
        self.exit_code = Some((args[0] as u32 & 0xff) as i32);
        Ok(0)
    }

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
            _ => Err(Errno::Inval),
        }
    }

    fn sys_nanosleep(&mut self, args: [u64; 6], mem: &mut GuestMemory) -> Result<u64, Errno> {
        let raw = mem.read(args[0], 16).map_err(|_| Errno::Fault)?;
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
        let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        if sec < 0 || !(0..NANOS_PER_SEC as i64).contains(&nsec) {
            return Err(Errno::Inval);
        }
        let duration = (sec as u64)
            .checked_mul(NANOS_PER_SEC)
            .and_then(|v| v.checked_add(nsec as u64))
            .ok_or(Errno::Inval)?;
        if args[1] != 0 {
            // M0 never interrupts a sleep, so the remaining time is always zero.
            mem.write(args[1], &[0u8; 16]).map_err(|_| Errno::Fault)?;
        }
        self.clock_ns = self.clock_ns.saturating_add(duration);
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

fn align_up_page(value: u64) -> Option<u64> {
    value
        .checked_add(PAGE_SIZE_U64 - 1)
        .map(|v| v & !(PAGE_SIZE_U64 - 1))
}

fn encode_timespec(ns: u64) -> [u8; 16] {
    let sec = (ns / NANOS_PER_SEC) as i64;
    let nsec = (ns % NANOS_PER_SEC) as i64;
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&sec.to_le_bytes());
    out[8..16].copy_from_slice(&nsec.to_le_bytes());
    out
}

fn read_path(mem: &GuestMemory, addr: u64) -> Result<String, Errno> {
    let bytes = mem.read_cstr(addr, PATH_MAX).map_err(|err| match err {
        MemError::StringTooLong => Errno::NameTooLong,
        _ => Errno::Fault,
    })?;
    String::from_utf8(bytes).map_err(|_| Errno::Inval)
}

fn fs_errno(err: FsError) -> Errno {
    match err {
        FsError::Exists => Errno::Exists,
        FsError::NotFound => Errno::NoEnt,
        FsError::NotDir => Errno::NotDir,
        FsError::IsDir => Errno::IsDir,
        FsError::NoSpace => Errno::NoSpc,
        FsError::TooBig => Errno::FBig,
        FsError::InvalidPath => Errno::Inval,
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
