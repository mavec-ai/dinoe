//! Linux `asm-generic` syscall numbers implemented by Dinoe's kernel.

use serde::{Deserialize, Serialize};

/// A syscall number in the Linux `asm-generic` (AArch64) syscall table.
///
/// Only syscalls in Dinoe's implemented surface have a variant. Every other
/// number is treated as unimplemented and returns `-ENOSYS`, exactly as a Linux
/// kernel does for a syscall it does not know.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Sysno {
    /// `getcwd(2)`
    Getcwd = 17,
    /// `dup(2)`
    Dup = 23,
    /// `dup3(2)`
    Dup3 = 24,
    /// `fcntl(2)` (file descriptor and status flag subset)
    Fcntl = 25,
    /// `ioctl(2)` (terminal probes return `ENOTTY`)
    Ioctl = 29,
    /// `flock(2)` (advisory lock operations accepted; no cross-process exclusion)
    Flock = 32,
    /// `mknodat(2)` (character and regular nodes)
    Mknodat = 33,
    /// `mkdirat(2)`
    Mkdirat = 34,
    /// `unlinkat(2)`
    Unlinkat = 35,
    /// `statfs(2)` (deterministic synthetic filesystem statistics)
    Statfs = 43,
    /// `fstatfs(2)` (deterministic synthetic filesystem statistics)
    Fstatfs = 44,
    /// `ftruncate(2)`
    Ftruncate = 46,
    /// `faccessat(2)`
    Faccessat = 48,
    /// `chdir(2)`
    Chdir = 49,
    /// `fchdir(2)`
    Fchdir = 50,
    /// `fchmod(2)` (mode bits are stored as inode metadata; no DAC enforcement)
    Fchmod = 52,
    /// `fchmodat(2)` (legacy 3-argument syscall; mode metadata only)
    Fchmodat = 53,
    /// `fchownat(2)` (ownership metadata; no capability enforcement)
    Fchownat = 54,
    /// `fchown(2)` (ownership metadata; no capability enforcement)
    Fchown = 55,
    /// `openat(2)`
    Openat = 56,
    /// `close(2)`
    Close = 57,
    /// `getdents64(2)`
    Getdents64 = 61,
    /// `lseek(2)`
    Lseek = 62,
    /// `read(2)`
    Read = 63,
    /// `write(2)`
    Write = 64,
    /// `readv(2)`
    Readv = 65,
    /// `writev(2)`
    Writev = 66,
    /// `readlinkat(2)`
    Readlinkat = 78,
    /// `newfstatat(2)`
    Newfstatat = 79,
    /// `fstat(2)`
    Fstat = 80,
    /// `utimensat(2)` (stores inode atime/mtime/ctime metadata)
    Utimensat = 88,
    /// `exit(2)`
    Exit = 93,
    /// `exit_group(2)`
    ExitGroup = 94,
    /// `set_tid_address(2)`
    SetTidAddress = 96,
    /// `set_robust_list(2)`
    SetRobustList = 99,
    /// `timerfd_create(2)`
    TimerfdCreate = 85,
    /// `timerfd_settime(2)`
    TimerfdSettime = 86,
    /// `timerfd_gettime(2)`
    TimerfdGettime = 87,
    /// `nanosleep(2)`
    Nanosleep = 101,
    /// `getitimer(2)`
    Getitimer = 102,
    /// `setitimer(2)`
    Setitimer = 103,
    /// `timer_create(2)`
    TimerCreate = 107,
    /// `timer_gettime(2)`
    TimerGettime = 108,
    /// `timer_getoverrun(2)`
    TimerGetoverrun = 109,
    /// `timer_settime(2)`
    TimerSettime = 110,
    /// `timer_delete(2)`
    TimerDelete = 111,
    /// `clock_gettime(2)`
    ClockGettime = 113,
    /// `clock_getres(2)`
    ClockGetres = 114,
    /// `clock_nanosleep(2)`
    ClockNanosleep = 115,
    /// `sched_getaffinity(2)`
    SchedGetaffinity = 123,
    /// `sched_yield(2)`
    SchedYield = 124,
    /// `sigaltstack(2)`
    Sigaltstack = 132,
    /// `rt_sigaction(2)`
    RtSigaction = 134,
    /// `rt_sigprocmask(2)`
    RtSigprocmask = 135,
    /// `setregid(2)` (per-thread Linux credentials)
    Setregid = 143,
    /// `setgid(2)`
    Setgid = 144,
    /// `setreuid(2)`
    Setreuid = 145,
    /// `setuid(2)`
    Setuid = 146,
    /// `setresuid(2)`
    Setresuid = 147,
    /// `getresuid(2)`
    Getresuid = 148,
    /// `setresgid(2)`
    Setresgid = 149,
    /// `getresgid(2)`
    Getresgid = 150,
    /// `setfsuid(2)`
    Setfsuid = 151,
    /// `setfsgid(2)`
    Setfsgid = 152,
    /// `uname(2)`
    Uname = 160,
    /// `getrlimit(2)` (fixed synthetic limits)
    Getrlimit = 163,
    /// `setrlimit(2)` (accepts within fixed maxima)
    Setrlimit = 164,
    /// `umask(2)`
    Umask = 166,
    /// `prctl(2)` (benign probes succeed)
    Prctl = 167,
    /// `gettimeofday(2)`
    Gettimeofday = 169,
    /// `getpid(2)`
    Getpid = 172,
    /// `getppid(2)`
    Getppid = 173,
    /// `getuid(2)`
    Getuid = 174,
    /// `geteuid(2)`
    Geteuid = 175,
    /// `getgid(2)`
    Getgid = 176,
    /// `getegid(2)`
    Getegid = 177,
    /// `gettid(2)`
    Gettid = 178,
    /// `brk(2)`
    Brk = 214,
    /// `munmap(2)`
    Munmap = 215,
    /// `mmap(2)` (anonymous and read-only file-backed private mappings)
    Mmap = 222,
    /// `mprotect(2)`
    Mprotect = 226,
    /// `msync(2)` (shared mapping write-back and validation)
    Msync = 227,
    /// `mlock(2)` (no-op)
    Mlock = 228,
    /// `mlockall(2)` (no-op)
    Mlockall = 230,
    /// `madvise(2)` (no-op)
    Madvise = 233,
    /// `prlimit64(2)` (fixed synthetic limits)
    Prlimit64 = 261,
    /// `getrandom(2)`
    Getrandom = 278,
    /// `membarrier(2)` (no-op, single task)
    Membarrier = 283,
    /// `faccessat2(2)`
    Faccessat2 = 439,
    /// `sendfile(2)` (regular files and captured stdio)
    Sendfile = 71,
    /// `symlinkat(2)`
    Symlinkat = 36,
    /// `linkat(2)`
    Linkat = 37,
    /// `renameat(2)`
    Renameat = 38,
    /// `getgroups(2)` (per-thread sorted supplementary groups)
    Getgroups = 158,
    /// `setgroups(2)` (root-only, bounded sorted supplementary groups)
    Setgroups = 159,
    /// `renameat2(2)` (`RENAME_NOREPLACE` only)
    Renameat2 = 276,
    /// `clone(2)` (M2a: process fork with exit-signal flags; thread flags return `ENOSYS`)
    Clone = 220,
    /// `execve(2)`
    Execve = 221,
    /// `wait4(2)`
    Wait4 = 260,
    /// `pipe2(2)`
    Pipe2 = 59,
    /// `kill(2)`
    Kill = 129,
    /// `tkill(2)`
    Tkill = 130,
    /// `tgkill(2)`
    Tgkill = 131,
    /// `rt_sigreturn(2)`
    RtSigreturn = 139,
    /// `getpgid(2)`
    Getpgid = 155,
    /// `setpgid(2)`
    Setpgid = 154,
    /// `getsid(2)`
    Getsid = 156,
    /// `setsid(2)`
    Setsid = 157,
    /// `ppoll(2)` (readiness, virtual-clock timeout and temporary sigmask)
    Ppoll = 73,
    /// `rt_sigsuspend(2)`
    RtSigsuspend = 133,
    /// `eventfd2(2)`
    Eventfd2 = 19,
    /// `epoll_create1(2)`
    EpollCreate1 = 20,
    /// `epoll_ctl(2)`
    EpollCtl = 21,
    /// `epoll_pwait(2)`
    EpollPwait = 22,
    /// `futex(2)`
    Futex = 98,
    /// `epoll_pwait2(2)`
    EpollPwait2 = 441,
    /// `fchmodat2(2)` (flags-aware mode change)
    Fchmodat2 = 452,
    /// `socket(2)` (`AF_UNIX` only)
    Socket = 198,
    /// `socketpair(2)` (`AF_UNIX` only)
    Socketpair = 199,
    /// `bind(2)` (`AF_UNIX` pathname/abstract)
    Bind = 200,
    /// `listen(2)` (`AF_UNIX` stream/seqpacket)
    Listen = 201,
    /// `accept(2)`
    Accept = 202,
    /// `connect(2)` (`AF_UNIX`)
    Connect = 203,
    /// `getsockname(2)`
    Getsockname = 204,
    /// `getpeername(2)`
    Getpeername = 205,
    /// `sendto(2)` (also send without destination)
    Sendto = 206,
    /// `recvfrom(2)` (also recv without source address)
    Recvfrom = 207,
    /// `setsockopt(2)` (SOL_SOCKET subset)
    Setsockopt = 208,
    /// `getsockopt(2)` (SOL_SOCKET subset)
    Getsockopt = 209,
    /// `shutdown(2)` (`SHUT_RD`/`SHUT_WR`/`SHUT_RDWR`)
    Shutdown = 210,
    /// `accept4(2)` (SOCK_NONBLOCK/SOCK_CLOEXEC flags)
    Accept4 = 242,
}

/// Number of implemented Linux syscall numbers in [`Sysno`].
pub const SYSCALL_COUNT: usize = 131;

impl Sysno {
    /// Decode a raw syscall number. Returns `None` for numbers outside the
    /// implemented surface.
    #[must_use]
    pub const fn from_u64(nr: u64) -> Option<Self> {
        match nr {
            17 => Some(Self::Getcwd),
            23 => Some(Self::Dup),
            24 => Some(Self::Dup3),
            25 => Some(Self::Fcntl),
            29 => Some(Self::Ioctl),
            32 => Some(Self::Flock),
            33 => Some(Self::Mknodat),
            34 => Some(Self::Mkdirat),
            35 => Some(Self::Unlinkat),
            43 => Some(Self::Statfs),
            44 => Some(Self::Fstatfs),
            46 => Some(Self::Ftruncate),
            48 => Some(Self::Faccessat),
            49 => Some(Self::Chdir),
            50 => Some(Self::Fchdir),
            52 => Some(Self::Fchmod),
            53 => Some(Self::Fchmodat),
            54 => Some(Self::Fchownat),
            55 => Some(Self::Fchown),
            56 => Some(Self::Openat),
            57 => Some(Self::Close),
            61 => Some(Self::Getdents64),
            62 => Some(Self::Lseek),
            63 => Some(Self::Read),
            64 => Some(Self::Write),
            65 => Some(Self::Readv),
            66 => Some(Self::Writev),
            78 => Some(Self::Readlinkat),
            79 => Some(Self::Newfstatat),
            80 => Some(Self::Fstat),
            88 => Some(Self::Utimensat),
            93 => Some(Self::Exit),
            94 => Some(Self::ExitGroup),
            96 => Some(Self::SetTidAddress),
            99 => Some(Self::SetRobustList),
            85 => Some(Self::TimerfdCreate),
            86 => Some(Self::TimerfdSettime),
            87 => Some(Self::TimerfdGettime),
            101 => Some(Self::Nanosleep),
            102 => Some(Self::Getitimer),
            103 => Some(Self::Setitimer),
            107 => Some(Self::TimerCreate),
            108 => Some(Self::TimerGettime),
            109 => Some(Self::TimerGetoverrun),
            110 => Some(Self::TimerSettime),
            111 => Some(Self::TimerDelete),
            113 => Some(Self::ClockGettime),
            114 => Some(Self::ClockGetres),
            115 => Some(Self::ClockNanosleep),
            123 => Some(Self::SchedGetaffinity),
            124 => Some(Self::SchedYield),
            132 => Some(Self::Sigaltstack),
            134 => Some(Self::RtSigaction),
            135 => Some(Self::RtSigprocmask),
            143 => Some(Self::Setregid),
            144 => Some(Self::Setgid),
            145 => Some(Self::Setreuid),
            146 => Some(Self::Setuid),
            147 => Some(Self::Setresuid),
            148 => Some(Self::Getresuid),
            149 => Some(Self::Setresgid),
            150 => Some(Self::Getresgid),
            151 => Some(Self::Setfsuid),
            152 => Some(Self::Setfsgid),
            160 => Some(Self::Uname),
            163 => Some(Self::Getrlimit),
            164 => Some(Self::Setrlimit),
            166 => Some(Self::Umask),
            167 => Some(Self::Prctl),
            169 => Some(Self::Gettimeofday),
            172 => Some(Self::Getpid),
            173 => Some(Self::Getppid),
            174 => Some(Self::Getuid),
            175 => Some(Self::Geteuid),
            176 => Some(Self::Getgid),
            177 => Some(Self::Getegid),
            178 => Some(Self::Gettid),
            214 => Some(Self::Brk),
            215 => Some(Self::Munmap),
            222 => Some(Self::Mmap),
            226 => Some(Self::Mprotect),
            227 => Some(Self::Msync),
            228 => Some(Self::Mlock),
            230 => Some(Self::Mlockall),
            233 => Some(Self::Madvise),
            261 => Some(Self::Prlimit64),
            278 => Some(Self::Getrandom),
            283 => Some(Self::Membarrier),
            439 => Some(Self::Faccessat2),
            71 => Some(Self::Sendfile),
            36 => Some(Self::Symlinkat),
            37 => Some(Self::Linkat),
            38 => Some(Self::Renameat),
            158 => Some(Self::Getgroups),
            159 => Some(Self::Setgroups),
            276 => Some(Self::Renameat2),
            220 => Some(Self::Clone),
            221 => Some(Self::Execve),
            260 => Some(Self::Wait4),
            59 => Some(Self::Pipe2),
            129 => Some(Self::Kill),
            130 => Some(Self::Tkill),
            131 => Some(Self::Tgkill),
            139 => Some(Self::RtSigreturn),
            155 => Some(Self::Getpgid),
            154 => Some(Self::Setpgid),
            156 => Some(Self::Getsid),
            157 => Some(Self::Setsid),
            73 => Some(Self::Ppoll),
            133 => Some(Self::RtSigsuspend),
            19 => Some(Self::Eventfd2),
            20 => Some(Self::EpollCreate1),
            21 => Some(Self::EpollCtl),
            22 => Some(Self::EpollPwait),
            98 => Some(Self::Futex),
            441 => Some(Self::EpollPwait2),
            452 => Some(Self::Fchmodat2),
            198 => Some(Self::Socket),
            199 => Some(Self::Socketpair),
            200 => Some(Self::Bind),
            201 => Some(Self::Listen),
            202 => Some(Self::Accept),
            203 => Some(Self::Connect),
            204 => Some(Self::Getsockname),
            205 => Some(Self::Getpeername),
            206 => Some(Self::Sendto),
            207 => Some(Self::Recvfrom),
            208 => Some(Self::Setsockopt),
            209 => Some(Self::Getsockopt),
            210 => Some(Self::Shutdown),
            242 => Some(Self::Accept4),
            _ => None,
        }
    }

    /// The raw syscall number.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    /// Lower-case Linux syscall name, used in diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Getcwd => "getcwd",
            Self::Dup => "dup",
            Self::Dup3 => "dup3",
            Self::Fcntl => "fcntl",
            Self::Ioctl => "ioctl",
            Self::Flock => "flock",
            Self::Mknodat => "mknodat",
            Self::Mkdirat => "mkdirat",
            Self::Unlinkat => "unlinkat",
            Self::Statfs => "statfs",
            Self::Fstatfs => "fstatfs",
            Self::Ftruncate => "ftruncate",
            Self::Faccessat => "faccessat",
            Self::Chdir => "chdir",
            Self::Fchdir => "fchdir",
            Self::Fchmod => "fchmod",
            Self::Fchmodat => "fchmodat",
            Self::Fchownat => "fchownat",
            Self::Fchown => "fchown",
            Self::Openat => "openat",
            Self::Close => "close",
            Self::Getdents64 => "getdents64",
            Self::Lseek => "lseek",
            Self::Read => "read",
            Self::Write => "write",
            Self::Readv => "readv",
            Self::Writev => "writev",
            Self::Readlinkat => "readlinkat",
            Self::Newfstatat => "newfstatat",
            Self::Fstat => "fstat",
            Self::Utimensat => "utimensat",
            Self::Exit => "exit",
            Self::ExitGroup => "exit_group",
            Self::SetTidAddress => "set_tid_address",
            Self::SetRobustList => "set_robust_list",
            Self::TimerfdCreate => "timerfd_create",
            Self::TimerfdSettime => "timerfd_settime",
            Self::TimerfdGettime => "timerfd_gettime",
            Self::Nanosleep => "nanosleep",
            Self::Getitimer => "getitimer",
            Self::Setitimer => "setitimer",
            Self::TimerCreate => "timer_create",
            Self::TimerGettime => "timer_gettime",
            Self::TimerGetoverrun => "timer_getoverrun",
            Self::TimerSettime => "timer_settime",
            Self::TimerDelete => "timer_delete",
            Self::ClockGettime => "clock_gettime",
            Self::ClockGetres => "clock_getres",
            Self::ClockNanosleep => "clock_nanosleep",
            Self::SchedGetaffinity => "sched_getaffinity",
            Self::SchedYield => "sched_yield",
            Self::Sigaltstack => "sigaltstack",
            Self::RtSigaction => "rt_sigaction",
            Self::RtSigprocmask => "rt_sigprocmask",
            Self::Setregid => "setregid",
            Self::Setgid => "setgid",
            Self::Setreuid => "setreuid",
            Self::Setuid => "setuid",
            Self::Setresuid => "setresuid",
            Self::Getresuid => "getresuid",
            Self::Setresgid => "setresgid",
            Self::Getresgid => "getresgid",
            Self::Setfsuid => "setfsuid",
            Self::Setfsgid => "setfsgid",
            Self::Uname => "uname",
            Self::Getrlimit => "getrlimit",
            Self::Setrlimit => "setrlimit",
            Self::Umask => "umask",
            Self::Prctl => "prctl",
            Self::Gettimeofday => "gettimeofday",
            Self::Getpid => "getpid",
            Self::Getppid => "getppid",
            Self::Getuid => "getuid",
            Self::Geteuid => "geteuid",
            Self::Getgid => "getgid",
            Self::Getegid => "getegid",
            Self::Gettid => "gettid",
            Self::Brk => "brk",
            Self::Munmap => "munmap",
            Self::Mmap => "mmap",
            Self::Mprotect => "mprotect",
            Self::Msync => "msync",
            Self::Mlock => "mlock",
            Self::Mlockall => "mlockall",
            Self::Madvise => "madvise",
            Self::Prlimit64 => "prlimit64",
            Self::Getrandom => "getrandom",
            Self::Membarrier => "membarrier",
            Self::Faccessat2 => "faccessat2",
            Self::Sendfile => "sendfile",
            Self::Symlinkat => "symlinkat",
            Self::Linkat => "linkat",
            Self::Renameat => "renameat",
            Self::Getgroups => "getgroups",
            Self::Setgroups => "setgroups",
            Self::Renameat2 => "renameat2",
            Self::Clone => "clone",
            Self::Execve => "execve",
            Self::Wait4 => "wait4",
            Self::Pipe2 => "pipe2",
            Self::Kill => "kill",
            Self::Tkill => "tkill",
            Self::Tgkill => "tgkill",
            Self::RtSigreturn => "rt_sigreturn",
            Self::Getpgid => "getpgid",
            Self::Setpgid => "setpgid",
            Self::Getsid => "getsid",
            Self::Setsid => "setsid",
            Self::Ppoll => "ppoll",
            Self::RtSigsuspend => "rt_sigsuspend",
            Self::Eventfd2 => "eventfd2",
            Self::EpollCreate1 => "epoll_create1",
            Self::EpollCtl => "epoll_ctl",
            Self::EpollPwait => "epoll_pwait",
            Self::EpollPwait2 => "epoll_pwait2",
            Self::Futex => "futex",
            Self::Fchmodat2 => "fchmodat2",
            Self::Socket => "socket",
            Self::Socketpair => "socketpair",
            Self::Bind => "bind",
            Self::Listen => "listen",
            Self::Accept => "accept",
            Self::Connect => "connect",
            Self::Getsockname => "getsockname",
            Self::Getpeername => "getpeername",
            Self::Sendto => "sendto",
            Self::Recvfrom => "recvfrom",
            Self::Setsockopt => "setsockopt",
            Self::Getsockopt => "getsockopt",
            Self::Shutdown => "shutdown",
            Self::Accept4 => "accept4",
        }
    }
}
