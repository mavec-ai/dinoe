//! Linux `asm-generic` syscall numbers implemented by Dinoe's M0 kernel.

use serde::{Deserialize, Serialize};

/// A syscall number in the Linux `asm-generic` (AArch64) syscall table.
///
/// Only syscalls in Dinoe's implemented surface have a variant. Every other
/// number is treated as unimplemented and returns `-ENOSYS`, exactly as a Linux
/// kernel does for a syscall it does not know.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Sysno {
    /// `openat(2)`
    Openat = 56,
    /// `close(2)`
    Close = 57,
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
    /// `exit(2)`
    Exit = 93,
    /// `exit_group(2)`
    ExitGroup = 94,
    /// `set_tid_address(2)`
    SetTidAddress = 96,
    /// `set_robust_list(2)`
    SetRobustList = 99,
    /// `nanosleep(2)`
    Nanosleep = 101,
    /// `clock_gettime(2)`
    ClockGettime = 113,
    /// `clock_getres(2)`
    ClockGetres = 114,
    /// `uname(2)`
    Uname = 160,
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
    /// `mmap(2)`
    Mmap = 222,
    /// `mprotect(2)`
    Mprotect = 226,
    /// `getrandom(2)`
    Getrandom = 278,
}

impl Sysno {
    /// Decode a raw syscall number. Returns `None` for numbers outside the
    /// implemented M0 surface.
    #[must_use]
    pub const fn from_u64(nr: u64) -> Option<Self> {
        match nr {
            56 => Some(Self::Openat),
            57 => Some(Self::Close),
            62 => Some(Self::Lseek),
            63 => Some(Self::Read),
            64 => Some(Self::Write),
            65 => Some(Self::Readv),
            66 => Some(Self::Writev),
            93 => Some(Self::Exit),
            94 => Some(Self::ExitGroup),
            96 => Some(Self::SetTidAddress),
            99 => Some(Self::SetRobustList),
            101 => Some(Self::Nanosleep),
            113 => Some(Self::ClockGettime),
            114 => Some(Self::ClockGetres),
            160 => Some(Self::Uname),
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
            278 => Some(Self::Getrandom),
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
            Self::Openat => "openat",
            Self::Close => "close",
            Self::Lseek => "lseek",
            Self::Read => "read",
            Self::Write => "write",
            Self::Readv => "readv",
            Self::Writev => "writev",
            Self::Exit => "exit",
            Self::ExitGroup => "exit_group",
            Self::SetTidAddress => "set_tid_address",
            Self::SetRobustList => "set_robust_list",
            Self::Nanosleep => "nanosleep",
            Self::ClockGettime => "clock_gettime",
            Self::ClockGetres => "clock_getres",
            Self::Uname => "uname",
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
            Self::Getrandom => "getrandom",
        }
    }
}
