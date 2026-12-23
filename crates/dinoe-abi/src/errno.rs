//! Linux errno values and the negative-return encoding used in `x0`.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Linux `errno` values used by Dinoe's kernel.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Errno {
    /// Operation not permitted.
    Perm = 1,
    /// No such file or directory.
    NoEnt = 2,
    /// I/O error.
    Io = 5,
    /// Bad file descriptor.
    BadF = 9,
    /// Resource temporarily unavailable.
    Again = 11,
    /// Out of memory.
    NoMem = 12,
    /// Permission denied.
    Acces = 13,
    /// Bad address.
    Fault = 14,
    /// Device or resource busy.
    Busy = 16,
    /// File exists.
    Exists = 17,
    /// Not a directory.
    NotDir = 20,
    /// Is a directory.
    IsDir = 21,
    /// Invalid argument.
    Inval = 22,
    /// Too many open files (per process).
    MFile = 24,
    /// Inappropriate ioctl for device.
    NotTy = 25,
    /// Too many open files (system-wide).
    NFile = 23,
    /// File too large.
    FBig = 27,
    /// No space left on device.
    NoSpc = 28,
    /// Illegal seek (e.g. on a pipe or terminal).
    SPipe = 29,
    /// Read-only file system.
    Rofs = 30,
    /// Result too large / domain error.
    Range = 34,
    /// File name too long.
    NameTooLong = 36,
    /// Function not implemented.
    NoSys = 38,
    /// Directory not empty.
    NotEmpty = 39,
    /// Too many levels of symbolic links.
    Loop = 40,
    /// Value too large for defined data type.
    Overflow = 75,
    /// Operation not supported.
    NotSup = 95,
}

impl Errno {
    /// Encode this errno as the Linux syscall return register (`-errno`).
    #[must_use]
    pub const fn return_value(self) -> i64 {
        -(self as i64)
    }

    /// Decode a syscall return value in `[-4095, -1]` back to an errno.
    #[must_use]
    pub const fn from_return_value(value: i64) -> Option<Self> {
        if value >= 0 || value < -crate::ERRNO_MAX {
            return None;
        }
        let code = (-value) as i32;
        let errno = match code {
            1 => Self::Perm,
            2 => Self::NoEnt,
            5 => Self::Io,
            9 => Self::BadF,
            11 => Self::Again,
            12 => Self::NoMem,
            13 => Self::Acces,
            14 => Self::Fault,
            16 => Self::Busy,
            17 => Self::Exists,
            20 => Self::NotDir,
            21 => Self::IsDir,
            22 => Self::Inval,
            23 => Self::NFile,
            24 => Self::MFile,
            25 => Self::NotTy,
            27 => Self::FBig,
            28 => Self::NoSpc,
            29 => Self::SPipe,
            30 => Self::Rofs,
            34 => Self::Range,
            36 => Self::NameTooLong,
            38 => Self::NoSys,
            39 => Self::NotEmpty,
            40 => Self::Loop,
            75 => Self::Overflow,
            95 => Self::NotSup,
            _ => return None,
        };
        Some(errno)
    }

    /// The lower-case Linux name, e.g. `"ENOSYS"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Perm => "EPERM",
            Self::NoEnt => "ENOENT",
            Self::Io => "EIO",
            Self::BadF => "EBADF",
            Self::Again => "EAGAIN",
            Self::NoMem => "ENOMEM",
            Self::Acces => "EACCES",
            Self::Fault => "EFAULT",
            Self::Busy => "EBUSY",
            Self::Exists => "EEXIST",
            Self::NotDir => "ENOTDIR",
            Self::IsDir => "EISDIR",
            Self::Inval => "EINVAL",
            Self::MFile => "EMFILE",
            Self::NotTy => "ENOTTY",
            Self::NFile => "ENFILE",
            Self::FBig => "EFBIG",
            Self::NoSpc => "ENOSPC",
            Self::SPipe => "ESPIPE",
            Self::Rofs => "EROFS",
            Self::Range => "ERANGE",
            Self::NameTooLong => "ENAMETOOLONG",
            Self::NoSys => "ENOSYS",
            Self::NotEmpty => "ENOTEMPTY",
            Self::Loop => "ELOOP",
            Self::Overflow => "EOVERFLOW",
            Self::NotSup => "EOPNOTSUPP",
        }
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for Errno {}
