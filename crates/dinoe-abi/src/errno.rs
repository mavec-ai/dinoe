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
    /// No such process.
    Srch = 3,
    /// Interrupted system call.
    Intr = 4,
    /// I/O error.
    Io = 5,
    /// No such device or address.
    NoXio = 6,
    /// Argument list too long.
    Big = 7,
    /// Exec format error.
    NoExec = 8,
    /// Bad file descriptor.
    BadF = 9,
    /// No child processes.
    Child = 10,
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
    /// Invalid cross-device link.
    XDev = 18,
    /// No such device.
    NoDev = 19,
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
    /// Broken pipe.
    Pipe = 32,
    /// Domain error.
    Dom = 33,
    /// Result too large / range error.
    Range = 34,
    /// File name too long.
    NameTooLong = 36,
    /// Function not implemented.
    NoSys = 38,
    /// Directory not empty.
    NotEmpty = 39,
    /// Too many levels of symbolic links.
    Loop = 40,
    /// Protocol error.
    Proto = 71,
    /// Value too large for defined data type.
    Overflow = 75,
    /// Socket operation on non-socket.
    NotSock = 88,
    /// Destination address required.
    DestAddrReq = 89,
    /// Message too long.
    MsgSize = 90,
    /// Protocol wrong type for socket.
    ProtoType = 91,
    /// Protocol not available.
    NoProtoOpt = 92,
    /// Protocol not supported.
    ProtoNoSupport = 93,
    /// Socket type not supported.
    SockTypeNoSupport = 94,
    /// Operation not supported.
    NotSup = 95,
    /// Address family not supported by protocol.
    AddrFamilySupport = 97,
    /// Address already in use.
    AddrInUse = 98,
    /// Cannot assign requested address.
    AddrNotAvail = 99,
    /// Network is unreachable.
    NetUnreach = 101,
    /// Software caused connection abort.
    ConnAborted = 103,
    /// Connection reset by peer.
    ConnReset = 104,
    /// No buffer space available.
    NoBufs = 105,
    /// Transport endpoint is already connected.
    IsConn = 106,
    /// Transport endpoint is not connected.
    NotConn = 107,
    /// Connection refused.
    ConnRefused = 111,
    /// No route to host.
    HostUnreach = 113,
    /// Operation already in progress.
    Already = 114,
    /// Connection timed out / futex timeout expired.
    TimedOut = 110,
    /// Operation now in progress.
    InProgress = 115,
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
            3 => Self::Srch,
            4 => Self::Intr,
            5 => Self::Io,
            6 => Self::NoXio,
            7 => Self::Big,
            8 => Self::NoExec,
            9 => Self::BadF,
            10 => Self::Child,
            11 => Self::Again,
            12 => Self::NoMem,
            13 => Self::Acces,
            14 => Self::Fault,
            16 => Self::Busy,
            17 => Self::Exists,
            18 => Self::XDev,
            19 => Self::NoDev,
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
            32 => Self::Pipe,
            33 => Self::Dom,
            34 => Self::Range,
            36 => Self::NameTooLong,
            38 => Self::NoSys,
            39 => Self::NotEmpty,
            40 => Self::Loop,
            71 => Self::Proto,
            75 => Self::Overflow,
            88 => Self::NotSock,
            89 => Self::DestAddrReq,
            90 => Self::MsgSize,
            91 => Self::ProtoType,
            92 => Self::NoProtoOpt,
            93 => Self::ProtoNoSupport,
            94 => Self::SockTypeNoSupport,
            95 => Self::NotSup,
            97 => Self::AddrFamilySupport,
            98 => Self::AddrInUse,
            99 => Self::AddrNotAvail,
            101 => Self::NetUnreach,
            103 => Self::ConnAborted,
            104 => Self::ConnReset,
            105 => Self::NoBufs,
            106 => Self::IsConn,
            107 => Self::NotConn,
            110 => Self::TimedOut,
            111 => Self::ConnRefused,
            113 => Self::HostUnreach,
            114 => Self::Already,
            115 => Self::InProgress,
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
            Self::Srch => "ESRCH",
            Self::Intr => "EINTR",
            Self::Io => "EIO",
            Self::NoXio => "ENXIO",
            Self::Big => "E2BIG",
            Self::NoExec => "ENOEXEC",
            Self::BadF => "EBADF",
            Self::Child => "ECHILD",
            Self::Again => "EAGAIN",
            Self::NoMem => "ENOMEM",
            Self::Acces => "EACCES",
            Self::Fault => "EFAULT",
            Self::Busy => "EBUSY",
            Self::Exists => "EEXIST",
            Self::XDev => "EXDEV",
            Self::NoDev => "ENODEV",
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
            Self::Pipe => "EPIPE",
            Self::Dom => "EDOM",
            Self::Range => "ERANGE",
            Self::NameTooLong => "ENAMETOOLONG",
            Self::NoSys => "ENOSYS",
            Self::NotEmpty => "ENOTEMPTY",
            Self::Loop => "ELOOP",
            Self::Proto => "EPROTO",
            Self::Overflow => "EOVERFLOW",
            Self::NotSock => "ENOTSOCK",
            Self::DestAddrReq => "EDESTADDRREQ",
            Self::MsgSize => "EMSGSIZE",
            Self::ProtoType => "EPROTOTYPE",
            Self::NoProtoOpt => "ENOPROTOOPT",
            Self::ProtoNoSupport => "EPROTONOSUPPORT",
            Self::SockTypeNoSupport => "ESOCKTNOSUPPORT",
            Self::NotSup => "EOPNOTSUPP",
            Self::AddrFamilySupport => "EAFNOSUPPORT",
            Self::AddrInUse => "EADDRINUSE",
            Self::AddrNotAvail => "EADDRNOTAVAIL",
            Self::NetUnreach => "ENETUNREACH",
            Self::ConnAborted => "ECONNABORTED",
            Self::ConnReset => "ECONNRESET",
            Self::NoBufs => "ENOBUFS",
            Self::IsConn => "EISCONN",
            Self::NotConn => "ENOTCONN",
            Self::TimedOut => "ETIMEDOUT",
            Self::ConnRefused => "ECONNREFUSED",
            Self::HostUnreach => "EHOSTUNREACH",
            Self::Already => "EALREADY",
            Self::InProgress => "EINPROGRESS",
        }
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for Errno {}
