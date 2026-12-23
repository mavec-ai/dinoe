//! File-control constants from Linux `include/uapi/asm-generic/fcntl.h`.

/// Access mode mask for `openat` flags.
pub const O_ACCMODE: u32 = 0o3;
/// Read-only access.
pub const O_RDONLY: u32 = 0o0;
/// Write-only access.
pub const O_WRONLY: u32 = 0o1;
/// Read-write access.
pub const O_RDWR: u32 = 0o2;
/// Create the file if it does not exist.
pub const O_CREAT: u32 = 0o100;
/// Fail if the file already exists (with `O_CREAT`).
pub const O_EXCL: u32 = 0o200;
/// Truncate the file to zero length.
pub const O_TRUNC: u32 = 0o1000;
/// Append writes to the end of the file.
pub const O_APPEND: u32 = 0o2000;
/// Non-blocking mode (accepted; Dinoe M0 has no blocking I/O).
pub const O_NONBLOCK: u32 = 0o4000;
/// Fail unless the path is a directory.
pub const O_DIRECTORY: u32 = 0o200000;
/// Close-on-exec flag (accepted; Dinoe M0 does not execute new images).
pub const O_CLOEXEC: u32 = 0o2000000;

/// Special `dirfd` value meaning "interpret the path relative to cwd".
///
/// This is the Linux syscall ABI value (`-100` in `int`); it is also
/// re-exported as [`crate::AT_FDCWD`] for callers that work with `i64`.
pub const AT_FDCWD: i32 = -100;
