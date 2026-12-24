//! File-control constants from the Linux AArch64 UAPI (`arch/arm64` overrides
//! of the asm-generic values).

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
/// Non-blocking mode (accepted; single-task execution never blocks).
pub const O_NONBLOCK: u32 = 0o4000;
/// Fail unless the path is a directory.
pub const O_DIRECTORY: u32 = 0o40000;
/// Do not make the file the controlling terminal (accepted/no-op).
pub const O_NOCTTY: u32 = 0o400;
/// Synchronized data writes (accepted/no-op on MemFs).
pub const O_DSYNC: u32 = 0o10000;
/// Direct disk access hint (accepted/no-op on MemFs).
pub const O_DIRECT: u32 = 0o200000;
/// Large-file flag (accepted/no-op on 64-bit).
pub const O_LARGEFILE: u32 = 0o400000;
/// Synchronized writes (accepted/no-op on MemFs).
pub const O_SYNC: u32 = 0o4010000;
/// Do not follow a final symlink (`ELOOP` for symlink paths).
pub const O_NOFOLLOW: u32 = 0o100000;
/// Close-on-exec flag (accepted; single-task M1 does not exec).
pub const O_CLOEXEC: u32 = 0o2000000;

/// Special `dirfd` value meaning "interpret the path relative to cwd".
///
/// This is the Linux syscall ABI value (`-100` in `int`); it is also
/// re-exported as [`crate::AT_FDCWD`] for callers that work with `i64`.
pub const AT_FDCWD: i32 = -100;
