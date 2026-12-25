//! Linux ABI constants for Dinoe's user-space kernel.
//!
//! Dinoe targets the Linux `asm-generic` syscall table, which is the table used
//! by AArch64. The values here are ABI facts taken from the Linux UAPI headers
//! and are pinned by tests so the interpreter and kernel cannot drift apart.

#![forbid(unsafe_code)]

pub mod errno;
pub mod fcntl;
pub mod flock;
pub mod mman;
pub mod socket;
pub mod statfs;
pub mod sysno;
pub mod termios;
pub mod time;
pub mod timerfd;

/// Guest page size in bytes. Dinoe's user-space kernel uses 4 KiB pages.
pub const PAGE_SIZE: usize = 4096;
/// Guest page size as a 64-bit value for address arithmetic.
pub const PAGE_SIZE_U64: u64 = PAGE_SIZE as u64;
/// Size of one field in `struct new_utsname` (including the trailing NUL).
pub const UTSNAME_LEN: usize = 65;
/// Sentinel file descriptor for "current working directory" in `*at` syscalls.
pub const AT_FDCWD: i64 = -100;
/// `AT_SYMLINK_NOFOLLOW` flag for `newfstatat` / `faccessat` / `readlinkat`.
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
/// `AT_SYMLINK_FOLLOW` flag for `linkat`.
pub const AT_SYMLINK_FOLLOW: u64 = 0x400;
/// `AT_REMOVEDIR` flag for `unlinkat`.
pub const AT_REMOVEDIR: u64 = 0x200;
/// `AT_EMPTY_PATH` flag for `*at` syscalls.
pub const AT_EMPTY_PATH: u64 = 0x1000;
/// `tv_nsec` sentinel for `utimensat`: set the timestamp to the current time.
pub const UTIME_NOW: i64 = 0x3fff_ffff;
/// `tv_nsec` sentinel for `utimensat`: leave the timestamp unchanged.
pub const UTIME_OMIT: i64 = 0x3fff_fffe;
/// The most negative errno value the Linux ABI encodes in a return register.
pub const ERRNO_MAX: i64 = 4095;
