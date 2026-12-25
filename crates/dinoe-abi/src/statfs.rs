//! Linux arm64 `struct statfs` ABI facts and Dinoe's deterministic synthetic
//! filesystem-stat constants.

/// Size of Linux arm64 `struct statfs` in bytes.
pub const STATFS_SIZE: usize = 120;
/// `TMPFS_MAGIC` reported by Dinoe's synthetic in-memory filesystem stats.
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
/// Filesystem block size / fragment size reported by Dinoe.
pub const STATFS_BSIZE: u64 = 4096;
/// Maximum filename length advertised to guests.
pub const STATFS_NAMELEN: u64 = 255;
