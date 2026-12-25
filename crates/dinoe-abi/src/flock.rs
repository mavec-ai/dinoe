//! `flock(2)` operation constants from the Linux UAPI.

/// Shared lock (`LOCK_SH`).
pub const LOCK_SH: u32 = 1;
/// Exclusive lock (`LOCK_EX`).
pub const LOCK_EX: u32 = 2;
/// Non-blocking modifier (`LOCK_NB`).
pub const LOCK_NB: u32 = 4;
/// Unlock (`LOCK_UN`).
pub const LOCK_UN: u32 = 8;
