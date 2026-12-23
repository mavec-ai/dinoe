//! Memory-mapping constants from Linux `asm-generic/mman*.h`.

/// No access.
pub const PROT_NONE: u64 = 0;
/// Pages may be read.
pub const PROT_READ: u64 = 1;
/// Pages may be written.
pub const PROT_WRITE: u64 = 2;
/// Pages may be executed.
pub const PROT_EXEC: u64 = 4;

/// Share updates with other mappings (unsupported; public/writable mappings are rejected).
pub const MAP_SHARED: u64 = 1;
/// Private copy-on-write mapping.
pub const MAP_PRIVATE: u64 = 2;
/// Interpret `addr` exactly (unmaps whatever was mapped there first).
pub const MAP_FIXED: u64 = 0x10;
/// Anonymous mapping, not backed by a file.
pub const MAP_ANONYMOUS: u64 = 0x20;
/// Do not reserve swap space (accepted for compatibility).
pub const MAP_NORESERVE: u64 = 0x4000;

/// `madvise(2)` advice values accepted by Dinoe.
pub const MADV_NORMAL: u64 = 0;
/// Random access advice.
pub const MADV_RANDOM: u64 = 1;
/// Sequential access advice.
pub const MADV_SEQUENTIAL: u64 = 2;
/// Will need pages soon.
pub const MADV_WILLNEED: u64 = 3;
/// Pages can be reclaimed.
pub const MADV_DONTNEED: u64 = 4;
