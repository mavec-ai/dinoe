//! Clock identifiers for `clock_gettime(2)` and `clock_getres(2)`.

/// Wall-clock time since the Unix epoch.
pub const CLOCK_REALTIME: u64 = 0;
/// Monotonic time since boot.
pub const CLOCK_MONOTONIC: u64 = 1;
/// Monotonic time including suspend.
pub const CLOCK_BOOTTIME: u64 = 7;

/// Fixed virtual epoch for `CLOCK_REALTIME`: 2023-11-14T22:13:20Z.
///
/// Dinoe's clock is part of the sandbox state so snapshots and forks are
/// deterministic across hosts and WASM runtimes.
pub const REALTIME_EPOCH_NS: u64 = 1_700_000_000_000_000_000;

/// One second in nanoseconds.
pub const NANOS_PER_SEC: u64 = 1_000_000_000;
