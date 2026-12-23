//! `timerfd_create(2)` / `timerfd_settime(2)` flag constants from
//! Linux `include/uapi/linux/timerfd.h`.

use crate::fcntl::{O_CLOEXEC, O_NONBLOCK};

/// Interpret the initial expiration as absolute on the timer's clock.
pub const TFD_TIMER_ABSTIME: u32 = 1 << 0;
/// Cancel an absolute realtime timer when the clock is discontinuously set.
pub const TFD_TIMER_CANCEL_ON_SET: u32 = 1 << 1;
/// Set `O_NONBLOCK` on the returned timer file descriptor.
pub const TFD_NONBLOCK: u32 = O_NONBLOCK;
/// Set `FD_CLOEXEC` on the returned timer file descriptor.
pub const TFD_CLOEXEC: u32 = O_CLOEXEC;
