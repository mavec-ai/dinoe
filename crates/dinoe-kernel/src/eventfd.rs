//! Eventfd kernel objects for Dinoe's deterministic event loop surface.

use serde::{Deserialize, Serialize};

/// Maximum storable eventfd counter value (`u64::MAX - 1`, Linux ABI).
pub const EVENTFD_MAX_COUNTER: u64 = u64::MAX - 1;

/// One eventfd object shared by all descriptors/epoll interests referencing it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFd {
    /// Unsigned 64-bit counter.
    pub counter: u64,
    /// `EFD_SEMAPHORE` read semantics (return 1 and decrement).
    pub semaphore: bool,
    /// `O_NONBLOCK` file status flag (shared across dup/fork).
    pub nonblock: bool,
    /// Number of live descriptor/epoll-interest references.
    pub refs: u32,
}

impl EventFd {
    /// Create a new eventfd with one initial reference for its descriptor.
    #[must_use]
    pub fn new(initial: u64, semaphore: bool, nonblock: bool) -> Self {
        Self {
            counter: initial,
            semaphore,
            nonblock,
            refs: 1,
        }
    }

    /// True when a write of `value` (already validated != u64::MAX) can fit.
    #[must_use]
    pub fn can_write(&self, value: u64) -> bool {
        value != u64::MAX && self.counter <= EVENTFD_MAX_COUNTER.saturating_sub(value)
    }

    /// True when the fd is writable for at least one event (POLLOUT).
    #[must_use]
    pub fn poll_writable(&self) -> bool {
        self.counter < EVENTFD_MAX_COUNTER
    }
}
