//! Epoll interest lists and AArch64 `epoll_event` ABI constants.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::FdEntry;

/// `struct epoll_event` size on AArch64 (`events: u32`, 4 bytes pad, `data: u64`).
pub const EPOLL_EVENT_SIZE: usize = 16;
/// Offset of `data` inside the AArch64 `epoll_event` structure.
pub const EPOLL_EVENT_DATA_OFFSET: usize = 8;
/// Maximum interests held by one epoll instance.
pub const MAX_EPOLL_INTERESTS: usize = 1024;

/// `EPOLLIN`
pub const EPOLLIN: u32 = 0x0000_0001;
/// `EPOLLPRI`
pub const EPOLLPRI: u32 = 0x0000_0002;
/// `EPOLLOUT`
pub const EPOLLOUT: u32 = 0x0000_0004;
/// `EPOLLERR`
pub const EPOLLERR: u32 = 0x0000_0008;
/// `EPOLLHUP`
pub const EPOLLHUP: u32 = 0x0000_0010;
/// `EPOLLNVAL` (never returned by epoll_wait; used in masks)
pub const EPOLLNVAL: u32 = 0x0000_0020;
/// `EPOLLRDNORM`
pub const EPOLLRDNORM: u32 = 0x0000_0040;
/// `EPOLLRDBAND`
pub const EPOLLRDBAND: u32 = 0x0000_0080;
/// `EPOLLWRNORM`
pub const EPOLLWRNORM: u32 = 0x0000_0100;
/// `EPOLLWRBAND`
pub const EPOLLWRBAND: u32 = 0x0000_0200;
/// `EPOLLMSG`
pub const EPOLLMSG: u32 = 0x0000_0400;
/// `EPOLLRDHUP`
pub const EPOLLRDHUP: u32 = 0x0000_2000;
/// `EPOLLEXCLUSIVE`
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
/// `EPOLLWAKEUP`
pub const EPOLLWAKEUP: u32 = 1 << 29;
/// `EPOLLONESHOT`
pub const EPOLLONESHOT: u32 = 1 << 30;
/// `EPOLLET`
pub const EPOLLET: u32 = 1 << 31;

/// Event bits that users may request or that epoll always reports.
pub const EPOLL_EVENT_BITS: u32 = EPOLLIN
    | EPOLLPRI
    | EPOLLOUT
    | EPOLLERR
    | EPOLLHUP
    | EPOLLRDNORM
    | EPOLLRDBAND
    | EPOLLWRNORM
    | EPOLLWRBAND
    | EPOLLMSG
    | EPOLLRDHUP;
/// Input flags accepted in `epoll_ctl` events (not returned by `epoll_wait`).
pub const EPOLL_INPUT_FLAGS: u32 = EPOLLET | EPOLLONESHOT | EPOLLWAKEUP | EPOLLEXCLUSIVE;
/// All bits accepted in `epoll_ctl` events.
pub const EPOLL_VALID_MASK: u32 = EPOLL_EVENT_BITS | EPOLL_INPUT_FLAGS;
/// Bits permitted together with `EPOLLEXCLUSIVE` on `EPOLL_CTL_ADD`.
pub const EPOLLEXCLUSIVE_ALLOWED: u32 =
    EPOLLEXCLUSIVE | EPOLLIN | EPOLLOUT | EPOLLWAKEUP | EPOLLET | EPOLLERR | EPOLLHUP;

/// One registered descriptor in an epoll interest list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpollInterest {
    /// Reference-cloned target descriptor; keeps pipes/eventfds alive while registered.
    pub target: FdEntry,
    /// User-supplied event mask including input flags.
    pub events: u32,
    /// User data returned in `epoll_wait`.
    pub data: u64,
    /// Readiness bits last delivered for edge-triggered mode.
    pub last_ready: u32,
    /// False after an `EPOLLONESHOT` delivery until re-armed by `EPOLL_CTL_MOD`.
    pub armed: bool,
    /// True when added with `EPOLLEXCLUSIVE` (MOD is rejected).
    pub exclusive: bool,
}

/// One epoll instance shared by descriptors referencing it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpollInstance {
    /// Interest list keyed by registered fd number (deterministic BTreeMap order).
    pub interests: BTreeMap<u32, EpollInterest>,
    /// Number of live descriptor references to this epoll object.
    pub refs: u32,
    /// Last fd delivered by `epoll_wait`, used to rotate ready interests
    /// deterministically (Linux returns ready fds round-robin).
    pub last_fd: Option<u32>,
}

impl EpollInstance {
    /// Create an empty epoll instance with one reference for its descriptor.
    #[must_use]
    pub fn new() -> Self {
        Self {
            interests: BTreeMap::new(),
            refs: 1,
            last_fd: None,
        }
    }

    /// True when the interest uses edge-triggered notification.
    #[must_use]
    pub fn is_edge(interest: &EpollInterest) -> bool {
        interest.events & EPOLLET != 0
    }

    /// True when the interest is one-shot.
    #[must_use]
    pub fn is_oneshot(interest: &EpollInterest) -> bool {
        interest.events & EPOLLONESHOT != 0
    }
}

impl Default for EpollInstance {
    fn default() -> Self {
        Self::new()
    }
}
