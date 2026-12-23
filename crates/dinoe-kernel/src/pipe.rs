//! Bounded in-memory pipes for Dinoe's M2a kernel.

use serde::{Deserialize, Serialize};

/// Capacity of one pipe buffer in bytes.
pub const PIPE_BUFFER_BYTES: usize = 64 * 1024;

/// One kernel pipe object shared by reader/writer descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipe {
    /// Buffered bytes in write order.
    pub buffer: Vec<u8>,
    /// Number of open read-end descriptors.
    pub readers: u32,
    /// Number of open write-end descriptors.
    pub writers: u32,
}

impl Default for Pipe {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipe {
    /// Create a fresh empty pipe with one reader and one writer reference.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            readers: 1,
            writers: 1,
        }
    }

    /// Free space remaining in the pipe buffer.
    #[must_use]
    pub fn free(&self) -> usize {
        PIPE_BUFFER_BYTES.saturating_sub(self.buffer.len())
    }
}
