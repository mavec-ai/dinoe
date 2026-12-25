//! Bounded deterministic pseudo-terminals (`/dev/ptmx` + `/dev/pts/N`).
//!
//! The terminal is a plain serializable kernel object: a shared `termios`
//! state, a small line discipline (canonical/raw input, echo, basic line
//! editing and ISIG signals), bounded input/output buffers and a foreground
//! process group. It never touches host terminals or descriptors; host I/O is
//! explicit bytes passed through `dinoe-core` session methods.

use std::collections::VecDeque;

use dinoe_abi::termios::{
    ECHO, ECHOCTL, ECHOE, ECHOK, ECHONL, ICANON, ICRNL, IEXTEN, IGNCR, INLCR, ISIG, NCCS, NOFLSH,
    ONLCR, OPOST, TERMIOS_SIZE, VEOF, VEOL, VEOL2, VERASE, VINTR, VKILL, VQUIT, VSUSP,
    WINSIZE_SIZE,
};
use serde::{Deserialize, Serialize};

use crate::process::{SIGINT, SIGQUIT, SIGTSTP};

/// Per-direction PTY buffer bound (input, canonical edit line and output).
pub const PTY_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum queued zero-length VEOF reads in canonical mode.
pub const PTY_EOF_PENDING_MAX: u32 = 1024;
/// Blocked-write `needed` sentinel for a canonical VEOF waiting for a free
/// EOF-marker slot (`input_eof_pending == PTY_EOF_PENDING_MAX` and an empty
/// edit line). Not a byte-buffer requirement.
pub const PTY_EOF_SLOT_NEEDED: usize = PTY_BUFFER_BYTES + 1;

/// Encoded blocked-write `needed` value for a canonical VEOF waiting on an
/// EOF-marker slot; carries the blocked first byte so wakeups re-evaluate
/// `termios` changes (`cc[VEOF]`) instead of freezing stale assumptions.
#[must_use]
pub const fn eof_slot_needed(first: u8) -> usize {
    PTY_EOF_SLOT_NEEDED + first as usize
}

/// Decode a blocked-write `needed` sentinel back to its blocked first byte.
#[must_use]
pub const fn eof_slot_first(needed: usize) -> Option<u8> {
    let offset = needed.wrapping_sub(PTY_EOF_SLOT_NEEDED);
    if offset <= u8::MAX as usize && needed >= PTY_EOF_SLOT_NEEDED {
        Some(offset as u8)
    } else {
        None
    }
}
/// Device major for synthesized `/dev/pts/N` slave nodes.
pub const PTY_PTS_MAJOR: u32 = 136;
/// `/dev/ptmx` is character device 5:2 on Linux.
pub const PTY_PTMX_MAJOR: u32 = 5;
/// `/dev/ptmx` minor.
pub const PTY_PTMX_MINOR: u32 = 2;
/// Highest representable PTY number (Linux `minor` field bound).
pub const PTY_MAX_ID: u64 = 0x000F_FFFF;

/// Which end of a PTY pairs with a descriptor or blocked wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PtySide {
    /// Master (multiplexer) end.
    Master,
    /// Slave (terminal) end.
    Slave,
}

/// Linux AArch64 asm-generic `struct termios` (36 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Termios {
    /// Input flags (`c_iflag`).
    pub iflag: u32,
    /// Output flags (`c_oflag`).
    pub oflag: u32,
    /// Control flags (`c_cflag`).
    pub cflag: u32,
    /// Local flags (`c_lflag`).
    pub lflag: u32,
    /// Line discipline (`c_line`; only N_TTY = 0 is supported).
    pub line: u8,
    /// Control characters (`c_cc[NCCS]`).
    pub cc: [u8; NCCS],
}

impl Default for Termios {
    fn default() -> Self {
        let mut cc = [0u8; NCCS];
        cc[VINTR] = 3; // ^C
        cc[VQUIT] = 28; // ^\
        cc[VERASE] = 127; // DEL
        cc[VKILL] = 21; // ^U
        cc[VEOF] = 4; // ^D
        cc[VEOF + 1] = 0; // VTIME
        cc[6] = 1; // VMIN
        cc[8] = 17; // VSTART (^Q)
        cc[9] = 19; // VSTOP (^S)
        cc[VSUSP] = 26; // ^Z
        cc[12] = 18; // VREPRINT (^R)
        cc[13] = 15; // VDISCARD (^O)
        cc[14] = 23; // VWERASE (^W)
        cc[15] = 22; // VLNEXT (^V)
        Self {
            iflag: ICRNL | 0x0400, // ICRNL | IXON
            oflag: OPOST | ONLCR,
            cflag: 0x0030 | 0x0080 | 0x0800, // CS8 | CREAD | CLOCAL
            lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | IEXTEN | 0x0020,
            line: 0,
            cc,
        }
    }
}

impl Termios {
    /// Encode as the 36-byte arm64 `struct termios` layout.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; TERMIOS_SIZE] {
        let mut out = [0u8; TERMIOS_SIZE];
        out[0..4].copy_from_slice(&self.iflag.to_le_bytes());
        out[4..8].copy_from_slice(&self.oflag.to_le_bytes());
        out[8..12].copy_from_slice(&self.cflag.to_le_bytes());
        out[12..16].copy_from_slice(&self.lflag.to_le_bytes());
        out[16] = self.line;
        out[17..17 + NCCS].copy_from_slice(&self.cc);
        out
    }

    /// Decode a 36-byte arm64 `struct termios` layout.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TERMIOS_SIZE {
            return None;
        }
        let mut cc = [0u8; NCCS];
        cc.copy_from_slice(&bytes[17..17 + NCCS]);
        Some(Self {
            iflag: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            oflag: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            cflag: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            lflag: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
            line: bytes[16],
            cc,
        })
    }

    /// True when the requested line discipline is N_TTY (0).
    #[must_use]
    pub fn is_supported(&self) -> bool {
        self.line == 0
    }

    /// True when canonical line buffering is active.
    #[must_use]
    pub fn canonical(&self) -> bool {
        self.lflag & ICANON != 0
    }

    /// True when signal characters generate signals.
    #[must_use]
    pub fn signals_enabled(&self) -> bool {
        self.lflag & ISIG != 0
    }

    /// True when input bytes are echoed.
    #[must_use]
    pub fn echo_enabled(&self) -> bool {
        self.lflag & ECHO != 0
    }

    /// True when output newlines map to CRLF.
    #[must_use]
    pub fn map_newline(&self) -> bool {
        self.oflag & OPOST != 0 && self.oflag & ONLCR != 0
    }
}

/// Linux `struct winsize` (8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Winsize {
    /// Rows.
    pub rows: u16,
    /// Columns.
    pub cols: u16,
    /// Pixel width (opaque).
    pub xpixel: u16,
    /// Pixel height (opaque).
    pub ypixel: u16,
}

impl Default for Winsize {
    fn default() -> Self {
        Self {
            rows: 24,
            cols: 80,
            xpixel: 0,
            ypixel: 0,
        }
    }
}

impl Winsize {
    /// Build a winsize with zero pixel dimensions.
    #[must_use]
    pub fn new(rows: u16, cols: u16) -> Self {
        Self {
            rows,
            cols,
            xpixel: 0,
            ypixel: 0,
        }
    }

    /// Encode as the 8-byte little-endian layout.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; WINSIZE_SIZE] {
        let mut out = [0u8; WINSIZE_SIZE];
        out[0..2].copy_from_slice(&self.rows.to_le_bytes());
        out[2..4].copy_from_slice(&self.cols.to_le_bytes());
        out[4..6].copy_from_slice(&self.xpixel.to_le_bytes());
        out[6..8].copy_from_slice(&self.ypixel.to_le_bytes());
        out
    }

    /// Decode the 8-byte little-endian layout.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < WINSIZE_SIZE {
            return None;
        }
        Some(Self {
            rows: u16::from_le_bytes(bytes[0..2].try_into().ok()?),
            cols: u16::from_le_bytes(bytes[2..4].try_into().ok()?),
            xpixel: u16::from_le_bytes(bytes[4..6].try_into().ok()?),
            ypixel: u16::from_le_bytes(bytes[6..8].try_into().ok()?),
        })
    }
}

/// Result of a non-blocking read attempt on one PTY side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyRead {
    /// Available bytes.
    Data(Vec<u8>),
    /// Peer hangup or queued canonical EOF (read returns 0).
    Eof,
    /// No bytes currently available and the peer is still open.
    Empty,
}

/// Side-effect-free read plan used to copy guest memory before consuming PTY
/// bytes (so `EFAULT` never drops input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyReadPlan {
    /// Number of bytes to copy and then drain.
    Data(usize),
    /// Zero-length EOF; `consume` decrements a queued canonical VEOF.
    Eof {
        /// Whether reading consumes one queued VEOF marker.
        consume: bool,
    },
    /// No bytes available and no EOF.
    Empty,
}

/// Canonical `/dev/pts/<id>` guest path.
#[must_use]
pub fn pts_path(id: u64) -> String {
    format!("/dev/pts/{id}")
}

/// True for `/dev/pts` and any path below it (synthetic devpts tree).
#[must_use]
pub fn is_devpts_path(path: &str) -> bool {
    path == "/dev/pts" || path.starts_with("/dev/pts/")
}

/// Decode a `/dev/pts/<digits>` character device id into its pty number.
#[must_use]
pub fn pts_device_minor(major: u32, minor: u32) -> Option<u64> {
    if major == PTY_PTS_MAJOR && u64::from(minor) <= PTY_MAX_ID {
        Some(u64::from(minor))
    } else {
        None
    }
}

/// One pseudo-terminal pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pty {
    /// Open master-side references (guest master descriptors, blocked waits,
    /// epoll interests). Host attachment is tracked separately.
    pub master_refs: u32,
    /// Open slave-side references (guest slave descriptors, blocked waits,
    /// epoll interests).
    pub slave_refs: u32,
    /// True when the host owns the implicit master side (session PTY).
    pub host_attached: bool,
    /// True while input may still arrive (master side or host input open).
    pub input_open: bool,
    /// True once at least one slave descriptor has been opened.
    pub slave_opened: bool,
    /// True until unlocked with `TIOCSPTLCK` (0).
    pub locked: bool,
    /// Controlling session for foreground group checks (``None`` until a
    /// session leader acquires the slave or the host attaches it).
    pub session: Option<u64>,
    /// Terminal attributes shared by both ends.
    pub termios: Termios,
    /// Window size.
    pub winsize: Winsize,
    /// Foreground process group for ISIG/SIGWINCH.
    pub fg_pgrp: Option<u64>,
    /// Bytes ready to be read by the slave (complete canonical lines or raw
    /// bytes).
    pub input: Vec<u8>,
    /// Lengths of the complete canonical lines currently buffered in `input`
    /// (in order; sums to `input.len()` in canonical mode, empty in raw mode).
    /// Persistent line boundaries prevent later `VEOL` changes from
    /// retroactively splitting already-committed lines.
    pub input_line_lens: VecDeque<usize>,
    /// Queued zero-length canonical EOF reads.
    pub input_eof_pending: u32,
    /// Current unterminated canonical edit line.
    pub line_edit: Vec<u8>,
    /// Bytes ready to be read by the master (output processing applied).
    pub output: Vec<u8>,
}

impl Pty {
    /// Create a fresh empty PTY pair.
    #[must_use]
    pub fn new(rows: u16, cols: u16, host_attached: bool) -> Self {
        Self {
            master_refs: 0,
            slave_refs: 0,
            host_attached,
            input_open: true,
            slave_opened: false,
            locked: !host_attached,
            session: None,
            termios: Termios::default(),
            winsize: Winsize::new(rows, cols),
            fg_pgrp: None,
            input: Vec::new(),
            input_line_lens: VecDeque::new(),
            input_eof_pending: 0,
            line_edit: Vec::new(),
            output: Vec::new(),
        }
    }

    /// True when the master end still exists (host attachment or guest refs).
    #[must_use]
    pub fn master_exists(&self) -> bool {
        self.host_attached || self.master_refs > 0
    }

    /// True when all slave descriptors were closed after at least one open.
    #[must_use]
    pub fn slave_closed(&self) -> bool {
        self.slave_opened && self.slave_refs == 0
    }

    /// True when the pair has no remaining descriptors or host attachment and
    /// can be removed.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        !self.master_exists() && self.slave_refs == 0
    }

    fn input_used(&self) -> usize {
        self.input.len().saturating_add(self.line_edit.len())
    }

    /// True when a slave read can make progress (data or EOF).
    #[must_use]
    pub fn slave_read_ready(&self) -> bool {
        !self.input.is_empty() || self.input_eof_pending > 0 || !self.input_open
    }

    /// True when a master write can make progress.
    #[must_use]
    pub fn master_write_ready(&self) -> bool {
        if !self.input_open {
            return false;
        }
        if self.termios.canonical() {
            self.input_used() < PTY_BUFFER_BYTES
        } else {
            self.input.len() < PTY_BUFFER_BYTES
        }
    }

    /// True when a master read can make progress (output or EOF).
    #[must_use]
    pub fn master_read_ready(&self) -> bool {
        !self.output.is_empty() || self.slave_closed()
    }

    /// True when a slave write can make progress.
    #[must_use]
    pub fn slave_write_ready(&self) -> bool {
        self.master_exists() && self.output.len() < PTY_BUFFER_BYTES
    }

    /// Pending bytes reported by `FIONREAD` for the requested side.
    #[must_use]
    pub fn readable_bytes(&self, side: PtySide) -> u32 {
        let len = match side {
            PtySide::Master => self.output.len(),
            PtySide::Slave => self.input.len(),
        };
        u32::try_from(len).unwrap_or(u32::MAX)
    }

    fn push_output(&mut self, bytes: &[u8]) {
        let map_newline = self.termios.map_newline();
        for &byte in bytes {
            if map_newline && byte == b'\n' {
                if self.output.len().saturating_add(2) <= PTY_BUFFER_BYTES {
                    self.output.push(b'\r');
                    self.output.push(b'\n');
                }
            } else if self.output.len() < PTY_BUFFER_BYTES {
                self.output.push(byte);
            }
        }
    }

    fn echo_byte(&mut self, byte: u8) {
        if self.termios.lflag & ECHO == 0 {
            return;
        }
        let control = byte < 0x20 || byte == 0x7f;
        if control && self.termios.lflag & ECHOCTL != 0 {
            let caret = if byte == 0x7f { b'?' } else { byte ^ 0x40 };
            self.push_output(&[b'^', caret]);
        } else {
            self.push_output(&[byte]);
        }
    }

    fn echo_signal(&mut self, byte: u8) {
        if self.termios.lflag & ECHO == 0 {
            return;
        }
        if self.termios.lflag & ECHOCTL != 0 {
            let caret = if byte == 0x7f { b'?' } else { byte ^ 0x40 };
            self.push_output(&[b'^', caret, b'\n']);
        } else {
            self.push_output(b"\n");
        }
    }

    fn flush_input(&mut self) {
        self.input.clear();
        self.input_line_lens.clear();
        self.line_edit.clear();
        self.input_eof_pending = 0;
    }

    fn record_input_line(&mut self, line: &[u8]) {
        let start = self.input.len();
        self.input.extend_from_slice(line);
        if self.termios.canonical() && self.input.len() > start {
            self.input_line_lens.push_back(self.input.len() - start);
        }
    }

    fn drain_buffered_input(&mut self, take: usize) -> Vec<u8> {
        let take = take.min(self.input.len());
        let data: Vec<u8> = self.input.drain(..take).collect();
        if self.termios.canonical() {
            let mut remaining = take;
            while remaining > 0 {
                let Some(front) = self.input_line_lens.front_mut() else {
                    break;
                };
                if *front <= remaining {
                    remaining -= *front;
                    self.input_line_lens.pop_front();
                } else {
                    *front -= remaining;
                    remaining = 0;
                }
            }
        }
        data
    }

    fn erase_last(&mut self) {
        let iutf8 = self.termios.iflag & 0x4000 != 0; // IUTF8
        let Some(mut byte) = self.line_edit.pop() else {
            return;
        };
        if iutf8 {
            // Erase a complete UTF-8 character: continuation bytes plus the
            // leading byte. ASCII/lead bytes are removed by the initial pop.
            while (byte & 0xC0) == 0x80 {
                let Some(previous) = self.line_edit.pop() else {
                    break;
                };
                byte = previous;
            }
        }
    }

    fn consume_master_byte(&mut self, byte: u8, signals: &mut Vec<u8>) -> bool {
        let termios = self.termios;
        let cc = termios.cc;
        let canonical = termios.canonical();
        if !termios.is_supported() {
            return false;
        }
        if termios.signals_enabled() {
            let sig = if cc[VINTR] != 0 && byte == cc[VINTR] {
                Some(SIGINT)
            } else if cc[VQUIT] != 0 && byte == cc[VQUIT] {
                Some(SIGQUIT)
            } else if cc[VSUSP] != 0 && byte == cc[VSUSP] {
                Some(SIGTSTP)
            } else {
                None
            };
            if let Some(signal) = sig {
                self.echo_signal(byte);
                if termios.lflag & NOFLSH == 0 {
                    self.flush_input();
                } else if canonical {
                    self.line_edit.clear();
                }
                signals.push(signal);
                return true;
            }
        }
        if canonical {
            if cc[VERASE] != 0 && byte == cc[VERASE] {
                if !self.line_edit.is_empty() {
                    self.erase_last();
                    if termios.lflag & ECHO != 0 && termios.lflag & ECHOE != 0 {
                        self.push_output(b"\x08 \x08");
                    }
                }
                return true;
            }
            if cc[VKILL] != 0 && byte == cc[VKILL] {
                self.line_edit.clear();
                if termios.lflag & ECHO != 0 && termios.lflag & ECHOK != 0 {
                    self.push_output(b"\n");
                }
                return true;
            }
            if cc[VEOF] != 0 && byte == cc[VEOF] {
                if self.line_edit.is_empty() {
                    if self.input_eof_pending >= PTY_EOF_PENDING_MAX {
                        return false;
                    }
                    self.input_eof_pending += 1;
                } else {
                    let line = std::mem::take(&mut self.line_edit);
                    self.record_input_line(&line);
                }
                return true;
            }
            let mut b = byte;
            if byte == b'\r' && termios.iflag & IGNCR != 0 {
                return true;
            }
            if byte == b'\r' && termios.iflag & ICRNL != 0 {
                b = b'\n';
            } else if byte == b'\n' && termios.iflag & INLCR != 0 {
                b = b'\r';
            }
            let eol = (cc[VEOL] != 0 && b == cc[VEOL]) || (cc[VEOL2] != 0 && b == cc[VEOL2]);
            if b == b'\n' || eol {
                if self.input_used() >= PTY_BUFFER_BYTES {
                    return false;
                }
                // Preserve the actual line delimiter (newline or VEOL/VEOL2)
                // and commit the line with room for that delimiter.
                self.line_edit.push(b);
                let line = std::mem::take(&mut self.line_edit);
                self.record_input_line(&line);
                if termios.lflag & ECHO != 0 || termios.lflag & ECHONL != 0 {
                    self.push_output(&[b]);
                }
                return true;
            }
            if self.input_used() >= PTY_BUFFER_BYTES {
                return false;
            }
            self.line_edit.push(b);
            self.echo_byte(b);
            true
        } else {
            let mut b = byte;
            if byte == b'\r' && termios.iflag & IGNCR != 0 {
                return true;
            }
            if byte == b'\r' && termios.iflag & ICRNL != 0 {
                b = b'\n';
            } else if byte == b'\n' && termios.iflag & INLCR != 0 {
                b = b'\r';
            }
            if self.input.len() >= PTY_BUFFER_BYTES {
                return false;
            }
            self.input.push(b);
            self.echo_byte(b);
            true
        }
    }

    /// Feed master input bytes. Returns bytes consumed and any ISIG signals
    /// generated (to be delivered to the foreground process group).
    pub fn write_master(&mut self, data: &[u8]) -> (usize, Vec<u8>) {
        if !self.input_open {
            return (0, Vec::new());
        }
        let mut signals = Vec::new();
        let mut consumed = 0usize;
        for &byte in data {
            if !self.consume_master_byte(byte, &mut signals) {
                break;
            }
            consumed += 1;
        }
        (consumed, signals)
    }

    /// Write slave output bytes through OPOST/ONLCR into the bounded output
    /// buffer. Returns the number of input bytes accepted.
    pub fn write_slave(&mut self, data: &[u8]) -> usize {
        let map_newline = self.termios.map_newline();
        let mut consumed = 0usize;
        for &byte in data {
            let need = usize::from(map_newline && byte == b'\n') + 1;
            if self.output.len().saturating_add(need) > PTY_BUFFER_BYTES {
                break;
            }
            if map_newline && byte == b'\n' {
                self.output.push(b'\r');
            }
            self.output.push(byte);
            consumed += 1;
        }
        consumed
    }

    /// Side-effect-free plan for a read on `side`.
    #[must_use]
    pub fn plan_read(&self, side: PtySide, max: usize) -> PtyReadPlan {
        let limit = max.max(1);
        match side {
            PtySide::Master => {
                if !self.output.is_empty() {
                    PtyReadPlan::Data(self.output.len().min(limit))
                } else if self.slave_closed() {
                    PtyReadPlan::Eof { consume: false }
                } else {
                    PtyReadPlan::Empty
                }
            }
            PtySide::Slave => {
                if !self.input.is_empty() {
                    let take = if self.termios.canonical() {
                        self.input_line_lens
                            .front()
                            .copied()
                            .unwrap_or(self.input.len())
                            .min(limit)
                    } else {
                        self.input.len().min(limit)
                    };
                    PtyReadPlan::Data(take)
                } else if self.input_eof_pending > 0 {
                    PtyReadPlan::Eof { consume: true }
                } else if !self.input_open {
                    PtyReadPlan::Eof { consume: false }
                } else {
                    PtyReadPlan::Empty
                }
            }
        }
    }

    /// Commit a previously planned read and return its bytes.
    pub fn commit_read(&mut self, side: PtySide, plan: PtyReadPlan) -> Vec<u8> {
        match plan {
            PtyReadPlan::Data(take) => match side {
                PtySide::Master => self.output.drain(..take.min(self.output.len())).collect(),
                PtySide::Slave => self.drain_buffered_input(take),
            },
            PtyReadPlan::Eof { consume } => {
                if consume && self.input_eof_pending > 0 {
                    self.input_eof_pending -= 1;
                }
                Vec::new()
            }
            PtyReadPlan::Empty => Vec::new(),
        }
    }

    /// Attempt one non-blocking slave read.
    pub fn read_slave(&mut self, max: usize) -> PtyRead {
        if max == 0 {
            return PtyRead::Data(Vec::new());
        }
        if self.input.is_empty() {
            if self.input_eof_pending > 0 {
                self.input_eof_pending -= 1;
                return PtyRead::Eof;
            }
            if !self.input_open {
                return PtyRead::Eof;
            }
            return PtyRead::Empty;
        }
        let take = if self.termios.canonical() {
            self.input_line_lens
                .front()
                .copied()
                .unwrap_or(self.input.len())
                .min(max)
        } else {
            self.input.len().min(max)
        };
        PtyRead::Data(self.drain_buffered_input(take))
    }

    /// Attempt one non-blocking master read.
    pub fn read_master(&mut self, max: usize) -> PtyRead {
        if max == 0 {
            return PtyRead::Data(Vec::new());
        }
        if self.output.is_empty() {
            if self.slave_closed() {
                return PtyRead::Eof;
            }
            return PtyRead::Empty;
        }
        let take = self.output.len().min(max);
        PtyRead::Data(self.output.drain(..take).collect())
    }

    /// Close the host-side input half (stdin EOF). In canonical mode any
    /// pending edit line is delivered without a newline.
    pub fn close_input(&mut self) {
        if self.termios.canonical() && !self.line_edit.is_empty() {
            let line = std::mem::take(&mut self.line_edit);
            self.record_input_line(&line);
        }
        self.input_open = false;
    }

    /// Apply new terminal attributes. Returns `false` for unsupported line
    /// disciplines.
    pub fn set_termios(&mut self, new: Termios) -> bool {
        if !new.is_supported() {
            return false;
        }
        let was_canonical = self.termios.canonical();
        if was_canonical && !new.canonical() && !self.line_edit.is_empty() {
            let line = std::mem::take(&mut self.line_edit);
            self.input.extend_from_slice(&line);
        }
        if !new.canonical() {
            self.input_eof_pending = 0;
            self.input_line_lens.clear();
        } else if !was_canonical {
            // Transitioning raw -> canonical: existing raw input bytes become
            // one deterministic buffered line boundary.
            self.input_line_lens.clear();
            if !self.input.is_empty() {
                self.input_line_lens.push_back(self.input.len());
            }
        }
        self.termios = new;
        true
    }

    /// Discard pending input (called by `TCSETSF`).
    pub fn flush_pending_input(&mut self) {
        self.flush_input();
    }

    /// Buffer/slot requirement for a blocked write starting with `first`.
    #[must_use]
    pub fn write_needed(&self, side: PtySide, first: Option<u8>) -> usize {
        match side {
            PtySide::Master => {
                let veof = self.termios.cc[VEOF];
                if self.termios.canonical()
                    && self.line_edit.is_empty()
                    && self.input_eof_pending >= PTY_EOF_PENDING_MAX
                {
                    if let Some(byte) = first {
                        if veof != 0 && byte == veof {
                            return eof_slot_needed(byte);
                        }
                    }
                }
                1
            }
            PtySide::Slave => 1 + usize::from(self.termios.map_newline() && first == Some(b'\n')),
        }
    }

    /// Snapshot invariant check for this PTY object.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if !self.termios.is_supported() || !self.master_exists() && self.slave_refs == 0 {
            return false;
        }
        if !self.master_exists() && self.input_open {
            return false;
        }
        if self.slave_refs > 0 && !self.slave_opened {
            return false;
        }
        if self.input.len() > PTY_BUFFER_BYTES
            || self.line_edit.len() > PTY_BUFFER_BYTES
            || self.input_used() > PTY_BUFFER_BYTES
            || self.output.len() > PTY_BUFFER_BYTES
            || self.input_eof_pending > PTY_EOF_PENDING_MAX
        {
            return false;
        }
        if !self.termios.canonical() {
            if !self.line_edit.is_empty()
                || self.input_eof_pending != 0
                || !self.input_line_lens.is_empty()
            {
                return false;
            }
        } else {
            let mut total = 0usize;
            for &len in &self.input_line_lens {
                if len == 0 {
                    return false;
                }
                let Some(next) = total.checked_add(len) else {
                    return false;
                };
                total = next;
            }
            if total != self.input.len() {
                return false;
            }
        }
        if self.session.is_none() && self.fg_pgrp.is_some() {
            return false;
        }
        self.fg_pgrp != Some(0) && self.session != Some(0)
    }
}

// ---------------------------------------------------------------------------
// Kernel PTY lifecycle, signaling and host-attached session helpers
// ---------------------------------------------------------------------------

use dinoe_abi::errno::Errno;

use crate::process::SIGWINCH;
use crate::sys::fs_errno;
use crate::vfs::{DeviceId, FileKind, NodeMeta, Timestamp};
use crate::{Access, FdEntry, Kernel};

impl Kernel {
    /// Ensure `/dev/pts` exists as a real directory; synthetic devpts paths
    /// cannot be replaced by symlinks or files.
    pub(crate) fn ensure_devpts_dir(&mut self) -> Result<(), Errno> {
        match self.fs.node_info("/dev/pts") {
            Some(info) if info.kind == FileKind::Dir => return Ok(()),
            Some(_) => return Err(Errno::NotDir),
            None => {}
        }
        match self.fs.node_info("/dev") {
            Some(info) if info.kind == FileKind::Dir => {}
            Some(_) => return Err(Errno::NotDir),
            None => {
                self.fs
                    .add_dir_with_meta("/dev", NodeMeta::new(0o755, 0, 0, Timestamp::INITIAL))
                    .map_err(fs_errno)?;
            }
        }
        self.fs
            .add_dir_with_meta("/dev/pts", NodeMeta::new(0o755, 0, 0, Timestamp::INITIAL))
            .map_err(fs_errno)
    }

    pub(crate) fn alloc_pty_id(&mut self) -> Result<u64, Errno> {
        let limit = self
            .limits
            .max_ptys
            .min((PTY_MAX_ID as usize).saturating_add(1));
        if self.ptys.len() >= limit {
            return Err(Errno::NFile);
        }
        for candidate in 0..limit as u64 {
            let path = pts_path(candidate);
            if !self.ptys.contains_key(&candidate) && self.fs.node_info(&path).is_none() {
                self.next_pty_id = if candidate < PTY_MAX_ID {
                    candidate + 1
                } else {
                    0
                };
                return Ok(candidate);
            }
        }
        Err(Errno::NFile)
    }

    /// Allocate a PTY pair and materialize `/dev/pts/<id>` for its owner.
    pub(crate) fn create_pty_pair(
        &mut self,
        rows: u16,
        cols: u16,
        host_attached: bool,
        uid: u32,
        gid: u32,
        now: Timestamp,
    ) -> Result<u64, Errno> {
        self.ensure_devpts_dir()?;
        if self.fs.entry_count() >= self.limits.max_files {
            return Err(Errno::NoSpc);
        }
        let id = self.alloc_pty_id()?;
        let minor = u32::try_from(id).map_err(|_| Errno::Inval)?;
        let device = DeviceId::new(PTY_PTS_MAJOR, minor).ok_or(Errno::Inval)?;
        let meta = NodeMeta::new(0o620, uid, gid, now);
        self.fs
            .create_char_device_at(&pts_path(id), device, meta, now)
            .map_err(fs_errno)?;
        let mut pty = Pty::new(rows, cols, host_attached);
        pty.fg_pgrp = None;
        pty.session = None;
        pty.slave_opened = host_attached;
        if host_attached {
            pty.slave_refs = 3;
            pty.input_open = true;
        }
        self.ptys.insert(id, pty);
        Ok(id)
    }

    fn remove_pty_node(&mut self, id: u64) {
        if self
            .fs
            .remove_path_structural(&pts_path(id))
            .unwrap_or(false)
        {
            self.bump_fs_generation();
        }
    }

    /// Decrement one side's descriptor/wait reference and reclaim the pair
    /// (and its `/dev/pts/<id>` node) once both sides are closed.
    pub(crate) fn pty_decrement_ref(&mut self, id: u64, side: PtySide) {
        let mut dead = false;
        if let Some(pty) = self.ptys.get_mut(&id) {
            match side {
                PtySide::Master => {
                    pty.master_refs = pty.master_refs.saturating_sub(1);
                    if pty.master_refs == 0 && !pty.host_attached {
                        pty.input_open = false;
                    }
                }
                PtySide::Slave => {
                    pty.slave_refs = pty.slave_refs.saturating_sub(1);
                }
            }
            dead = pty.is_dead();
        }
        if dead {
            self.ptys.remove(&id);
            for process in self.processes.values_mut() {
                if process.ctty == Some(id) {
                    process.ctty = None;
                }
            }
            self.remove_pty_node(id);
        }
    }

    /// Detach any processes still pointing at `id` and clear its session/
    /// foreground-group association (used by `TIOCSCTTY` steals and owner
    /// session exit).
    pub(crate) fn detach_pty_ctty(&mut self, id: u64) {
        if let Some(pty) = self.ptys.get_mut(&id) {
            pty.session = None;
            pty.fg_pgrp = None;
        }
        for process in self.processes.values_mut() {
            if process.ctty == Some(id) {
                process.ctty = None;
            }
        }
    }

    /// Clear controlling-terminal/session links that no longer have any live
    /// process, and clear a live foreground pgrp that no longer exists.
    pub(crate) fn prune_pty_sessions(&mut self) {
        let mut live_sids = std::collections::BTreeSet::new();
        let mut live_pgrps = std::collections::BTreeSet::new();
        for process in self.processes.values() {
            if !process.is_zombie() {
                live_sids.insert(process.sid);
                live_pgrps.insert((process.pgid, process.sid));
            }
        }
        for pty in self.ptys.values_mut() {
            if let Some(sid) = pty.session {
                if live_sids.contains(&sid) {
                    if let Some(pgid) = pty.fg_pgrp {
                        if !live_pgrps.contains(&(pgid, sid)) {
                            pty.fg_pgrp = None;
                        }
                    }
                } else {
                    pty.session = None;
                    pty.fg_pgrp = None;
                }
            } else {
                pty.fg_pgrp = None;
            }
        }
        for process in self.processes.values_mut() {
            let Some(id) = process.ctty else {
                continue;
            };
            let valid = self
                .ptys
                .get(&id)
                .is_some_and(|pty| pty.session == Some(process.sid));
            if !valid {
                process.ctty = None;
            }
        }
    }

    /// Deliver terminal-generated signals to the foreground process group.
    pub(crate) fn deliver_pty_signals(&mut self, id: u64, signals: &[u8]) {
        if signals.is_empty() {
            return;
        }
        let Some(pgid) = self.ptys.get(&id).and_then(|pty| pty.fg_pgrp) else {
            return;
        };
        let targets: Vec<u64> = self
            .processes
            .values()
            .filter(|process| process.pgid == pgid && !process.is_zombie())
            .map(|process| process.pid)
            .collect();
        for tgid in targets {
            for &signal in signals {
                let _ = self.raise_signal(tgid, signal);
            }
        }
    }

    pub(crate) fn pty_signal_if_changed(&mut self, id: u64, old: Winsize, new: Winsize) {
        if old != new {
            self.deliver_pty_signals(id, &[SIGWINCH]);
        }
    }

    pub(crate) fn pty_read_wake_ready(&self, id: u64, side: PtySide) -> bool {
        let Some(pty) = self.ptys.get(&id) else {
            return true;
        };
        match side {
            PtySide::Master => pty.master_read_ready(),
            PtySide::Slave => pty.slave_read_ready(),
        }
    }

    pub(crate) fn pty_write_wake_ready(&self, id: u64, side: PtySide, needed: usize) -> bool {
        let Some(pty) = self.ptys.get(&id) else {
            return true;
        };
        let needed = needed.max(1);
        match side {
            PtySide::Master => {
                if !pty.input_open {
                    return true;
                }
                let required = if let Some(first) = eof_slot_first(needed) {
                    let updated = pty.write_needed(PtySide::Master, Some(first));
                    if updated == needed {
                        return !pty.termios.canonical()
                            || !pty.line_edit.is_empty()
                            || pty.input_eof_pending < PTY_EOF_PENDING_MAX;
                    }
                    updated
                } else {
                    1
                };
                let used = if pty.termios.canonical() {
                    pty.input.len().saturating_add(pty.line_edit.len())
                } else {
                    pty.input.len()
                };
                PTY_BUFFER_BYTES.saturating_sub(used) >= required
            }
            PtySide::Slave => {
                if !pty.master_exists() || pty.slave_closed() {
                    return true;
                }
                // A newline blocked under OPOST|ONLCR may need only one byte
                // after another process clears the output mapping.
                let required = if needed == 2 && !pty.termios.map_newline() {
                    1
                } else {
                    needed
                };
                PTY_BUFFER_BYTES.saturating_sub(pty.output.len()) >= required
            }
        }
    }

    fn fd_is_host_tty(&self, tgid: u64, fd: i32) -> bool {
        let Ok(fd) = u32::try_from(fd) else {
            return false;
        };
        let Some(process) = self.processes.get(&tgid) else {
            return false;
        };
        match process.fds.get(&fd) {
            Some(FdEntry::Pty { id, .. }) => {
                self.ptys.get(id).is_some_and(|object| object.host_attached)
            }
            Some(FdEntry::Epoll { id }) => self.epolls.get(id).is_some_and(|epoll| {
                epoll
                    .interests
                    .values()
                    .any(|interest| self.epoll_host_pty_wait_possible(interest))
            }),
            _ => false,
        }
    }

    /// True when all progress depends on host-attached terminal I/O, including
    /// indefinite `ppoll`/`epoll_pwait` waits that watch the host tty.
    #[must_use]
    pub fn has_host_pty_waiter(&self) -> bool {
        self.threads.values().any(|thread| match &thread.blocked {
            Some(crate::process::BlockReason::PtyRead { pty, .. })
            | Some(crate::process::BlockReason::PtyWrite { pty, .. }) => self
                .ptys
                .get(pty)
                .is_some_and(|object| object.host_attached),
            Some(crate::process::BlockReason::Poll {
                watches,
                deadline: None,
                ..
            }) => watches
                .iter()
                .any(|watch| self.fd_is_host_tty(thread.tgid, watch.fd)),
            Some(crate::process::BlockReason::EpollWait {
                epoll,
                deadline: None,
                ..
            }) => self.epolls.get(epoll).is_some_and(|instance| {
                instance
                    .interests
                    .values()
                    .any(|interest| self.epoll_host_pty_wait_possible(interest))
            }),
            _ => false,
        })
    }

    /// True when a host-attached terminal exists.
    #[must_use]
    pub fn has_host_tty(&self) -> bool {
        self.ptys.values().any(|pty| pty.host_attached)
    }

    /// PTY id of the host-attached session terminal, if any.
    #[must_use]
    pub fn host_tty_id(&self) -> Option<u64> {
        self.ptys
            .iter()
            .find_map(|(id, pty)| pty.host_attached.then_some(*id))
    }

    /// Pending bytes readable from the host-attached master.
    #[must_use]
    pub fn host_tty_output_pending(&self) -> usize {
        self.host_tty_id()
            .and_then(|id| self.ptys.get(&id))
            .map_or(0, |pty| pty.output.len())
    }

    /// Attach the implicit host master to PTY 0 and wire it to fds 0/1/2 of
    /// the active (initial) process as its controlling terminal. Used by the
    /// sandbox builder for host-attached sessions.
    pub fn attach_host_tty(&mut self, rows: u16, cols: u16) -> Result<(), Errno> {
        if self.has_host_tty() {
            return Err(Errno::Busy);
        }
        let credentials = self.active_credentials().clone();
        let (pid, pgid, sid) = {
            let process = self.active_process();
            (process.pid, process.pgid, process.sid)
        };
        let id = self.create_pty_pair(
            rows,
            cols,
            true,
            credentials.fsuid,
            credentials.fsgid,
            Timestamp::INITIAL,
        )?;
        {
            let pty = self.ptys.get_mut(&id).ok_or(Errno::NoMem)?;
            pty.fg_pgrp = Some(pgid);
            pty.session = Some(sid);
            pty.locked = false;
            pty.slave_opened = true;
            pty.slave_refs = 3;
            pty.input_open = true;
        }
        let process = self.process_mut(pid).ok_or(Errno::Srch)?;
        for fd in [0u32, 1, 2] {
            process.fds.insert(
                fd,
                FdEntry::Pty {
                    id,
                    side: PtySide::Slave,
                    access: Access::ReadWrite,
                    nonblock: false,
                },
            );
            process.cloexec.remove(&fd);
        }
        process.ctty = Some(id);
        Ok(())
    }

    /// Feed host input bytes into the attached terminal (partial writes are
    /// reported; `0` means the input buffer is full).
    pub fn host_tty_write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        let id = self.host_tty_id().ok_or(Errno::Inval)?;
        let pty = self.ptys.get(&id).ok_or(Errno::Inval)?;
        if !pty.input_open {
            return Err(Errno::Io);
        }
        if pty.slave_closed() {
            return Err(Errno::Io);
        }
        let (written, signals) = self
            .ptys
            .get_mut(&id)
            .ok_or(Errno::Inval)?
            .write_master(bytes);
        self.deliver_pty_signals(id, &signals);
        Ok(written)
    }

    /// Close host input (stdin EOF); pending canonical input is delivered and
    /// further slave reads return EOF once drained.
    pub fn host_tty_close_input(&mut self) -> Result<(), Errno> {
        let id = self.host_tty_id().ok_or(Errno::Inval)?;
        self.ptys.get_mut(&id).ok_or(Errno::Inval)?.close_input();
        self.poll_wakeups();
        Ok(())
    }

    /// Drain up to `max` output bytes from the attached terminal.
    pub fn host_tty_drain_output(&mut self, max: usize) -> Result<Vec<u8>, Errno> {
        let id = self.host_tty_id().ok_or(Errno::Inval)?;
        let cap = max.min(PTY_BUFFER_BYTES);
        if cap == 0 {
            return Ok(Vec::new());
        }
        let plan = self
            .ptys
            .get(&id)
            .ok_or(Errno::Inval)?
            .plan_read(PtySide::Master, cap);
        let data = self
            .ptys
            .get_mut(&id)
            .ok_or(Errno::Inval)?
            .commit_read(PtySide::Master, plan);
        Ok(data)
    }

    /// Resize the attached terminal and raise `SIGWINCH` when dimensions
    /// change.
    pub fn host_tty_resize(&mut self, rows: u16, cols: u16) -> Result<(), Errno> {
        let id = self.host_tty_id().ok_or(Errno::Inval)?;
        let pty = self.ptys.get_mut(&id).ok_or(Errno::Inval)?;
        let old = pty.winsize;
        pty.winsize = Winsize::new(rows, cols);
        let new = pty.winsize;
        self.pty_signal_if_changed(id, old, new);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn termios_and_winsize_layouts_pin_arm64_sizes() {
        let t = Termios::default();
        let bytes = t.to_bytes();
        assert_eq!(bytes.len(), 36);
        assert_eq!(Termios::from_bytes(&bytes), Some(t));
        assert_eq!(&bytes[17..36], &t.cc);
        let w = Winsize::new(40, 132);
        assert_eq!(w.to_bytes().len(), 8);
        assert_eq!(Winsize::from_bytes(&w.to_bytes()), Some(w));
        let mut bad = t;
        bad.line = 1;
        assert!(!bad.is_supported());
    }

    #[test]
    fn canonical_line_editing_echo_eof_and_signal() {
        let mut p = Pty::new(24, 80, true);
        // "abc", erase, "d\n": line is "abd\n"; echo includes CRLF.
        let (n, signals) = p.write_master(b"abc\x7fd\n");
        assert_eq!(n, 6);
        assert!(signals.is_empty());
        assert_eq!(
            p.read_master(4096),
            PtyRead::Data(b"abc\x08 \x08d\r\n".to_vec())
        );
        assert_eq!(p.read_slave(4096), PtyRead::Data(b"abd\n".to_vec()));
        assert_eq!(p.read_slave(4096), PtyRead::Empty);

        // VEOF with empty line queues a single zero-length read.
        let (n, signals) = p.write_master(b"\x04");
        assert_eq!(n, 1);
        assert!(signals.is_empty());
        assert_eq!(p.read_slave(16), PtyRead::Eof);
        assert_eq!(p.read_slave(16), PtyRead::Empty);

        // VEOF after partial line delivers it without a newline.
        let (n, _) = p.write_master(b"tail\x04");
        assert_eq!(n, 5);
        assert_eq!(p.read_slave(16), PtyRead::Data(b"tail".to_vec()));

        // Ctrl-C generates SIGINT, flushes input and echoes ^C + newline.
        let _ = p.read_master(4096);
        p.write_master(b"partial");
        let (n, signals) = p.write_master(b"\x03");
        assert_eq!(n, 1);
        assert_eq!(signals, vec![SIGINT]);
        assert_eq!(p.read_slave(16), PtyRead::Empty);
        assert_eq!(
            p.read_master(4096),
            PtyRead::Data(b"partial^C\r\n".to_vec())
        );
    }

    #[test]
    fn canonical_utf8_erase_veol_delimiters_and_input_translation() {
        // IUTF8 deletes a whole multi-byte character, not a lead byte or the
        // previous character's continuation byte.
        let mut p = Pty::new(24, 80, true);
        p.termios.iflag |= 0x4000; // IUTF8
        let (n, _) = p.write_master("aéx".as_bytes());
        assert_eq!(n, "aéx".len());
        let (n, _) = p.write_master(b"\x7f");
        assert_eq!(n, 1);
        let (n, _) = p.write_master(b"\x7f");
        assert_eq!(n, 1);
        let (n, _) = p.write_master(b"\n");
        assert_eq!(n, 1);
        assert_eq!(p.read_slave(64), PtyRead::Data(b"a\n".to_vec()));

        // VEOL terminates and is returned as the actual delimiter byte.
        let mut p = Pty::new(24, 80, true);
        p.termios.cc[VEOL] = b';';
        let (n, _) = p.write_master(b"ab;cd\n");
        assert_eq!(n, 6);
        let _ = p.read_master(4096);
        assert_eq!(p.read_slave(64), PtyRead::Data(b"ab;".to_vec()));
        assert_eq!(p.read_slave(64), PtyRead::Data(b"cd\n".to_vec()));

        // IGNCR wins over ICRNL; INLCR applies only to the original newline.
        let mut p = Pty::new(24, 80, true);
        p.termios.iflag |= IGNCR;
        let (n, _) = p.write_master(b"a\rb\n");
        assert_eq!(n, 4);
        assert_eq!(p.read_slave(64), PtyRead::Data(b"ab\n".to_vec()));
        let mut p = Pty::new(24, 80, true);
        p.termios.iflag &= !ICRNL;
        p.termios.iflag |= INLCR;
        let (n, _) = p.write_master(b"a\n");
        assert_eq!(n, 2);
        assert_eq!(p.read_slave(64), PtyRead::Empty);
        let (n, _) = p.write_master(b"\x04");
        assert_eq!(n, 1);
        assert_eq!(p.read_slave(64), PtyRead::Data(b"a\r".to_vec()));
    }

    #[test]
    fn raw_mode_output_processing_offsets_and_bounds() {
        let mut p = Pty::new(24, 80, false);
        let mut raw = p.termios;
        raw.lflag &= !(ICANON | ECHO | ISIG);
        raw.oflag &= !OPOST;
        assert!(p.set_termios(raw));
        let (n, signals) = p.write_master(b"a\x03b");
        assert_eq!(n, 3);
        assert!(signals.is_empty());
        assert_eq!(p.read_master(16), PtyRead::Empty);
        assert_eq!(p.read_slave(16), PtyRead::Data(b"a\x03b".to_vec()));
        assert_eq!(p.read_slave(16), PtyRead::Empty);
        assert_eq!(p.write_slave(b"x\ny"), 3);
        assert_eq!(p.read_master(16), PtyRead::Data(b"x\ny".to_vec()));

        // Canonical bounded buffers reject input once full and recover after read.
        let mut p = Pty::new(24, 80, true);
        let limit = PTY_BUFFER_BYTES;
        let data = vec![b'x'; limit - 1];
        let (n, _) = p.write_master(&data);
        assert_eq!(n, limit - 1);
        let (n, _) = p.write_master(b"\n");
        assert_eq!(n, 1);
        let (n, _) = p.write_master(b"y");
        assert_eq!(n, 0);
        // Echo filled output with the converted buffer; drain then verify line.
        let _ = p.read_master(PTY_BUFFER_BYTES);
        let line = p.read_slave(limit + 1);
        let PtyRead::Data(line) = line else {
            panic!("expected data");
        };
        assert_eq!(line.len(), limit);
        assert_eq!(line[limit - 1], b'\n');
        // EOF/hangup behavior.
        p.close_input();
        assert_eq!(p.read_slave(1), PtyRead::Eof);
        assert!(!p.master_write_ready());
        assert!(p.is_valid());
    }
}
