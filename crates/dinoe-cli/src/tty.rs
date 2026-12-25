//! Host terminal driver for host-attached PTY sessions (`--tty` and `shell`).
//!
//! The guest engine never touches host descriptors; only stdin/stdout bytes
//! cross this boundary. When stdin is a terminal, rustix's safe termios/poll
//! wrappers put it into raw mode and restore it on every exit path.

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Read, Write};

use dinoe_core::{RunStatus, Sandbox};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};

use crate::error::CliError;

/// Guest instructions executed between host input/output turns.
pub(crate) const TTY_SLICE_STEPS: u64 = 200_000;
const INPUT_CHUNK: usize = 4096;
/// Host detach key for `dinoe shell`: Ctrl-] (0x1d).
pub(crate) const DETACH_BYTE: u8 = 0x1d;

/// Where the terminal driver obtains host input bytes.
pub(crate) enum TtyInput {
    /// Read stdin (terminal raw mode or a scripted pipe).
    Host,
    /// Feed a fixed byte script (from `--stdin`/`--stdin-file`).
    Script(Vec<u8>),
}

/// Host-driver options for one attached-terminal run.
pub(crate) struct TtyOptions<'a> {
    pub(crate) input: TtyInput,
    pub(crate) max_steps: u64,
    pub(crate) allow_detach: bool,
    pub(crate) out: &'a mut dyn Write,
}

/// Result of driving a host-attached terminal until a stable status.
pub(crate) struct TtyOutcome {
    pub(crate) status: RunStatus,
    pub(crate) steps: u64,
    pub(crate) detached: bool,
}

struct RawTerminal {
    original: Termios,
}

impl RawTerminal {
    fn enter() -> Option<Self> {
        if !io::stdin().is_terminal() {
            return None;
        }
        let stdin = io::stdin();
        let original = tcgetattr(&stdin).ok()?;
        let mut raw = original.clone();
        raw.make_raw();
        tcsetattr(&stdin, OptionalActions::Now, &raw).ok()?;
        Some(Self { original })
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        let stdin = io::stdin();
        let _ = tcsetattr(&stdin, OptionalActions::Now, &self.original);
    }
}

fn io_error(action: &str, err: impl std::fmt::Display) -> CliError {
    CliError::new("io", format!("cannot {action}: {err}"))
}

/// Initial `(rows, cols)` for a host-attached terminal. Explicit flags win;
/// otherwise use the host terminal window size when stdin is an interactive
/// TTY, falling back to deterministic 24x80.
pub(crate) fn initial_size(rows: Option<u16>, cols: Option<u16>, host_stdin: bool) -> (u16, u16) {
    let host = if host_stdin && io::stdin().is_terminal() {
        tcgetwinsize(io::stdin())
            .ok()
            .map(|ws| (ws.ws_row, ws.ws_col))
    } else {
        None
    };
    let fallback = host.unwrap_or((24, 80));
    let pick = |explicit: Option<u16>, host_value: u16, default: u16| match explicit {
        Some(value) => value,
        None if host_value != 0 => host_value,
        None => default,
    };
    (pick(rows, fallback.0, 24), pick(cols, fallback.1, 80))
}

fn host_window_size() -> Option<(u16, u16)> {
    if !io::stdin().is_terminal() {
        return None;
    }
    tcgetwinsize(io::stdin())
        .ok()
        .map(|ws| (ws.ws_row, ws.ws_col))
}

fn write_output(out: &mut dyn Write, bytes: &[u8]) -> Result<(), CliError> {
    out.write_all(bytes)
        .and_then(|()| out.flush())
        .map_err(|err| io_error("write terminal output", err))
}

/// Drive a host-attached sandbox session.
///
/// # Errors
///
/// Returns typed I/O or terminal driver errors. Guest faults/limits are
/// reported through [`TtyOutcome::status`].
pub(crate) fn drive(
    sandbox: &mut Sandbox,
    options: TtyOptions<'_>,
) -> Result<TtyOutcome, CliError> {
    if !sandbox.has_tty() {
        return Err(CliError::invalid_input(
            "terminal driver requires a host-attached PTY",
        ));
    }
    let interactive = matches!(options.input, TtyInput::Host) && io::stdin().is_terminal();
    let _raw = if interactive {
        RawTerminal::enter()
    } else {
        None
    };

    let mut pending: VecDeque<u8> = VecDeque::new();
    let mut staged: VecDeque<u8> = VecDeque::new();
    let mut detach_after_pending = false;
    let mut input_open = true;
    let mut script = match options.input {
        TtyInput::Script(bytes) => Some((bytes, 0usize)),
        TtyInput::Host => None,
    };
    let mut window = host_window_size();
    if let Some((rows, cols)) = window {
        let (rows, cols) = (rows.max(1), cols.max(1));
        window = Some((rows, cols));
        let _ = sandbox.resize_tty(rows, cols);
    }
    let mut total_steps = 0u64;
    let out = options.out;

    loop {
        if interactive {
            if let Some((rows, cols)) = host_window_size() {
                let (rows, cols) = (rows.max(1), cols.max(1));
                if window != Some((rows, cols)) {
                    window = Some((rows, cols));
                    sandbox.resize_tty(rows, cols).map_err(|err| {
                        CliError::new("execution", format!("cannot resize terminal: {err}"))
                    })?;
                }
            }
        }
        let remaining = options.max_steps.saturating_sub(total_steps);
        if remaining == 0 {
            return Ok(TtyOutcome {
                status: RunStatus::StepLimit,
                steps: total_steps,
                detached: false,
            });
        }
        let result = sandbox.run_steps(remaining.min(TTY_SLICE_STEPS));
        total_steps = total_steps.saturating_add(result.steps);
        let output = sandbox.drain_tty_output();
        if !output.is_empty() {
            write_output(out, &output)?;
        }
        match result.status {
            RunStatus::Exited(_)
            | RunStatus::Fault(_)
            | RunStatus::Deadlock
            | RunStatus::NetworkWait => {
                return Ok(TtyOutcome {
                    status: result.status,
                    steps: total_steps,
                    detached: false,
                });
            }
            RunStatus::StepLimit => {
                if total_steps >= options.max_steps {
                    return Ok(TtyOutcome {
                        status: RunStatus::StepLimit,
                        steps: total_steps,
                        detached: false,
                    });
                }
                continue;
            }
            RunStatus::PtyWait => {}
        }

        // Guest waits for host terminal progress. Feed queued bytes first.
        if !pending.is_empty() {
            let bytes: Vec<u8> = pending.iter().copied().collect();
            let accepted = sandbox.write_tty(&bytes).map_err(|err| {
                CliError::new("execution", format!("cannot write terminal input: {err}"))
            })?;
            if accepted > 0 {
                pending.drain(..accepted.min(pending.len()));
                continue;
            }
            // Canonical line buffer is full without a newline: deliver it as
            // EOF so the guest can make progress within bounded buffers.
            let _ = sandbox.close_tty_input();
            input_open = false;
            pending.clear();
            continue;
        }
        if detach_after_pending {
            return Ok(TtyOutcome {
                status: RunStatus::PtyWait,
                steps: total_steps,
                detached: true,
            });
        }
        if !input_open {
            // No host input can arrive and the guest still waits on the PTY:
            // output was already drained, so no progress is possible.
            return Ok(TtyOutcome {
                status: RunStatus::Deadlock,
                steps: total_steps,
                detached: false,
            });
        }

        // Refill queued host input from the script or stdin. Script and
        // non-TTY pipe input are staged one line or one control byte at a
        // time so scripted interactions observe guest output in order.
        let queue = |bytes: Vec<u8>, pending: &mut VecDeque<u8>, detach: &mut bool| {
            if options.allow_detach {
                if let Some(pos) = bytes.iter().position(|byte| *byte == DETACH_BYTE) {
                    pending.extend(bytes[..pos].iter().copied());
                    *detach = true;
                } else {
                    pending.extend(bytes);
                }
            } else {
                pending.extend(bytes);
            }
        };
        let stage_unit = |staged: &mut VecDeque<u8>,
                          pending: &mut VecDeque<u8>,
                          detach: &mut bool| {
            if staged.is_empty() {
                return;
            }
            let first = *staged.front().expect("nonempty staged");
            let mut take = if first < 0x20 && first != b'\n' && first != b'\r' && first != b'\t' {
                1
            } else if let Some(pos) = staged.iter().position(|byte| *byte == b'\n') {
                (pos + 1).min(INPUT_CHUNK)
            } else {
                staged.len().min(INPUT_CHUNK)
            };
            if take == 0 {
                take = 1;
            }
            let bytes: Vec<u8> = staged.drain(..take).collect();
            queue(bytes, pending, detach);
        };

        if let Some((data, pos)) = script.as_mut() {
            if staged.is_empty() {
                if *pos >= data.len() {
                    sandbox.close_tty_input().map_err(|err| {
                        CliError::new("execution", format!("cannot close terminal input: {err}"))
                    })?;
                    input_open = false;
                    continue;
                }
                let end = (*pos + INPUT_CHUNK).min(data.len());
                staged.extend(data[*pos..end].iter().copied());
                *pos = end;
            }
            stage_unit(&mut staged, &mut pending, &mut detach_after_pending);
            continue;
        }

        // Host stdin source: interactive TTY polled in short slices so window
        // size changes are observed; non-TTY pipes block until data/EOF.
        let stdin = io::stdin();
        if interactive {
            let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            };
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(err) if err == rustix::io::Errno::INTR => continue,
                Err(err) => return Err(io_error("poll terminal input", err)),
            }
        }
        if !interactive && !staged.is_empty() {
            stage_unit(&mut staged, &mut pending, &mut detach_after_pending);
            continue;
        }
        let mut buffer = [0u8; INPUT_CHUNK];
        let mut handle = stdin.lock();
        let read = match handle.read(&mut buffer) {
            Ok(0) => {
                drop(handle);
                if !staged.is_empty() {
                    stage_unit(&mut staged, &mut pending, &mut detach_after_pending);
                    continue;
                }
                sandbox.close_tty_input().map_err(|err| {
                    CliError::new("execution", format!("cannot close terminal input: {err}"))
                })?;
                input_open = false;
                continue;
            }
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_error("read terminal input", err)),
        };
        drop(handle);
        if interactive {
            queue(
                buffer[..read].to_vec(),
                &mut pending,
                &mut detach_after_pending,
            );
        } else {
            staged.extend(buffer[..read].iter().copied());
            stage_unit(&mut staged, &mut pending, &mut detach_after_pending);
        }
    }
}
