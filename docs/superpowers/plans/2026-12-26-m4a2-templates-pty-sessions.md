# M4a2 — Offline pinned templates and PTY/session streaming

**Status:** implemented and locally verified (workspace/SDK `0.19.0`); fresh
read-only review and CI delivery tracked in the ledger below.
**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §29 + §30 (new
M4a2 addendum)
**Research basis:** `docs/research/2026-12-25-m4a-comparative-gap-study.md`
§5.2; measured template probe (§0 below)

## Goal

Two vertical slices that close the remaining M4a2 gaps without weakening
Dinoe's clean-room, default-deny, deterministic, no-host-I/O engine contract:

1. **Offline pinned templates (M4a2a):** bounded, template-capable default
   limits let a host-side pinned OCI template (real Python/jq/curl-style
   userland) run fully offline in the guest. No guest DNS, proxy, host FD or
   online package installation is added. Provenance remains host-path-free
   (source/reference/license plus content-addressed manifest/rootfs digests);
   digest/tag-pinned references are immutable cache entries.
2. **PTY/devpts/termios + sessions/streaming (M4a2b):** a bounded synthetic
   POSIX PTY inside the user-space kernel (`/dev/ptmx`, `/dev/pts/N`, termios
   and tty ioctls, canonical/raw line discipline, echo, ISIG signals, window
   size, foreground process group), host-attached terminal sessions in core,
   scripted/raw-terminal CLI (`dinoe run --tty`, `dinoe exec --tty`,
   `dinoe shell`), durable detach/attach shell via snapshot v17, TypeScript
   WASM engine primitives (ABI 10), and deterministic MCP session tools.

Non-goals (documented in §30 and README): online guest `apk add`/DNS/TLS
gateway, `mount`/`umount2`, full termios/job-control parity, non-Linux host
terminals, USB/serial/console devices, live snapshot CLI artifacts (M4a3),
x86-64 (M4b), JIT (M4c).

## Measured feasibility (2026-12-26 local probe)

- `python:3.11-alpine3.22` (arm64, Docker digest
  `sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`):
  58,319,759 file bytes, 2,942 files, max file 5,846,480 bytes (~4,075 total
  entries). Current defaults (`max_fs_bytes=16 MiB`, `max_files=4096`,
  `max_file_bytes=8 MiB`) reject it with
  `limit exceeded: rootfs exceeds filesystem-size limit`; the registry pull
  reaches layer application and fails only at `preloaded files exceed
  max_fs_bytes`.
- `jq:1.8.2` (9,547,754 bytes, 93 files) already imports and runs with
  stdin `{"a":[1,2,3]}` → `[2,3,4]`, `unsupportedSyscalls: []`.
- `dinoe` has `/dev/null,zero,full,random,urandom,tty`, no `/dev/ptmx`,
  `/dev/pts`, termios/ioctl (all `ENOTTY`), and no host terminal streaming.

## Architecture decisions

### D1. Template-capable bounded defaults (no per-image profile schema)

Raise `Limits::default()` and encoded-image bound to a documented
template profile; keep all bounds finite and validated:

| Field | Old | New |
|---|---:|---:|
| `max_guest_pages` | 16,384 (64 MiB) | 32,768 (128 MiB) |
| `max_output_bytes` | 4 MiB | 4 MiB (unchanged) |
| `max_fs_bytes` | 16 MiB | 128 MiB |
| `max_file_bytes` | 8 MiB | 32 MiB |
| `max_files` | 4,096 | 16,384 |
| `max_ptys` (new) | — | 16 |
| `MAX_ENCODED_FILESYSTEM_BYTES` | 64 MiB | 384 MiB (metadata headroom) |

All other limits unchanged. `DINOEFS` v3, sandbox manifest v2 and image
manifest v1 formats stay byte-compatible. `doctor --json` reports the new
defaults including `maxPtys`; TS `DEFAULT_LIMITS` and control constants mirror
them. Tests that assumed old numbers are updated explicitly (no dynamic
assertions on defaults for security limits).

### D2. PTY state is deterministic serialized kernel state

Add `crates/dinoe-kernel/src/pty.rs`:
- `Termios` 36-byte arm64 layout (`u32 iflag,oflag,cflag,lflag; u8 line; u8[19] cc`)
  with default canonical/echo/ISIG/ICRNL/OPOST|ONLCR, VINTR=3, VQUIT=28,
  VERASE=127, VKILL=21, VEOF=4, VMIN=1, VTIME=0.
- `Winsize` 8-byte layout (rows, cols, xpixel, ypixel).
- `Pty { master_refs, slave_refs, host_attached, host_input_open,
  slave_closed, locked, termios, winsize, fg_pgrp, input, input_eof_returns,
  line_edit, output }`, bounded buffers (`PTY_BUFFER_BYTES = 64 KiB` each);
  `host_attached` marks the host-driven master (no guest master fd required).
- `FdEntry::Pty { id, side: PtySide::{Master,Slave}, access, nonblock }`.
  Reference counts include open descriptors, blocked waits, epoll interests
  and the implicit host attachment (counted as one master ref).
- Synthetic device nodes: `/dev/ptmx` (5:2) and `/dev/pts` dir are added to
  default images (`vfs::DEFAULT_CHAR_DEVICES` + default dirs). Opening
  `/dev/ptmx` allocates the lowest free pty id (`< max_ptys`), materializes
  `/dev/pts/<id>` as char device 136:<id> owned by the caller (mode 0620),
  with `/dev/pts` mutations rejected (`EACCES`). Last close removes the node.
  Opening `/dev/pts/<id>` requires an existing unlocked pty (else `ENOENT`/
  `EIO`), checks DAC on the node, and returns a slave `FdEntry`.
  `/dev/tty` opens the calling process's controlling tty slave (`ENXIO`
  without one). `Termios` state is shared per pty.
- `Process.ctty: Option<u64>` (inherited on fork; cleared by `setsid`).
  `TIOCSCTTY` assigns it for a session leader; `TIOCNOTTY` clears it.
  `TIOCGPGRP/TIOCSPGRP/TIOCGSID` operate on same-session process groups;
  `TIOCGWINSZ/TIOCSWINSZ` get/set winsize (`TIOCSWINSZ` raises `SIGWINCH` to
  foreground pgrp); `TIOCGPTN`/`TIOCSPTLCK` on master; `FIONREAD`.
  `TCGETS/TCSETS/TCSETSW/TCSETSF` on either side; `TCSETSF` flushes pending
  input line/buffer. Everything else remains `ENOTTY` for non-tty fds.
- Line discipline (deterministic):
  - master write → input processing: ISIG VINTR (`^C`) raises `SIGINT`,
    VQUIT (`^\`) raises `SIGQUIT` to fg pgrp (default session leader pgrp
    when none), clears edited/ready input, echoes `^C\r\n` when ECHO;
    canonical: `ICRNL`, newline commits line, ECHO echoes bytes, VERASE erases
    last byte (`\b \b`), VKILL clears line, VEOF commits current line or
    queues one zero-length read; raw: bytes are immediately readable.
  - slave read honors canonical line boundary, VMIN-ish raw semantics
    (block if empty with master input open; `EAGAIN` nonblock; EOF after
    master input closed / hangup).
  - slave write applies `OPOST|ONLCR` and appends bounded output; master read
    drains it; EOF once slave closed after having been opened; master write to
    closed slave returns `EIO`.
  - Blocked syscalls use `BlockReason::PtyRead/PtyWrite`; poll/epoll report
    `POLLIN/POLLOUT/POLLHUP`. Wakeups happen on peer writes/closes, signal
    delivery, and input EOF. All-blocked with a host-attached pty waiter is a
    resumable `RunStatus::PtyWait`; without host attachment it stays
    `Deadlock`.
- Kernel snapshot validation checks pty object/ref consistency, fd and wait
  references, `ctty` references, line/buffer caps, termios/winsize sanity,
  and `/dev/pts/<id>` node correspondence. Snapshot version bumps **15 → 16**
  (final **v17** adds persistent canonical line-length metadata); v16 and
  earlier are rejected.
- `HarnessError`/`error.rs` mapping unchanged; `ioctl` is not recorded as
  unsupported.

### D3. Host-attached terminal sessions in core

- `SandboxBuilder::attach_tty(rows: u16, cols: u16)` (builder flag; default
  off): at build time allocates pty 0 `host_attached=true, locked=false`,
  materializes `/dev/pts/0`, wires initial process fds 0/1/2 to the slave
  (3 slave refs), sets `ctty=Some(0)`, `fg_pgrp=Some(1)`. The implicit host
  master holds one master ref and can write input/read output.
- `Sandbox` methods:
  - `attach_tty(&mut self, rows, cols) -> Result<(), Error>` (runtime attach
    only when no tty attached; used by tests/fork/restore? builder preferred;
    if omitted, keep builder-only + restore retains state)
  - `has_tty(&self) -> bool`
  - `write_tty(&mut self, bytes: &[u8]) -> Result<usize, Error>` (accepts a
    bounded prefix into master input; 0 only when buffer full; error if no
    attached tty)
  - `close_tty_input(&mut self) -> Result<(), Error>` (host stdin EOF: flushes
    pending canonical line, marks input closed; idempotent)
  - `drain_tty_output(&mut self) -> Vec<u8>` (drain master output; empty if
    none)
  - `tty_output_pending(&self) -> usize`
  - `resize_tty(&mut self, rows, cols) -> Result<(), Error>` (set winsize,
    raise SIGWINCH to fg pgrp)
- `RunStatus::PtyWait` (new terminal-ish resumable status; JSON `"pty_wait"`,
  CLI exit 127 when surfaced, WASM status code 5, TS `"pty_wait"`). The run
  loop returns it with accumulated steps/output when all live tasks are
  blocked and at least one blocked wait targets a host-attached pty.
- `snapshot()`/`restore()` preserve attached tty state; `fork()` clones it
  (host input/output buffers copied). Host methods work after restore/fork.

### D4. CLI terminal driver and durable sessions (daemonless)

- `dinoe-run`/`dinoe-exec`/`dinoe-shell` share `src/tty.rs` host driver:
  - `--tty` on `run` (cached image / rootfs / host ELF) and `exec` (named
    sandbox); `--rows/--cols` default 24×80 (or host window size when TTY);
    `--tty` is incompatible with `--json` and host network pump flags;
    `exec --tty` is incompatible with `--stdin`/`--stdin-file` (host stdin is
    the terminal) and persists the guest filesystem when the guest exits.
  - When stdin is a TTY: `rustix` safe API sets raw mode (`Termios::make_raw`)
    with RAII restore, uses `tcgetwinsize` + change detection (no async signal
    handler), reads via polling/blocking, and sends window-size updates.
    When stdin is not a TTY: scripted pipe input; EOF calls
    `close_tty_input`.
  - Loop slices `run_steps(TTY_SLICE_STEPS)` with total `--max-steps` budget,
    drains tty output to stdout immediately (flush), on `PtyWait` waits for
    input; `0x1d` (Ctrl-] ) detach byte is intercepted only by `dinoe shell`;
    other bytes pass through. Host I/O errors restore terminal and return
    typed errors.
  - No host fd enters the engine; only stdin/stdout bytes cross the session
    boundary. Runtime remains deterministic for a fixed input sequence.
- `dinoe shell <NAME> [--rows N --cols N] [--program GUEST] [-- ARGS...]`:
  - default program `/bin/sh`, args `-i`; guest env gets `PATH` default and
    `HOME=/tmp` (explicit fixed defaults only; no host env; see deltas).
  - Reloads `<store>/sandboxes/<name>` manifest+image; starts a host-attached
    tty sandbox and runs until guest exit, Ctrl-] detach, or fault.
  - Detach writes full `Sandbox::snapshot()` atomically to
    `sandboxes/<name>/session.dinoesnap` (bounded max
    `MAX_SESSION_SNAPSHOT_BYTES` = 384 MiB; see deltas) and exits 0; next `dinoe shell
    <name>` resumes it (program/args reject while a session exists).
  - Guest exit: validate FS against new templated defaults, atomically replace
    `fs.dinoefs`, remove `session.dinoesnap`, exit with guest status. Fault/
    deadlock/step-limit leaves prior persisted state untouched (new session
    leaves no session file) except step-limit saves resumable snapshot?
    (Decision: step-limit writes snapshot to resume; fault/deadlock do not).
  - While `session.dinoesnap` exists, `exec`/`snap`/`fork` (FS source) return
    `ControlError::SessionActive(name)` with hint to `dinoe shell <name>` or
    `dinoe rm <name>`; `ls`/`info` report `sessionActive`? Keep `SandboxInfo`
    schema unchanged unless necessary; `ls` keeps working; `rm` removes all.
  - Session snapshot files are untrusted on load: `Sandbox::restore` validation
    plus bounded read/non-regular/symlink checks; corrupt snapshot returns
    typed `corrupt_store` and is not overwritten unless `rm`.
- `dinoe doctor --json`: `pty` block becomes `supported:true, guestPty:true,
  devPts:true, termios:true, persistentSessions:true, reason:"..."` describing
  bounded PTY subset; add session diagnostics? Keep read-only: count
  `sessions`? Add `sessions: usize` to store report? Simpler report issues
  for corrupt `session.dinoesnap` per sandbox? `SandboxStore::ls` can flag
  corrupt? Keep `doctor` reporting sandbox count and issues for corrupt
  session files by scanning entries; implement `SandboxStore::session_status`
  or `doctor` uses `session_file` helper. Add `sessions` count in `store`
  (breaking schema additive is fine in 0.19). Document.

### D5. SDK TS/WASM ABI 10 and MCP sessions

- WASM ABI bump 9 → 10, 0 imports, exports +5 = **78**:
  - `dinoe_sandbox_attach_tty(handle, rows, cols) -> i32` (builder phase)
  - `dinoe_sandbox_tty_write(handle, ptr, len) -> i32` (built: accepted byte
    count, negative error)
  - `dinoe_sandbox_tty_read(handle, dst, cap) -> i32` (built: bytes drained,
    negative error)
  - `dinoe_sandbox_tty_close_input(handle) -> i32`
  - `dinoe_sandbox_tty_resize(handle, rows, cols) -> i32`
  `dinoe_sandbox_run`/`run_steps` return status code 5 for `PtyWait`.
- TS SDK: `SandboxBuilder.attachTty(rows?, cols?)`; `Sandbox.ttyWrite`,
  `ttyRead`, `ttyCloseInput`, `ttyResize`, `hasTty`; `RunStatus` adds
  `"pty_wait"`; `DEFAULT_LIMITS` updated; docs/tests with new fixture
  `tty.elf`. Control-plane `MAX_ENCODED_FILESYSTEM_BYTES` mirrors 384 MiB
  (metadata headroom above the 128 MiB data budget).
- New guest fixture `guest/programs/ptytool.c` + `guest/fixtures/ptytool.elf`
  (zig): supports modes for kernel contract tests:
  - `ptmx`: open `/dev/ptmx` (O_RDWR), `TIOCGPTN`, unlock, open
    `/dev/pts/N`, `TCGETS/TCSETS` raw/canonical, `TIOCGWINSZ/SWINSZ`,
    `TIOCGPGRP/SPGRP`, read/write, echo bytes, exit.
  - `hosttty`: uses fd 0/1 as tty, checks `isatty` (TCGETS), reports winsize
    ASCII, reads lines, prints them, handles SIGINT via handler and reports
    `sigint`, exits on `exit`.
  - `sig`: spawns child group? optional; kernel contract tests with harness
    directly exercise signal delivery.
- MCP (`dinoe-mcp`):
  - New tools (in-memory session map in `McpServer`, bounded max 4 sessions,
    each `Sandbox` cached; tied to named sandbox; errors if sandbox has a
    detached disk session or another live session):
    - `sandbox_session_start {name, program, args?, env?, rows?, cols?,
      maxSteps?}` → runs until `pty_wait`/exit/limit; returns
      `{sessionId, status, exitCode, steps, output(base64), tty:true}`.
    - `sandbox_session_send {sessionId, input(base64|string utf8), steps?}` →
      writes input, runs slices, returns output/status; supports detach?
    - `sandbox_session_resize {sessionId, rows, cols}`
    - `sandbox_session_close {sessionId, persist?: bool}` → if guest live,
      snapshot? In-memory close discards unless `persist` and guest exited?
      Decision: close requires guest exited to persist FS (`commit: true` on
      exit), otherwise discards live session; returns status. (CLI is the
      durable detach/attach path; MCP sessions live for the server connection.)
  - `sandbox_exec` unchanged for non-tty one-shot, default-deny/no host I/O.
  - Tool schemas reject unknown fields, cap input/output/steps, base64
    strictness.
  - No unsolicited notifications needed; "streaming" is pull-based output via
    `send/read` chunks bounded by max output bytes (documented).
- MCP session FS persistence: when session exits via guest exit, commit FS to
  sandbox store like `exec` would (only if no other error/step-limit?). If
  live session discarded on close, sandbox FS untouched. Document.

## Implementation deltas recorded during execution

The implemented 0.19.0 slice follows the architecture above with these
deliberate, documented deltas (authoritative behavior is spec §30 and the
research note `docs/research/2026-12-26-m4a2-templates-pty-sessions.md`):

- **CPU compatibility additions:** proving the real Python template required
  ordinary AdvSIMD instructions absent from the interpreter (`SMLAL/UMLAL`,
  `SADDL/UADDL/SSUBL/USUBL`, `SADDW/UADDW/SSUBW/USUBW`, `TBL/TBX`, `INS`
  element-to-element, scalar element `DUP`) and fixing permute dispatch that
  accidentally masked `Rm` (`UZP1/2`, `ZIP1/2`, `TRN1/2`). Covered by pinned
  `isa_contract` regression tests; no trust-boundary change.
- **CLI default step budget:** CLI `--max-steps` defaults to **500,000,000**
  (`CLI_DEFAULT_STEP_LIMIT`) so real Python templates work without manual
  flags; the embeddable `dinoe_core::DEFAULT_STEP_LIMIT` remains 10,000,000 and
  MCP calls stay capped at 10,000,000.
- **Terminal driver details:** `dinoe shell` new-session defaults are
  `/bin/sh -i`, fixed guest `PATH` and `HOME=/tmp` (explicit `--env` overrides).
  `--tty` conflicts with `--json`, `--max-output-bytes` and host network
  allowlist flags; scripted `--stdin`/`--stdin-file`/pipes are accepted on
  `run --tty` and `exec --tty` and staged one canonical line or control byte per
  turn (the plan's earlier `exec --tty` stdin prohibition was dropped because
  shared driver staging is safe and tested). `PtyRead`/`PtyWrite` host waits and
  indefinite `ppoll`/`epoll_pwait` on the host-attached tty all yield resumable
  `PtyWait` (needed for real BusyBox `sh -i` job control).
- **Session snapshot bound and semantics:** `MAX_SESSION_SNAPSHOT_BYTES` is
  **384 MiB** (measured detached session 1,076,122 bytes); step-limit saves a
  resumable snapshot (exit 124); faults/deadlocks leave prior persisted state
  untouched; a driver I/O error best-effort saves the current snapshot.
  `doctor --json` reports `store.sessions` and validates each detached snapshot
  through `resume_session` (no `SandboxInfo` schema expansion for session
  active).
- **MCP session close:** `sandbox_session_close {save:true}` persists the
  current guest filesystem even for a live session (processes discarded);
  `save:false`/omitted discards. Guest terminal outcomes (exit/fault/deadlock)
  commit the filesystem and retire the session. Sessions are in-memory only
  (bounded 4, 1 MiB decoded input/send, 16 MiB output/call, 10M steps/call),
  non-durable across server restarts; tool order appends the four session tools
  after the existing six.
- **Architecture/API spelling:** core exposes `has_tty`, `write_tty`,
  `read_tty_output`, `drain_tty_output`, `tty_output_pending`, `close_tty_input`,
  `resize_tty` and `Error::Terminal`; TS exposes `attachTty`, `ttyWrite`,
  `ttyRead`, `ttyCloseInput`, `ttyResize` (no separate `hasTty` wrapper was
  added beyond the engine). WASM ABI 10 has **78** exports (75 functions +
  memory + `__data_end`/`__heap_base`), **0 imports**.
- **Doctor/limits:** `Limits::default()` also adds `max_ptys=16` to serialized
  limits (`maxPtys` in JSON/TS); `MAX_ENCODED_FILESYSTEM_BYTES=384 MiB`;
  `DINOEFS` v3, sandbox manifest 2 and image manifest/index 1 remain
  byte-compatible. Snapshot **v17** adds PTY table/`ctty`/limits/canonical
  line-length metadata and validates refs, buffers, ctty, single host terminal
  and exact devpts node correspondence; v16 and earlier rejected.

## Tasks (TDD; each step ends with focused tests green)

### Task 1 — Template limits + compatibility mirrors ✅ done
1. Tests first: `dinoe-kernel` contract asserts `Limits::default()` values and
   `max_ptys`; `dinoe-core` fsimage test encodes image > old limit up to new
   cap and rejects > new cap; control `rootfs` test builds a tree with >16 MiB
   and >4096 entries? (keep small synthetic: sparse 20 MiB file + 5000 tiny
   files maybe slow; use 20 MiB + 4100 files, okay) and succeeds; image cache
   oversized file uses new `MAX_ENCODED_FILESYSTEM_BYTES`; TS control mirror
   tests if any.
2. Update `Limits`, `MAX_ENCODED_FILESYSTEM_BYTES`, TS `DEFAULT_LIMITS` and
   control `MAX_ENCODED_FILESYSTEM_BYTES`, doctor JSON `maxPtys`, tests.
3. Update hardcoded limit assertions in CLI diagnostics, MCP tool limits test
   (use dynamic/JSON values), README docs later.
4. Real probe (manual, not unit test): pull Python via local rootfs and via
   allowlisted registry digest? At least local rootfs + registry tag; run
   `python3 -c` offline; record in benchmark raw later.

### Task 2 — PTY kernel module + VFS/devices/termios ✅ done
1. ABI constants module `dinoe-abi/src/termios.rs` (ioctl numbers, flags,
   indices, default termios layout helpers) with unit tests pinning arm64
   values.
2. Kernel `pty.rs` objects/line discipline with unit tests (pure functions:
   canonical echo/erase/EOF/VINTR, raw, output ONLCR, buffer caps).
3. VFS defaults `/dev/ptmx` + `/dev/pts`; kernel fd/open/close/dup/fork/exec
   refcounting, fstat/stat/read/write/readv/writev/sendfile/procfs exhaustives;
   ioctl termios/tty; /dev/tty ctty; mutation guards on `/dev/pts`.
4. Block reasons/wakeups/poll/epoll + host-wait; `Setsid` clears ctty;
   `TIOCSPGRP` etc; signal-to-fg-pgrp; new fixture ptytool.
5. Snapshot v17: bump version, validation, tests for roundtrip, corrupted pty
   snapshots rejected, v16 rejected; keep fuzz seeds? Add ptytool seed to fuzz
   seeds (elf + sandbox? sandbox seeds are snapshot blobs? check).
6. Kernel contract tests (TDD red→green): open ptmx/pts, termios get/set,
   winsize + SIGWINCH, canonical echo/line editing/EOF, raw read, blocking
   master/slave read/write, poll/ppoll, fg pgrp signals (SIGINT default
   terminates child, handler receives), closed peer EOF/EIO, max_ptys limit,
   node cleanup, permissions, snapshot roundtrip, fork/dup refcounts,
   /dev/tty with/without ctty.

### Task 3 — Core host-attached PTY session API ✅ done
1. Builder `attach_tty(rows, cols)`, Sandbox methods, RunStatus::PtyWait and
   scheduler host-wait detection; tests using `ptytool.elf` hosttty mode:
   build attach tty, run until PtyWait, write input, drain output echo,
   resize, close input, exit; snapshot/restore/fork mid-session; no-tty
   behavior unchanged; `run_steps` budget accounting; default stdout/stderr
   unchanged for non-tty.
2. Error variants for tty operations (e.g. `Error::Terminal(String)`? or
   `InvalidArgument`?) Decide: add `Error::Terminal(String)` typed; or return
   `InvalidArgument` for no tty. Use `Error::InvalidArgument("no attached
   tty")`? For distinct typed error, add `Error::Terminal(String)` and map in
   CLI as execution/invalid? Fine.
3. Unit/integration tests for deterministic slice boundaries and snapshot
   bytes version.

### Task 4 — CLI `--tty` + `dinoe shell` durable detach/attach ✅ done
1. Add `rustix` dep (CLI only), update deny lock; policy check scripts? (No
   new unsafe).
2. `src/tty.rs` host driver loop + raw mode guard + scripted pipe mode + unit
   tests (loop with mock input? test via CLI subprocess more valuable).
3. `run --tty` + `exec --tty` flags/conflicts; cached image tty works;
   `dinoe shell` new subcommand; store session helpers (session file path,
   atomic bounded write/read/remove, SessionActive error, FS commit on exit).
4. CLI tests: scripted `run --tty --stdin 'echo hi\n...'` using fixture
   `ptytool hosttty` and/or cached Alpine/BusyBox? Test rootfs with Python?
   Keep fast: fixture ptytool + cached image built from tiny rootfs containing
   busybox? Unit tests use fixture. Test `shell` detach with scripted stdin
   containing 0x1d, session file exists, exec rejected, second shell resumes
   and exits 0 persisting file; corrupt session error typed; guest exit
   updates FS; Ctrl-C input (`\x03`) triggers signal; resize via scripted
   `--rows/--cols` reflected in winsize; JSON mode conflict error; max steps.
5. Doctor `pty` fields, `store.sessions`, session issue detection; update
   diagnostics tests.

### Task 5 — WASM ABI 10 + TS SDK ✅ done
1. Core/WASM tests first: exports compile, attach/tty methods; status code 5;
   error codes.
2. Implement exports + update `scripts/check-wasm-abi.py` expected list (78
   exports, 0 imports), CI label/docs notes, `DINOE_WASM_ABI_VERSION=10`.
3. TS `index.ts`: types, `DEFAULT_LIMITS`, `RunStatus`, methods; tests using
   `ptytool.elf`: attachTty, writeTty, readTty, resizeTty, closeTtyInput,
   pty_wait handshake, snapshot? TS has no snapshot API (not public), fork with
   tty should work.
4. `control.ts` encoded limit mirror 384 MiB; control tests still pass; Bun
   build scripts embed new WASM; typecheck/tests.
5. Update bench wasm module checks if export counts/hashes referenced.

### Task 6 — MCP session tools ✅ done
1. Extend `McpServer` with in-memory sessions map + tools schemas/handlers;
   tests for start/send/resize/close, output chunks, errors (unknown id, limit,
   live disk session conflict, sandbox busy, non-tty unchanged), invalid base64,
   tool listing count 10, modern/legacy fields, no host paths.
2. Ensure `sandbox_exec` remains non-tty/default-deny; no network.

### Task 7 — Docs, benchmarks, gap probes, hardening review, delivery (docs/evidence done; review/CI tracked below)
1. Spec §30 authoritative M4a2 addendum (version matrix 0.19.0, snapshot v17,
   ABI 10/78 exports, 131 syscalls, limits table, PTY subset, CLI sessions,
   threat model/limits, MCP/TS surfaces, verification).
2. New research note `docs/research/2026-12-26-m4a2-templates-pty-sessions.md`
   with measured evidence (Python template offline run, pull timing, PTY
   scripted/session tests, ABI, test counts, benchmark raw).
3. README status/quickstart/CLI tables/known gaps/verified-local section;
   `llms.txt`, `docs/agent-quickstart.md`, `skills/dinoe-sandbox/SKILL.md`;
   gap study §10 post-M4a2 update; update plan ledger.
4. Benchmarks/probes: new raw `m4a2_templates.json` (pinned Python template
   pull + offline python3 run, maybe local digest and registry pull), refresh
   `gap_probes.json` if tool inventory probe can include template? At minimum
   update gap study honestly; run existing probe tests.
5. Gate sweep local: fmt, clippy native/wasm/fuzz, workspace tests, MSRV,
   Miri 8/8, fuzz smoke/seeds (add ptytool seed), cargo-deny root+fuzz, Bun
   typecheck/tests, Python bench tests, WASM ABI script, unsafe policy,
   release binary/WASM hashes, CLI smoke.
6. Two fresh read-only review rounds completed; all actionable findings fixed
   with regressions in `a9701e3`/`7f7da54` (single-writer concurrency remains a
   documented limitation).
7. Commit/push `main`, green CI run `51859939979`, docs follow-up recording CI
   links and clean tree (`HEAD == origin/main`).

## Post-review hardening (commits `a9701e3`, `7f7da54`)

Two fresh read-only review rounds (round 1 over `1cc3261`; round 2 closure over
`a9701e3`) found real defects; all actionable code/doc/evidence findings were
fixed with regression tests across `a9701e3` and `7f7da54` (cross-process
single-writer locking remains the documented limitation):

- **Kernel PTY correctness/security:** exact `PtyWrite.needed` (2 for
  ONLCR newline) and `PTY_EOF_SLOT_NEEDED` sentinel + wake predicates eliminate
  retry spin on full output buffer/1024 queued VEOFs; `TIOCSCTTY` enforces
  session ownership with privileged `arg=1` steal cleanup; setsid/exit prune
  session/foreground links; last pty close clears stale `ctty` and `/dev/tty`
  returns `ENXIO`; scheduler advances virtual timers/deadlines before
  `PtyWait`; epoll ADD/MOD/DEL PTY target matching; canonical VEOF poll reports
  POLLIN not POLLHUP; host waiter detection follows epoll-watched ttys in
  `ppoll`; IUTF8 erase removes whole UTF-8 characters; CR flag ordering and
  actual VEOL delimiter storage/scanning; fstat/proc fd-link pty device/mode/
  inode consistency; snapshot validation adds bidirectional `/dev/pts` checks,
  live session/foreground-group/ctty-session invariants, slave-opened/raw-EOF
  invariants and blocked-write sentinel validation; `ttytimer.elf` regression
  proves timers fire while blocked on host tty.
- **Limits/MCP/TS:** `MAX_ENCODED_FILESYSTEM_BYTES` raised to 384 MiB (Rust +
  TS mirror) with near-limit 128 MiB roundtrip test; MCP session pending input
  capped at 1 MiB total, overlong canonical >64 KiB closes host input/clears
  queue with a recoverable typed error, output draining continues until
  idle/16 MiB cap (resumable `output_limit`), `args` max 256 enforced,
  save/terminal persistence failures keep sessions live, `sandbox_rm` removes
  store before dropping sessions; TS `LocalSandboxStore` guards detached
  `session.dinoesnap`; `ttyRead` clamps to 64 KiB and no-tty returns `ERR_TTY`;
  async TS network run returns `pty_wait` instead of spinning; SIMD rejects
  unallocated Q=0 INS encodings and table-driven tests cover all widening/
  permute paths; `finish_session` prepares temp image then removes session
  marker before commit rename (best-effort restore on rename failure).
- **Round 2 (`7f7da54`):** `setpgid` prunes emptied foreground groups and
  `ttypgid.elf` snapshots/restores; committed canonical lines store persistent
  length metadata (`input_line_lens`, snapshot **v17**) preventing retroactive
  VEOL splits; blocked-write wakeups re-evaluate changed `OPOST`/`ONLCR` and
  `cc[VEOF]` (sentinel carries blocked first byte); host-waiter epoll detection
  requires armed interests and excludes recorded EPOLLET edges; blocked-write
  snapshot validation accepts master only `needed=1`/valid VEOF sentinel and
  slave `1|2` with unit tests; MCP close-save/rm failure rollback tests added;
  MCP fuzz seed newline/ELF fixed; `fuzz/README.md` updated; `test_m4a2.py`
  fixture bytes fixed; TS `run()` JSDoc documents `pty_wait`.
- **Evidence/fuzz/docs:** raw runner parses real WASM ABI/import/export/function
  counts via `check-wasm-abi.py`, derives checks, removes fabricated `--tty`
  step/status/unsupported fields, expands host-path scans and test coverage;
  snapshot fuzz seeds regenerated v17, sandbox fuzz executes `ptytool.elf` with
  `ptmx`, new `fuzz/seeds/mcp/session_pty.jsonl` lifecycle seed (real newlines,
  current 7,552-byte fixture); docs updated to measured clean-tree `7f7da54`
  evidence (`bench/results/raw/m4a2_templates.json`).

## Verification and delivery ledger

**Commits/evidence:** implementation `1cc3261` (`feat: add M4a2 templates, PTY
sessions, TS/MCP transport and v0.19.0`); initial docs/evidence `9cab782`;
round-1 hardening `a9701e3` (`fix: harden M4a2 PTY sessions, limits and
evidence`); docs/evidence `281b728`; round-2 hardening `7f7da54` (`fix: close
round-two PTY, snapshot and test gaps`). Clean-tree raw evidence
`bench/results/raw/m4a2_templates.json` was regenerated on `7f7da54`
(`git_head 7f7da54f00a6312ffb6a6b99e8a03b44e3595eed`, `git_dirty:false`,
timestamp `2026-12-25T22:45:59Z`) and is committed with the docs update on top
of `7f7da54`. A final docs follow-up records CI links.

**Local gates on `7f7da54` (2026-12-26):**

- `cargo fmt --all --check` and fuzz workspace fmt clean;
  `scripts/check-unsafe-policy.sh` and `scripts/check-fuzz-sha2-soft.py` clean.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`, wasm32
  clippy `-D warnings`, and fuzz clippy `-D warnings` clean.
- `cargo test --workspace --locked`: **619 passed, 0 failed, 0 ignored, 78 test
  suites** (583 prior + 36 new M4a2 tests).
- `cargo +1.87.0 check --workspace --all-targets --locked`: clean (MSRV 1.87).
- `cargo deny --locked check -D warnings` root + fuzz: clean.
- Miri `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib`:
  **9/9 pass** in 79.57 s.
- `FUZZ_RUNS=16 ./fuzz/run.sh smoke`: **8/8 targets, 3,473 executed inputs**
  (v17 snapshot seeds, sandbox `ptytool.elf` arg `ptmx`, MCP session seed).
- `python3 scripts/check-wasm-abi.py` release WASM: **0 imports / 78 exports
  (75 functions)** (1,652,199 bytes, sha256
  `86dafa87b13e7605f94f81c6e3b44553a1ce20c7d11d3ff85a2ace2b01ff1977`, ABI 10).
- Release CLI `dinoe 0.19.0`: 6,569,824 bytes, sha256
  `8da60df735b0d43513d32133b0f067ad3ad14781a96c35712b87520074e38212`; smoke
  `hello from dinoe` and scripted Alpine BusyBox `sh -i` `--tty` check.
- Bun 1.3.14 SDK embed/typecheck: **106 tests / 5 files pass**.
- Python: `test_m4a2.py` + `test_gap_probes.py` + `test_m4a1_dx.py`:
  **40 tests pass**; `bench/aggregate.py` clean;
  `bench/results/raw/m4a2_templates.json` validates via
  `m4a2_harness.validate_payload`.
- Real template evidence (`7f7da54`): `python:3.11-alpine3.22` pinned Docker
  repo digest, rootfs tree `4f18b572…8f6b0` (4,074 entries, 58,319,759 bytes);
  pull 338.7225 ms; cached offline `python3 -S` 55,781,537 steps,
  `unsupportedSyscalls: []`, 5-run median 1282.3631 ms (min 1279.68/max
  1291.1269); local full `python3 -c 'import sys,json;...'` on the same release
  exits 0 in 409,816,291 steps (records unsupported `mremap(216)`); 50-line
  scripted PTY 3-run median 2.886 ms (867 bytes, exit 0); `dinoe shell` detach
  1,076,122-byte session, resume/exit removes session. Raw runner records real
  WASM counts, derived checks, no fabricated `--tty` fields and script/harness
  hashes (`27a2fc4d…` / `b23234a6…`).

**Fresh read-only reviews (two rounds):** round 1 over `1cc3261` and round 2
over `a9701e3` (two fresh reviewers each) reported blocker/high/medium/low
findings; all actionable findings were fixed with regression tests in `a9701e3`
and `7f7da54` (see Post-review hardening above and research §9). Remaining
accepted limitation: cross-process single-writer store concurrency is not locked
and is documented in spec §30/README/research §6 (store/cache callers must
serialize writes). No unresolved blocker/high/medium/low code findings remain
after round 2.

**Delivery:** implementation + docs `5cb7d4b` pushed to `main`; GitHub Actions
CI run `51859939979`
(https://github.com/mavec-ai/dinoe/actions/runs/51859939979) completed success
at `2026-12-25T22:54:55Z` on
`5cb7d4b2cfe8387685eee6fc11e6b5db46b351a2`: jobs `msrv`, `rust-and-sdk`
(unsafe policy, fmt, native+wasm clippy, 619 workspace tests, release WASM/ABI
0/78/75, release CLI smoke, Bun typecheck + 106 tests), `dependency-policy`,
`miri (ubuntu-latest)`, `miri (ubuntu-24.04-arm)` and `fuzz-smoke` all
succeeded. This docs follow-up records the review/CI closure; its docs-only CI
is verified green before final delivery, and the tree is clean with
`HEAD == origin/main`.
