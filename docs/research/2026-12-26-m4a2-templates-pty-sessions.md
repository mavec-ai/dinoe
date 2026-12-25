# M4a2 research record — offline pinned templates and deterministic PTY sessions

**Status:** implemented in 0.19.0; fresh read-only review and delivery evidence
are appended in the final section.
**Plan/ledger:** `docs/superpowers/plans/2026-12-26-m4a2-templates-pty-sessions.md`.
**Design spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §30.
**Basis:** M4a comparative gap study (`2026-12-25-m4a-comparative-gap-study.md`)
M4a2 slice (§5.2), post-M4a1 update (§9), and the local template probe in the
M4a2 plan.

## 1. Problems measured before M4a2

The M4a1 gap study and local probe identified two remaining agent blockers:

1. **No real prepared toolchains.** The base Alpine image contains only
   BusyBox (`apk`, `wget`), and Dinoe's old defaults rejected real OCI
   toolchain images: `python:3.11-alpine3.22` (arm64, pinned Docker repo digest
   `python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`)
   has 58,319,759 file bytes, 4,074 entries and a 5,846,480-byte largest file.
   Old `max_fs_bytes=16 MiB`, `max_file_bytes=8 MiB`, `max_files=4096` rejected
   it (`rootfs exceeds filesystem-size limit`; registry pull failed at
   `preloaded files exceed max_fs_bytes`). `jq:1.8.2` (9,547,754 bytes, 93
   files) already worked.
2. **No terminal session transport.** `ioctl` returned `ENOTTY` for every
   request, there was no `/dev/ptmx` or `/dev/pts`, no termios/line discipline,
   no host-attached session status, and no CLI/SDK/MCP way to stream terminal
   I/O or keep an interactive shell alive across invocations.

A third compatibility issue surfaced while proving the Python template: the
interpreter reaches AdvSIMD instructions missing from the interpreter subset
(see §3). Python still also records unsupported `mremap(216)` during startup
(the `sys.json` run below) but completes successfully without it.

## 2. Offline pinned templates (M4a2a)

### 2.1 Bounded template-capable defaults

`Limits::default()` and `MAX_ENCODED_FILESYSTEM_BYTES` are raised to a finite
template profile; no per-image limit schema or manifest format changed:

| Field | Old | New |
|---|---:|---:|
| `max_guest_pages` | 16,384 (64 MiB) | 32,768 (128 MiB) |
| `max_output_bytes` | 4 MiB | 4 MiB (unchanged) |
| `max_fs_bytes` | 16 MiB | 128 MiB |
| `max_file_bytes` | 8 MiB | 32 MiB |
| `max_files` | 4,096 | 16,384 |
| `max_ptys` (new) | — | 16 |
| `MAX_ENCODED_FILESYSTEM_BYTES` | 64 MiB | **384 MiB** |

All other engine bounds are unchanged. The encoded-image cap exceeds the
128 MiB filesystem data budget by enough metadata headroom for worst-case
directory/entry records, 4 KiB paths and 4 KiB symlink targets under the
16,384-entry cap, so every filesystem accepted by default limits can be
encoded and persisted (for example four 32 MiB files). Without that headroom
an image at `max_fs_bytes` would validate but fail `encode()`/`snap`/store
persistence. `DINOEFS` v3, sandbox manifest v2 and image manifest v1 remain
byte-compatible; old images decode under the new limits. `doctor --json`
reports all defaults including `maxPtys`; TS `DEFAULT_LIMITS` and control
`MAX_ENCODED_FILESYSTEM_BYTES` mirror the values. `sdk/typescript/test/control.test.ts`
covers the mirrored limits by persisting a 20 MiB inline file (above the old
16 MiB filesystem default) and rejecting `maxFileBytes + 1`.

Host-side template preparation uses the existing verified paths:

- `dinoe pull <ref> --rootfs DIR` (bounded host rootfs collection),
- `dinoe pull <ref> --oci DIR [--oci-ref REF]` (bounded local OCI layout),
- `dinoe pull <ref> --registry-allow ... [--registry-require-digest]` (pinned
  host-side registry pull with digest/layer verification).

Provenance and integrity are unchanged and host-path-free: source kind,
canonical reference (tag/version or digest pin), optional bounded operator
license, content-addressed `manifestDigest` (SHA-256 over the manifest) and
`rootfsDigest` (SHA-256 over canonical `DINOEFS` v3 blob bytes). No third-party
rootfs or binary is committed. The original M4a2 fixture is our own 7,552-byte
`ptytool.elf` compiled from `guest/programs/ptytool.c`; post-review hardening
adds deterministic `ttytimer.elf` (2,248 bytes), `ttyout.elf` (1,608 bytes)
and `ttypgid.elf` (1,800 bytes) regression fixtures compiled from our
`guest/programs/ttytimer.c`, `ttyout.c` and `ttypgid.c` (no third-party
binaries).

### 2.2 CPU compatibility fixes required by real Python

`crates/dinoe-cpu/src/simd.rs` previously lacked several base AdvSIMD
instructions emitted by the Python userland and had a permute-dispatch mask
that accidentally included the `Rm` register field (working only for the
historical test value `Rm == 2`). M4a2 adds deterministic implementations and
regression coverage in `crates/dinoe-cpu/tests/isa_contract.rs`:

- `SMLAL`/`UMLAL`/`SMULL`/`UMULL` widening multiply/accumulate (`opcode
  0x20`/`0x30`, low/high half),
- `SADDL`/`UADDL`/`SSUBL`/`USUBL` and `SADDW`/`UADDW`/`SSUBW`/`USUBW`,
- `TBL`/`TBX` byte table lookup with 1–4 consecutive tables,
- `INS` element-to-element (`MOV Vd.T[i], Vn.T[j]`) and scalar `DUP`
  (`MOV Sd/Dd/Hd/Bd, Vn.T[i]`); unallocated Q=0 `INS` element/general forms
  now trap as `IllegalInstruction` instead of executing,
- correct `UZP1/2`, `ZIP1/2`, `TRN1/2` dispatch that ignores `Q`, `size` and
  `Rm` (verified with table-driven tests across Q halves, sizes, all six
  permutes and multiple Rm values).

These are ordinary AArch64 ISA additions; they do not weaken memory safety,
determinism or snapshot/ABI contracts.

## 3. Deterministic PTY kernel subset (M4a2b)

`crates/dinoe-kernel/src/pty.rs` plus `crates/dinoe-abi/src/termios.rs` add a
bounded serializable PTY model:

- **Devices:** `/dev/ptmx` (5:2) and `/dev/pts` are seeded into new images;
  opening `/dev/ptmx` allocates the lowest free id `< max_ptys`, creates
  `/dev/pts/<id>` (char 136:`id`, mode 0620, owned by the opener's fsuid/fsgid),
  and unlocks only via `TIOCSPTLCK(0)`. `/dev/pts` mutations (create/unlink/
  link/rename/chmod/chown/utimens) are rejected (`EACCES`/`EXDEV`); the last
  close removes the node and clears any process `ctty` still naming it.
  `/dev/tty` opens the controlling slave or returns `ENXIO` when detached/missing.
- **Descriptor/ref model:** `FdEntry::Pty { id, side, access, nonblock }` with
  master/slave reference counts spanning fds, blocked waits, epoll interests
  and the implicit host attachment. `dup`/`fork`/`close`/`exec` maintain exact
  refs; `lseek` on a PTY returns `ESPIPE`; `fcntl` `O_NONBLOCK` works; `fstat`,
  `/proc/self/fd` link stat and proc fd-link access info agree on synthetic character
  devices: master 5:2 mode 0666 inode `0x900 + 2*id`, slave 136:`id` mode 0620
  inode `0x900 + 2*id + 1`. `epoll_ctl` ADD/MOD/DEL match PTY interests by
  `(id, side)`.
- **Termios/ioctls:** arm64 asm-generic 36-byte `termios` (N_TTY line 0 only)
  and 8-byte `winsize`; `TCGETS`, `TCSETS/W/F` (`TCSETSF` flushes input),
  `TIOCGWINSZ/SWINSZ` (changed winsize delivers `SIGWINCH`), `TIOCGPGRP/
  SPGRP` (same-session pgrp validation), `TIOCGSID`, `TIOCGPTN`, `TIOCSPTLCK`,
  `FIONREAD`. Non-tty and unknown requests remain `ENOTTY`. `TIOCSCTTY`
  requires a session leader and rejects a terminal owned by another session
  with `EPERM`; `arg == 1` from a privileged caller may steal it, clearing the
  old session/foreground group and old ctty holders. `TIOCNOTTY` detaches the
  caller or (session leader) the session; `setsid`, session-leader exit and
  last-session-member exit prune stale session/foreground-group/ctty links.
- **Line discipline:** canonical mode buffers lines with ordered input flags
  (`IGNCR` before `ICRNL`; `INLCR` applies only to original `\n`), echo
  (`ECHO/ECHOE/ECHOK/ECHONL/ECHOCTL`), `VERASE` (correct complete-character
  UTF-8 erase when `IUTF8`), `VKILL`, `VEOF` (partial line or one zero-length
  read), and `VEOL/VEOL2` (the actual delimiter byte is stored/returned and
  canonical reads scan all active delimiters). Raw mode delivers bytes
  immediately. `ISIG` `VINTR`/`VQUIT`/`VSUSP` deliver `SIGINT`/`SIGQUIT`/
  `SIGTSTP` to the foreground pgrp and flush input unless `NOFLSH`, echoing
  `^C`/`^\` to the master. Slave output applies `OPOST|ONLCR`. Input,
  canonical edit line and output buffers are each bounded to 64 KiB (echo
  truncates at the output cap; host writes report partial acceptance/backpressure);
  `PTY_EOF_PENDING_MAX=1024`.
- **Blocking/polling:** `BlockReason::PtyRead/PtyWrite` wake on peer
  write/close, signal delivery or host input close; `ppoll`/`epoll` report
  `POLLIN/POLLOUT/POLLHUP/POLLERR` (queued canonical VEOF reports `POLLIN`,
  not `POLLHUP`; hangup is peer closure). A blocked `PtyWrite` records the
  exact `needed` bytes from its first pending byte (a newline under
  `OPOST|ONLCR` needs 2; a canonical VEOF with all 1024 EOF slots full uses
  the `PTY_EOF_SLOT_NEEDED` sentinel), and its wake predicate checks that
  requirement, preventing retry spin. Host-attached waiters include direct
  `PtyRead`/`PtyWrite`, indefinite `ppoll` watching the tty or an epoll
  instance that watches it, and `epoll_pwait`; they return resumable
  `RunStatus::PtyWait`. Before returning `PtyWait`, the scheduler advances any
  pending virtual deadline/timer so timers still fire while a shell waits for
  host input (`ttytimer.elf` regression: a 1 s `ITIMER_REAL` SIGALRM
  interrupts a blocked host-tty read).
- **Snapshots:** kernel PTY state/`Process.ctty`/limits/block reasons bump the
  snapshot wire format **v15 → v16 → v17** (v16 added PTY state; v17 adds
  persistent canonical line-length metadata so later VEOL changes cannot
  retroactively split already-committed lines); `restore` rejects v16 and
  earlier.
  Validation checks bounded PTY buffers/termios/refcounts, `slave_refs > 0 =>
  slave_opened`, raw mode has no edit line/EOF markers, `ctty` matches a live
  pty whose session equals the process `sid`, pty session/foreground group
  reference live owners, only one host-attached terminal exists, blocked
  `PtyWrite.needed` and EOF-slot sentinel semantics, and exact bidirectional
  `/dev/pts/<id>` node correspondence (every live pty has its char node and no
  orphan/unexpected `/dev/pts` entries exist). `Sandbox::filesystem_image()`
  strips ephemeral devpts nodes so persisted store images never include live
  session devices.
- **Round-2 hardening invariants:** committed canonical lines carry persistent
  length metadata (`input_line_lens`); `setpgid`/`setsid` prune a foreground
  group that no longer has live members and snapshots with `fg_pgrp = None`
  validate/restore; blocked-write wakeups re-evaluate changed `termios`
  (`OPOST`/`ONLCR` and `cc[VEOF]`, with the sentinel encoding the blocked
  first byte); host-waiter epoll detection requires `armed` interests and
  excludes already-recorded `EPOLLET` edges; snapshot validation accepts only
  master `needed == 1`/valid VEOF sentinel or slave `needed == 1|2` and
  validates line-length metadata sums.

### 3.1 Host-attached session API (`dinoe-core`)

`SandboxBuilder::attach_tty(rows, cols)` creates PTY 0 with the host implicit
master, wires fd 0/1/2 to the slave, and sets the initial process controlling
terminal (`ctty=Some(0)`, `fg_pgrp=Some(1)`). `Sandbox` adds:

- `has_tty()`,
- `write_tty(bytes) -> Result<usize, Error>` (bounded prefix accepted; `0`
  means input buffer full),
- `close_tty_input()` (stdin EOF; delivers pending canonical line, idempotent),
- `read_tty_output(max)` / `drain_tty_output()` / `tty_output_pending()`,
- `resize_tty(rows, cols)` (raises `SIGWINCH` on change).

`RunStatus::PtyWait` (JSON `"pty_wait"`, WASM status 5, TS `"pty_wait"`, CLI
one-shot exit 127 when surfaced) is resumable. `snapshot`/`restore`/`fork`
preserve PTY state, buffers and pending input; host methods remain available
after restore/fork. `Error::Terminal` reports host-terminal misuse. The
scheduler advances pending virtual deadlines/timers before yielding
`PtyWait`, so background timers/sleeps do not starve behind an interactive
terminal wait.

## 4. CLI terminal driver and durable daemonless sessions

`crates/dinoe-cli/src/tty.rs` drives attached terminals without exposing host
fds to the engine:

- `dinoe run --tty` (cached image, rootfs or host ELF) and `dinoe exec --tty`
  attach a PTY. `--rows/--cols` default to the host window size on a TTY,
  otherwise 24×80; `--tty` rejects `--json`, `--max-output-bytes` and host
  network allowlist flags with typed invalid-input hints. Scripted stdin
  (`--stdin/--stdin-file` or a pipe) is staged one canonical line or one
  control byte per host turn so commands/signals observe guest output in
  order; interactive stdin uses `rustix` safe termios calls to enter raw mode
  with RAII restore, polls stdin in 50 ms slices and checks `tcgetwinsize` for
  resize. Guests receive only bytes; host descriptors stay in the CLI.
- `RunStatus::PtyWait` drives the host loop; on EOF `close_tty_input()` is
  sent; output is streamed/flushed immediately; total `--max-steps` is
  enforced (CLI default raised to **500,000,000** instructions; the embeddable
  engine/SDK default remains 10,000,000 and MCP caps calls at 10,000,000).
- `dinoe shell <NAME>` starts or resumes a persistent interactive session
  (`/bin/sh -i` by default, fixed guest `PATH` and `HOME=/tmp` defaults, explicit
  `--env`/`--program`/args for new sessions). Ctrl-] (`0x1d`) detaches: the
  complete sandbox snapshot is written atomically to
  `<store>/sandboxes/<name>/session.dinoesnap` (bounded
  `MAX_SESSION_SNAPSHOT_BYTES` = 384 MiB, regular-file/no-symlink checks on
  load, full `Sandbox::restore` validation + host-tty requirement). Resume
  continues the exact processes/fds/clock/RNG/PTY state. On guest exit the
  updated filesystem is validated/encoded, a synced temporary image is
  prepared, the detached session marker is removed, then the image rename is
  committed (a transient rename failure best-effort restores the session
  snapshot); a crash/failure therefore cannot leave a stale session snapshot
  that later overwrites newer filesystem state, though a crash between marker
  removal and commit may lose unsaved session changes. The guest exit code is
  returned; `step_limit` saves a resumable snapshot (exit 124); faults/deadlocks
  leave prior persisted state untouched. `exec`/`snap`/`fork` (current FS)
  reject a detached session (`ControlError::SessionActive`, typed `conflict`
  hint); `ls`/`rm` work; corrupt session snapshots are reported by
  `doctor --json` and block resume until removed with `rm`. CLI driver I/O
  errors on a named shell best-effort save the snapshot before returning. The
  store remains a single-writer contract per sandbox: overlapping `shell`,
  `exec`, `snap`/`fork` or control-plane writers across processes are not
  serialized and may race/lose updates (see §6).
- `dinoe doctor --json` now reports `pty` supported/guestPty/devPts/termios/
  persistentSessions true with the documented bounded-subset reason, adds
  `store.sessions`, and validates each detached session snapshot through
  `resume_session` (corrupt sessions add deterministic issues).

Local real-userland check (manual, not in raw JSON) with the pinned Alpine
3.22.8 BusyBox shell over a host PTY: prompt + `ESC[6n` cursor query answered
by the host terminal emulator, `echo hi`, `sleep 30` interrupted by Ctrl-C
returning to the prompt, `echo after`, and `exit`. Scripted Alpine BusyBox
`sh -i` with `--tty` also works (indefinite `ppoll` on the host tty is a host
waiter).

## 5. WASM ABI 10, TypeScript SDK and MCP sessions

- **WASM ABI 9 → 10** (still **0 imports**), exports **73 → 78** (75 C
  functions + memory + `__data_end`/`__heap_base`):
  `dinoe_sandbox_attach_tty`, `dinoe_sandbox_tty_write`,
  `dinoe_sandbox_tty_read`, `dinoe_sandbox_tty_close_input`,
  `dinoe_sandbox_tty_resize`. `dinoe_sandbox_run`/`run_steps` return status 5
  for `PtyWait`; terminal misuse (including `tty_read` without an attached tty)
  maps to `ERR_TTY = -6`, invalid tty args to `ERR_INVALID_ARGUMENT`, phase
  errors `ERR_WRONG_PHASE`, null read destination with non-zero cap
  `ERR_NULL_POINTER`. `scripts/check-wasm-abi.py` exposes `inspect()` and
  enforces the exact export set/kind counts and 0 imports.
- **TypeScript SDK**: `SandboxBuilder.attachTty(rows?, cols?)` (default
  24×80, integer 0..=65535 validation); `Sandbox.ttyWrite`, `ttyRead(maxBytes?)`,
  `ttyCloseInput`, `ttyResize(rows, cols)`; `RunStatus` adds `"pty_wait"`;
  `DEFAULT_LIMITS` mirrors new limits and control `MAX_ENCODED_FILESYSTEM_BYTES`
  mirrors 384 MiB. `ttyRead` clamps its allocation/request to 64 KiB per call
  (so `ttyRead(0xffffffff)` cannot allocate gigabytes) and throws when no tty
  is attached; async `sandbox.run({networkTransport?})` returns `"pty_wait"`
  with cumulative steps instead of spinning. `LocalSandboxStore` checks for
  `session.dinoesnap` before `exec`/`snap`/current-FS `fork` and throws a
  detached-session conflict while snapshot-based fork stays allowed. One-shot
  `Sandbox.run(opts)` does not expose `attachTty`; use the builder for PTY
  sessions. Bun contract tests script a host PTY session over the real
  embedded WASM engine (prompt, echo, output, resize/SIGWINCH, Ctrl-C/SIGINT,
  exit, no-tty errors, huge `ttyRead`, async pty_wait), plus control tests for
  template limits and the session guard.
- **MCP** adds four tools (total **10**): `sandbox_session_start`,
  `sandbox_session_send`, `sandbox_session_resize`, `sandbox_session_close`.
  Sessions are bounded in-memory (`MAX_TOOL_SESSIONS=4`) PTY sandboxes tied to
  a named sandbox; `args` is capped at 256 entries; input/output are base64
  JSON fields (UTF-8 or base64 input, max 1 MiB decoded per send **and**
  `MAX_SESSION_PENDING_INPUT_BYTES=1 MiB` total queued input; output max
  16 MiB per call; `steps`/`maxSteps` max 10M). Output is pull-polled per call
  (`status` may be `pty_wait`, `step_limit` or `output_limit` to resume;
  `pendingInputBytes`, `outputTruncated`, `fault`, `exitCode` reported);
  `run_session` keeps draining while host output unblocks progress and stops
  at 16 MiB, making `output_limit` resumable. Input is staged one line or
  control byte per guest wait so multi-line/control sequences preserve order;
  a canonical line exceeding the 64 KiB kernel buffer closes host input,
  clears the pending queue and returns a model-facing error so the session
  never wedges and remains usable for output/close. Guest
  exit/fault/deadlock commits the filesystem and retires the session;
  `close {save:true}` persists the current guest filesystem (live processes
  discarded), `close` without save discards. Save/terminal persistence errors
  keep the session live in memory for retry; `sandbox_rm` removes the store
  sandbox before dropping live sessions. Live sessions block conflicting
  `sandbox_exec`/`snap`/`fork` and duplicate session starts. MCP remains
  default-deny network-free and never accepts host paths. MCP sessions are
  non-durable across server process restarts (CLI `dinoe shell` is the durable
  detach/attach path).

## 6. Threat model, determinism and limits

- **New host boundary:** CLI/session host I/O is limited to bytes on
  stdin/stdout (plus host window-size queries); the engine still performs no
  host syscall and receives no host fd/path/network. Host-provided terminal
  input is external nondeterministic input like stdin/network completions;
  snapshots capture all kernel/PTY state exactly, and recorded input sequences
  replay deterministically. Terminal timing (`VTIME`/baud/flow control) is not
  modeled; an indefinite host-attached wait is a resumable `PtyWait`, not wall
  time.
- **Template bounds:** all sizes remain finite and validated (`max_fs_bytes`
  128 MiB, `max_file_bytes` 32 MiB, `max_files` 16384, encoded 384 MiB with
  metadata headroom, 65,536 structural entries, OCI layer/blob/JSON bounds
  unchanged). The template adds no guest network path; host-side pulls remain
  explicit allowlisted host actions.
- **PTY limits/subset:** at most 16 PTY pairs; 64 KiB input/edit/output buffers;
  1024 queued EOF markers; `/dev/pts` synthetic nodes cannot be created,
  renamed, linked or metadata-mutated by guests. Not modeled: job-control
  stopped/continued process state, `TIOCPKT` packet mode, `TIOCSTI`,
  `TIOCLINUX`, `TCXONC`/`TCFLSH` beyond input flush, non-N_TTY line
  disciplines, baud/flow-control semantics, `VMIN/VTIME` read timing,
  terminal resize ioctls beyond rows/cols, or SIGHUP-on-hangup; `TIOCNOTTY`
  detaches ctty/session without SIGHUP. `/dev/tty` and `/dev/ptmx`/`/dev/pts`
  behave as documented synthetic devices; old cached images lacking the
  default `/dev/ptmx` node still work for host-attached `--tty` (kernel
  ensures `/dev/pts`) but nested guest PTY allocation requires repulling or an
  image with the new default device node.
- **Session persistence:** `session.dinoesnap` is trusted local state with
  FNV-1a-64 corruption checks (not authentication), bounded at 384 MiB.
  Finalization removes the detached marker before committing the synced image
  rename (with best-effort snapshot restore on rename failure) so no stale
  snapshot can overwrite newer filesystem state. The store remains
  **single-writer per sandbox**: there is no cross-process lock or ownership
  claim, so concurrent writers (overlapping CLI `shell`/`exec`/`snap`/`fork`,
  MCP sessions across server processes, or TS control operations on the same
  store) are outside the contract and can race/overwrite updates; callers must
  serialize store access externally. Detached sessions are intentionally full
  live-machine snapshots and can be large; `filesystem_image()`/exit strips
  ephemeral devpts nodes.
- **MCP resource caps:** bounded sessions/args (256)/input (1 MiB per send and
  queued)/output (16 MiB per call)/steps; no host paths or network; session
  payloads never include absolute store paths.

## 7. Measured evidence

Raw clean-tree evidence: `bench/results/raw/m4a2_templates.json`
(`git_head 7f7da54f00a6312ffb6a6b99e8a03b44e3595eed`, `git_dirty:false`,
timestamp `2026-12-25T22:45:59Z`). The raw JSON records template pull/cache
verification, the 5-run cached `-S` Python benchmark, the scripted PTY session,
the durable shell detach/resume, `doctor --json`, measured metadata
(CLI/WASM/fixture/script/harness SHA-256 and bytes, WASM ABI/import/export/
function counts inspected from the binary) and derived `checks` (no
fabricated `--tty` steps/status/unsupported fields). Checks explicitly
labelled local below were run on the same 0.19.0 release build but are not
stored in that raw JSON:

- Pinned template (`python:3.11-alpine3.22`,
  `python@sha256:a4fc589b…275a489`, rootfs tree sha256
  `4f18b572ab6ac49d95742bd7a7718527bdda60106b14dd599b12491c8718f6b0`,
  4,074 entries, 58,319,759 bytes):
  - host-side `dinoe pull py:3.11 --rootfs …`: **338.7225 ms**,
    cached manifest `sha256:719a9c02c7cfad84cbf286407b205643bb565ec1e4dd32d2bcd5fd85bfb35747`,
    rootfs blob `sha256:17fe6c00c742eae59ee4b4352ba464ea59be6365d7ad37d547ab01d5358e37d9`
    (58,782,471 bytes; SHA-256 of manifest/blob files verified).
  - cached offline `dinoe run --json py:3.11 -- python3 -S -c 'import sys; print("py-ok", sys.version_info[:2])'`:
    **55,781,537 steps**, stdout `py-ok (3, 11)\n`, `unsupportedSyscalls: []`,
    5-run median **1282.3631 ms** (min 1279.68, max 1291.1269; durations
    `1283.9464, 1282.3631, 1291.1269, 1293.2694, 1279.68`).
  - local check on this release build (not in raw JSON): full default
    `python3 -c 'import sys,json; print("py-ok", sys.version_info[:2], json.dumps({"a":1}))'`
    with default CLI 500M budget exited 0 in **409,816,291 steps** (~7.9 s
    local), stdout `py-ok (3, 11) {"a": 1}\n`, recording `mremap(216)` as
    unsupported and still succeeding.
  - `doctor --json` healthy: version 0.19.0, `wasmAbi:10`, `snapshotVersion:17`,
    `syscalls:131`, `pty.supported:true`, `limits.maxPtys:16`, images 1,
    sessions 0.
- Host-attached PTY scripted 50-line session (`dinoe run --tty --stdin …`):
  all 50 `line:xN` outputs, echo/prompt present, 867 bytes, 3-run median
  **2.886 ms** (min 2.838, max 4.2988; durations
  `4.2988, 2.886, 2.838`), exit 0.
- CLI durable session: `dinoe shell box` scripted detach wrote
  `session.dinoesnap` **1,076,122 bytes**; resume produced `line:again` and
  exited 0, removing the snapshot.
- Binary metadata in raw JSON: CLI `dinoe 0.19.0` **6,569,824 bytes** sha256
  `8da60df735b0d43513d32133b0f067ad3ad14781a96c35712b87520074e38212`; WASM
  **1,652,199 bytes** sha256
  `86dafa87b13e7605f94f81c6e3b44553a1ce20c7d11d3ff85a2ace2b01ff1977` (ABI 10,
  0 imports, 78 exports = 75 functions + memory + 2 globals); `ptytool.elf`
  7,552 bytes sha256 `9f7ef711…8562a48`; runner
  `27a2fc4dd0bdd3821d22dd7db74e194d2d44be026067b8d301cbe1aece97cd8f`
  (19,066 bytes); harness
  `b23234a6ed6b2d16dffc7a8eab2613296f7ae19bc8bd7f9aac7b68d706b0ea25`
  (9,382 bytes).
- Local scripted Alpine BusyBox 3.22.8 `sh -i` with `--tty --rootfs` also
  works on the 0.19.0 release CLI (interactive prompt/echo/exit); earlier
  manual host-PTY job-control check (`ESC[6n`, Ctrl-C interrupting `sleep 30`,
  `echo after`, `exit`) was verified on the M4a2 release (kernel PTY fixes are
  covered by the new blocking/wakeup regression contracts).
- Earlier local probe (not in raw): `jq:1.8.2` template ran `{"a":[1,2,3]}`
  through stdin to `[2,3,4]` with no unsupported syscalls.

## 8. Verification ledger (local, 0.19.0)

- `cargo fmt --all --check` and fuzz-workspace fmt clean;
  `scripts/check-unsafe-policy.sh` clean; `scripts/check-fuzz-sha2-soft.py`
  clean.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`,
  and fuzz workspace clippy `-D warnings` clean.
- `cargo test --workspace --locked` (on `7f7da54`): **619 tests pass / 78
  test suites**, 0 failed, 0 ignored (583 prior + 36 new M4a2 tests across CPU
  SIMD, PTY kernel/VFS/poll/blocking/ctty/validation contracts, core
  host-session API/timer deadline, CLI `--tty`/`shell`/session recovery,
  template limits/encoded headroom, WASM ABI 10 and MCP session/input/output/
  bounds tests; TS tests run under Bun).
- `cargo +1.87.0 check --workspace --all-targets --locked` clean (MSRV 1.87).
- `cargo deny --locked check -D warnings` and fuzz `cargo-deny` clean
  (rustix 1.1.7/bitflags 2.13.2/errno 0.3.15/linux-raw-sys 0.12.1 admissible;
  no new duplicate versions).
- Miri `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib`:
  **9/9 pass** in 79.57 s (new TTY ABI roundtrip included).
- cargo-fuzz smoke (`FUZZ_RUNS=16 ./fuzz/run.sh smoke`): **8/8 targets**,
  **3,473 executed inputs** (v17 snapshot seeds, `ptytool.elf` executed by the
  sandbox target with arg `ptmx` through `/dev/ptmx`/devpts/termios, plus
  `fuzz/seeds/mcp/session_pty.jsonl` covering a full session lifecycle).
- Release WASM: **1,652,199 bytes**, sha256
  `86dafa87b13e7605f94f81c6e3b44553a1ce20c7d11d3ff85a2ace2b01ff1977`, **0
  imports / 78 exports** (75 functions + memory + 2 globals; ABI 10;
  `scripts/check-wasm-abi.py` pass).
- Release CLI `dinoe 0.19.0`: **6,569,824 bytes**, sha256
  `8da60df735b0d43513d32133b0f067ad3ad14781a96c35712b87520074e38212`; smoke
  `hello from dinoe`.
- Bun 1.3.14: SDK WASM embed (`--skip-cargo` of the release hash), `bun run
  typecheck` clean, **106 tests / 5 files pass** (new PTY no-tty/clamp/async
  pty_wait tests, control template-limit and detached-session guard tests).
- Python: `bench/test_m4a2.py` + `test_gap_probes.py` + `test_m4a1_dx.py` ->
  **40 tests pass**; `bench/aggregate.py` validates existing canonical/agent
  raw; `bench/results/raw/m4a2_templates.json` validates via
  `m4a2_harness.validate_payload`.
- Review-fix delta (`7f7da54`, 2026-12-26) verified above and reran all gates;
  raw evidence regenerated on the clean `7f7da54` tree.

## 9. Fresh review and delivery

- **Round 1 (two fresh read-only reviewers over `1cc3261`):** reported one
  blocker (ONLCR newline spin), two highs (1024-VEOF slot spin; async TS
  `pty_wait` infinite loop), several mediums (MCP unbounded pending input/
  canonical wedge, encoded-cap zero headroom, `TIOCSCTTY` session ownership,
  timer starvation behind host-tty wait, epoll PTY DEL/MOD, TS session guard,
  IUTF8 erase, pty removal dangling ctty, stale v15 fuzz seeds, raw evidence
  hardcoding, failure ordering) and lows. All code/evidence findings fixed in
  `a9701e3` with regression tests (see §3/§5 and plan hardening details).
- **Round 2 (two fresh read-only reviewers over `a9701e3`):** verified the
  fixes and found one medium regression (`setpgid` could empty the foreground
  group without pruning `fg_pgrp`, producing a snapshot that failed restore)
  plus lows: blocked-write wake predicates froze termios assumptions, epoll
  host-waiter detection ignored `armed`/EPOLLET state, committed canonical
  lines rescanned mutable `VEOL`, master blocked-write validation was too
  loose, MCP save/rm failure-path and validation branch test gaps, MCP fuzz
  seed double-escaped newlines/stale ELF, stale `fuzz/README.md` numbers, a
  wrong `test_m4a2.py` fixture byte count and a stale TS `run()` JSDoc. All
  were fixed in `7f7da54` with regression tests (`ttypgid.elf`, termios-change
  wake, disarmed-epoll waiter, VEOL boundary preservation, strict blocked-write
  validation, MCP close/rm rollback, corrected fuzz seed/docs); snapshot bumped
  to **v17** for persistent canonical line length metadata and all gates/raw
  evidence were regenerated cleanly on `7f7da54`.
- **Accepted documented limitation:** the host store remains single-writer per
  sandbox without a cross-process lock/ownership claim; concurrent writers can
  race/lose updates and must be serialized externally (explicit in §6,
  spec §30.5 and README).
- **Delivery:** `5cb7d4b` pushed to `main`; GitHub Actions CI run
  `51859939979`
  (https://github.com/mavec-ai/dinoe/actions/runs/51859939979) completed
  success at `2026-12-25T22:54:55Z` on
  `5cb7d4b2cfe8387685eee6fc11e6b5db46b351a2`: jobs `msrv`, `rust-and-sdk`
  (unsafe policy, fmt, native+wasm clippy, 619 workspace tests, release
  WASM/ABI 0/78/75, release CLI smoke, Bun typecheck + 106 tests),
  `dependency-policy`, `miri (ubuntu-latest)`, `miri (ubuntu-24.04-arm)` and
  `fuzz-smoke` all succeeded. This docs follow-up records the run; its
  docs-only CI is verified green before final delivery.
