# Dinoe agent quickstart

Dinoe runs commands from a locally cached Linux/arm64 filesystem image with a
deterministic user-space kernel and no daemon. This guide covers the M4b1
workflow (0.21.0): cache a pinned image or prepared template, copy it into
named sandboxes from every surface (CLI `create --image`, MCP `image_ls`/
`sandbox_create({image})`, TS `LocalImageCache`/`LocalSandboxStore.create({image})`),
run commands or a host-attached terminal, keep a durable interactive shell,
export/import/restore/fork portable live `.dinoesnap` artifacts, inspect
diagnostics, and handle errors without exposing host files or relaxed network
defaults. M4b1 is delivered (0.21.0): implementation, docs/version bump, full
local gate matrix and clean-tree measured evidence
(`bench/results/raw/m4b1_template_access.json`, raw `git_head 55f221c`,
evidence commit `54e4a24`, `2026-12-26T12:42:26Z`, `git_dirty:false`, all 10
checks true; CLI/MCP/TS cached Python `py-ok (3, 11)` in 55,776,036 steps under
the 500M template budget) are recorded; measured docs `8041c4a`, review docs
`2439b45`/`da6e23f`. Branch `m4b1-template-access` (tip `da6e23f`) merged to
`main` as merge commit `f7924451a6e39835e7e3b859aeee2d229b5c69db`; reviews
closed (fresh read-only reviews A/B, final whole-branch review Ready to merge,
scoped re-review PASS); GitHub Actions delivery run `51954091632` succeeded on
`f792445`; docs-only follow-up CI verified green before final delivery.
Historical measured M4a3 evidence remains at
`bench/results/raw/m4a3_live_snapshot.json` (raw `git_head 1a17531`,
evidence commit `d882029`, `2026-12-26T03:45:21Z`); M4a3 reviews were closed
(fresh A/B, final whole-branch, scoped re-review PASS on `a1ae6ce..9652421`);
branch `m4a3-live-snapshot-artifact` (tip `0884cfe`) merged to `main` as
`dd26410` and GitHub Actions delivery run `51933113775` succeeded across
`msrv`, `rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and
`fuzz-smoke`. Prior measured M4a2 evidence remains linked below.

## 1. Build and check capabilities

```sh
cargo build --release -p dinoe-cli
./target/release/dinoe --version
./target/release/dinoe doctor --json
```

`doctor` is read-only. Its JSON reports `version` (0.21.0), `wasmAbi` (11),
`snapshotVersion` (17), `syscalls` (131), default `limits` (template profile:
128 MiB guest pages/filesystem, 32 MiB max file, 16,384 files, maxPtys 16),
default-deny `network` policy, `pty` capability (`supported/guestPty/devPts/
termios/persistentSessions: true` with bounded-subset reason), store counts
including `store.sessions`, image cache health, whether each detached session
snapshot restores, and any `issues`. Exit code is 0 when healthy and 1 when
issues are reported.

Pick an explicit store directory for repeatable local work:

```sh
export DINOE_STORE="$PWD/.dinoe"
```

## 2. Cache an image locally

Offline from a host rootfs directory (AArch64 Linux files; bounded collection):

```sh
./target/release/dinoe pull alpine:3.22.8 --rootfs /path/to/alpine-rootfs
```

Offline from a local OCI image layout (`linux/arm64`):

```sh
./target/release/dinoe pull demo:1 \
  --oci /path/to/oci-layout --oci-ref demo --license MIT
```

From an OCI registry (pull-only, explicit host allowlist; default deny):

```sh
./target/release/dinoe pull alpine:3.22.8 \
  --registry-allow registry-1.docker.io \
  --registry-allow auth.docker.io \
  --registry-allow production.cloudfront.docker.com
```

Pin a registry image with `--registry-require-digest` and an `@sha256:...`
reference. Local `--rootfs`/`--oci` imports require a tag reference; they reject
digest-pinned cache references. `--license` is operator-supplied metadata stored
verbatim, not verified license detection. References are canonicalized
(`alpine` becomes `docker.io/library/alpine:latest`), and provenance never
records host paths.

Inspect or remove cached references:

```sh
./target/release/dinoe image ls
./target/release/dinoe image ls --json
./target/release/dinoe image rm alpine:3.22.8
```

The cache lives under `<store>/images/` as `refs.json` plus content-addressed
`manifests/sha256/<hex>.json` and `blobs/sha256/<hex>` files. Reads verify
SHA-256 digests, reject symlinks/non-regular files and unknown fields, and bound
all sizes. Digest-pinned references cannot be remapped to different content.
Only host-side `dinoe pull` writes the cache (`image rm` removes refs and
best-effort prunes); CLI `create --image`, MCP `image_ls`/
`sandbox_create({image})` and TS `LocalImageCache`/`LocalSandboxStore.create({image})`
are read-only and never pull or use the network.

## 3. Run a command from the cache

```sh
./target/release/dinoe run alpine:3.22.8 -- sh -c 'echo ok'
# ok

./target/release/dinoe run --json alpine:3.22.8 -- sh -c 'echo ok'
```

- With no command after `--`, Dinoe runs `/bin/sh`.
- CLI runs default `--max-steps` to 500,000,000 (the embeddable engine/SDK
  default remains 10,000,000).
- Bare commands such as `sh` or `echo` resolve inside the cached image using a
  fixed guest `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`)
  or an explicit `--env PATH=...`. The host `PATH` is never consulted.
- `--env`, `--file`, `--device`, `--stdin`/`--stdin-file`, identity flags,
  `--seed`, `--max-steps`, `--max-output-bytes`, network allowlist flags and
  `--json` apply to cached-image runs just like host-ELF runs.
- Cached-image runs are ephemeral and never mutate the image cache. Named
  sandboxes still use `create`/`exec`/`snap`/`fork`/`ls`/`rm`.
- The existing host modes remain unchanged: `dinoe run <host-ELF>` and
  `dinoe run --rootfs <DIR> <PROGRAM>`.
- Offline pinned templates (for example `python:3.11-alpine3.22` imported from
  a host rootfs) are ordinary immutable cached images once pulled; run them
  with no network flags:
  `./target/release/dinoe run --json py:3.11 -- python3 -S -c 'import sys; print(sys.version_info[:2])'`.

JSON run reports use `status` values `exited`, `step_limit`, `deadlock`,
`network_wait`, `pty_wait` or `fault`; `stdout`/`stderr` are base64. Step-limit
and `pty_wait` reports include an actionable `hint`.

## 3a. Cached templates in named sandboxes (M4b1)

CLI (cache read-only; `--image` conflicts with `--rootfs`/`--oci`/`--oci-image`/
registry flags):

```sh
./target/release/dinoe --store ./.dinoe create pybox --image py:3.11 \
  --dir /opt/work --file /etc/msg=./msg.txt --symlink /opt/link=/etc/msg
./target/release/dinoe --store ./.dinoe exec pybox \
  /usr/local/bin/python3 -- -S -c 'import sys; print("py-ok", sys.version_info[:2])'
```

- With no overlays the new sandbox's `fs.dinoefs` equals the cached canonical
  `DINOEFS` v3 blob bytes; overlays (`--file`/`--dir`/`--device`/`--symlink`)
  apply in the established order. Missing/invalid/corrupt cache states are
  typed errors (`not_found`/`invalid_input`/`corrupt_store`) and create no
  sandbox; cache files are never modified.
- MCP exposes read-only `image_ls` (17 tools total) returning sorted
  `{"images":[...]}` and `sandbox_create` accepts optional `"image"` (cached
  reference from `image_ls`, no host paths/network/pull) plus inline
  `files`/`dirs`/`symlinks`. MCP cache metadata/errors omit store paths;
  missing images hint at `image_ls` or host-side `dinoe pull`.
- TypeScript (`@mavec/dinoe/control`): `new LocalImageCache(storeDir)` exposes
  read-only `list()`, `info(reference)`, `get(reference)` (`get` returns
  `{ info, image: FilesystemImage }`; callers must `image.close()`).
  `LocalSandboxStore.create(name, { image: "py:3.11", dirs, files, devices,
  symlinks })` applies the same overlays over the cached base; `image`
  conflicts with `rootfs`/`ociLayout`/`ociRef`/`ociImage`/`registryPolicy`.
  TS cache metadata omits store paths; TS errors follow existing local-store
  conventions (can include resolved cache/store paths).
- Shared template budget: CLI default `--max-steps`, MCP `MAX_TOOL_STEPS`
  (`sandbox_exec`/session default/limit and schema max) and TypeScript
  `TEMPLATE_DEFAULT_MAX_STEPS` (`LocalSandboxStore.exec` default) are all
  **500,000,000** steps, above the historical M4a2-measured Python template
  startup (55,781,537 steps); core
  `Sandbox`/`DEFAULT_MAX_STEPS` remain **10,000,000**. Explicit smaller budgets
  still stop deterministically. MCP output/session/transfer bounds and
  `MAX_TOOL_SESSIONS = 4` are unchanged.

## 3b. Terminal sessions

Host-attached PTY sessions (`--tty`) stream terminal bytes; they never expose
host descriptors to the guest. `--tty` cannot be combined with `--json`,
`--max-output-bytes` or host network allowlist flags.

```sh
# Scripted or interactive terminal run (PTY on fds 0/1/2)
printf 'hello\nexit\n' | ./target/release/dinoe run --tty guest/fixtures/ptytool.elf -- host
./target/release/dinoe run --tty --rows 40 --cols 100 alpine:3.22.8

# Fresh named sandbox with a durable interactive shell
./target/release/dinoe create box --rootfs /path/to/alpine-rootfs
./target/release/dinoe shell box          # Ctrl-] detaches; rerun to resume
```

- Non-TTY stdin (pipe or `--stdin`/`--stdin-file`) is staged one canonical line
  or one control byte per host turn; interactive stdin uses raw mode with RAII
  restore, polls for input, detects window-size changes and flushes output
  immediately. EOF closes guest terminal input.
- Ctrl-] (`0x1d`) detaches only in `dinoe shell`: it atomically writes the
  complete live snapshot to `<store>/sandboxes/<name>/session.dinoesnap` as a
  format v1 artifact (raw snapshot v17 payload `<=384 MiB`; wrapped artifact max
  `MAX_ARTIFACT_BYTES = 384 MiB + 24 + 64 KiB + 32`). Rerun `dinoe shell <name>`
  to resume exact processes, fds,
  clock, RNG and PTY state; new-session options are rejected while resuming.
  Guest exit validates/encodes `fs.dinoefs`, prepares a synced temp image,
  removes the session marker before committing the image rename (best-effort
  snapshot restore on rename failure) and returns the guest exit code. Step
  limit (124) saves a resumable snapshot; faults/deadlocks leave prior persisted
  state. Pending virtual timers/deadlines advance before a `pty_wait`, so
  background timers still fire while a shell waits for host input.
  `session.dinoesnap` is a portable `.dinoesnap` **format v1** artifact (wrapped
  core snapshot v17; raw payload max 384 MiB). Legacy raw v17 session files
  still load for resume/doctor/export/fork and are rewritten as v1 only on the
  next session save (`save_session`); `snapshot export` returns a v1 wrapper
  without modifying the stored file, and `snapshot import` accepts only v1
  artifacts. Artifacts are **unauthenticated trusted-local
  blobs** (canonical manifest + SHA-256 trailer + core validation detect
  corruption/malformed/live-network state, not origin); never restore untrusted
  files.
- Canonical scripted input lines are bounded to 64 KiB: interactive/scripted
  drivers close terminal input on overflow rather than spinning. MCP sessions
  cap args at 256, queued input at 1 MiB, and close host input + clear the
  queue with a typed error for a >64 KiB canonical line while keeping the
  session usable for output/close. `.dinoesnap`/session snapshot writes are
  unauthenticated trusted-local artifacts (format v1; max 384 MiB raw payload);
  store access is **single-writer per sandbox** with
  no cross-process lock, so serialize concurrent `shell`/`exec`/`snap`/`fork`
  or control-plane writers externally.
- While a detached session exists, `exec`, `snap` and `fork` from the current
  filesystem reject with a typed `conflict` hint; use `dinoe rm` to discard the
  session or resume with `dinoe shell`.
- MCP clients can use in-memory pull-polled `sandbox_session_start/send/resize/
  close` tools for interactive sessions over stdio (bounded 4 sessions, 256
  args, 1 MiB input/send and queued input, 16 MiB output/call, 500M template
  steps/call; non-durable across server restarts). The 17-tool MCP surface also
  includes read-only `image_ls`/cached `sandbox_create {image}` and six
  chunked snapshot tools (`sandbox_session_snapshot_start`,
  `sandbox_snapshot_export_read`,
  `sandbox_snapshot_import_start`/`write`/`finish`,
  `sandbox_snapshot_transfer_abort`): canonical base64 raw chunks up to 512 KiB,
  at most 4 active transfers, reserved bytes capped at `MAX_ARTIFACT_BYTES`,
  restored sessions ephemeral/unbound (`sandbox:null`, `save:true` rejected) and
  require tty-attached artifacts (non-tty import finish rejected and consumes the
  transfer; use `dinoe snapshot restore` for non-tty snapshots), export blocked
  while queued input is pending, invalid imports consume the transfer; the 32 MiB
  JSON-RPC line bound is unchanged. The TS SDK exposes
  `attachTty` and `ttyWrite/ttyRead/ttyCloseInput/ttyResize` (`ttyRead` drains at
  most 64 KiB per call and all tty methods throw without a tty; async network
  runs return `"pty_wait"`; `LocalSandboxStore` also rejects
  `exec`/`snap`/current-FS `fork` while a detached `session.dinoesnap` exists and
  interoperates with CLI format v1 artifacts/legacy raw v17; one-shot
  `Sandbox.run` does not expose `attachTty` or snapshot).

## 3c. Portable live `.dinoesnap` artifacts (M4a3)

`.dinoesnap` is a versioned **live-machine** artifact (format 1, core snapshot
v17 unchanged), distinct from filesystem `dinoe snap`/`fork` images.

```sh
# Export a named sandbox's detached live session (create one with shell + Ctrl-])
./target/release/dinoe --store ./.dinoe snapshot export mybox mybox.dinoesnap --json
./target/release/dinoe snapshot inspect mybox.dinoesnap --json
printf 'again\nexit\n' | ./target/release/dinoe snapshot restore mybox.dinoesnap
./target/release/dinoe --store ./.dinoe snapshot import mybox.dinoesnap mycopy
./target/release/dinoe --store ./.dinoe snapshot fork mybox mybranch
printf 'third\nexit\n' | ./target/release/dinoe --store ./.dinoe shell mycopy
```

- `snapshot export NAME FILE [--force] [--json]` atomically writes the artifact
  (`--force` required to replace); missing detached session is `not_found` with a
  `dinoe shell NAME` hint. `inspect` validates envelope + full restore and prints
  `authenticated:false` / the trusted-local notice without writing state.
- `snapshot import FILE NAME` needs a tty-attached artifact and transactionally
  creates a named sandbox with the exact artifact as its paused session (resume
  with `shell`); `snapshot fork SOURCE NAME` clones a detached live session
  transactionally leaving the source paused/untouched. Non-tty artifacts are
  rejected for durable import/fork (use ephemeral `restore`).
- `snapshot restore FILE [--max-steps N] [--json]` never mutates the store. Tty
  artifacts are driven through the host terminal driver (`--json` rejected);
  non-tty artifacts print the normal `run`/`exec` result (`--json` supported),
  default budget = restored `step_limit`. Exit codes follow run/exec (guest
  status, 124 step limit, 1 typed error, e.g. `invalid_snapshot`).
- **Trusted-local warning:** `.dinoesnap` files are unauthenticated. SHA-256
  detects corruption and core validation rejects malformed/noncanonical/
  truncated/trailing/oversize/foreign/live-network state, but neither
  authenticates origin; there is no HMAC/signature/key management. Do not
  restore artifacts you did not create locally.
- TypeScript: `const artifact = sandbox.snapshot(); const restored = await
  Sandbox.restore(artifact);` (WASM ABI 11, 0 imports, 82 exports = 79 functions
  + memory + 2 globals; `SNAPSHOT_ARTIFACT_FORMAT = 1`,
  `SNAPSHOT_VERSION = 17`). Restored sandboxes support run/runSteps/fork/tty/
  filesystemImage/network where state permits; invalid/oversize/live-network
  states throw `DinoeError`. `snapshot`/`restore`/`fork` reject live
  host-mediated network state.

## 4. Handle errors

With `--json`, runtime host/configuration failures emit exactly one object on
stdout, nothing on stderr, and exit code 1:

```json
{"status":"error","error":{"kind":"not_found","message":"image \"docker.io/library/alpine:latest\" not found in cache","hint":"pull the image with `dinoe pull docker.io/library/alpine:latest --rootfs <DIR>` or `--oci <DIR>` (or an allowlisted registry), or list cached images with `dinoe image ls`"}}
```

Stable error kinds: `invalid_input`, `not_found`, `conflict`, `corrupt_store`,
`limit_exceeded`, `io`, `policy`, `invalid_image`, `invalid_snapshot`,
`execution`, `internal`.
Human mode writes `dinoe: <message>` followed by `dinoe: hint: <hint>` when a
hint is available. Clap usage errors remain plain text with exit code 2. Guest
outcomes keep their shell-style exit codes (`124` step limit, `125` deadlock,
`126` network wait, `127` PTY wait without a driver, `128+signal` fault).

## 5. Limits, network and security

- Default limits (template profile): 128 MiB guest pages, 4 MiB captured
  output, 128 MiB total filesystem bytes (32 MiB max file), 16,384 files, 16 PTY
  pairs (64 KiB input/edit/output buffers each), 384 MiB encoded image cap with
  metadata headroom, 64 processes, and bounded pipes/threads/event
  objects/sockets; see `doctor --json` for the exact table.
- Network is default-deny. Only explicit literal `IP:PORT` allowlists work
  through host-mediated transports; there is no guest DNS/hostname resolution,
  ambient proxy, or environment fallback.
- The guest never receives host file descriptors or host paths. Cached-image
  resolution and execution read only verified image content; explicit host
  `--rootfs`, `--file`, `--stdin-file` and host-program inputs are trusted
  operator flags bounded by Dinoe limits.
- The image cache is single-writer host state: per-operation files/index writes
  are atomic, but concurrent image mutations need external serialization
  (ref-index read-modify-write and best-effort pruning are not cross-process
  locked). Use one CLI/agent process per store for cache mutations. Cache
  consumers (`create --image`, MCP `image_ls`/`sandbox_create`, TS
  `LocalImageCache`/`LocalSandboxStore.create`) are read-only; MCP/TS cannot
  write/pull cache entries (host CLI `dinoe pull` remains the only writer;
  `image rm`/best-effort prune removes entries) and
  every host reader validates references, strict refs/manifests, bounds, SHA-256
  digests and canonical `DINOEFS` v3 blobs with no network access.
- Do not place secrets in image layers or command arguments. There is no
  authentication envelope on caches/images/session snapshots/live `.dinoesnap`
  artifacts in M4a1–M4b1; SHA-256 in artifacts/cache is corruption integrity
  only, not authentication or key management.
- PTY support is a bounded deterministic subset (no job-control stop/continue,
  packet mode, non-N_TTY line disciplines, baud/flow-control/`VMIN`/`VTIME`
  timing or SIGHUP-on-hangup). There is still no online guest package install
  (`apk add`/`mount`/DNS/TLS gateway), and OCI runtime config fields
  (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`) are not applied. Live
  `.dinoesnap` artifacts are implemented end-to-end in CLI/TS/WASM/MCP
  (format 1, snapshot v17, WASM ABI 11/82 exports, MCP 17 tools including
  read-only `image_ls`), but snapshots containing live host-mediated network
  state are rejected, MCP sessions/transfers are in-memory/non-durable, and no
  authenticated envelope exists. MCP/TS cache access is read-only (no cache
  writes/pulls); OCI runtime config stays unapplied.
  Session snapshots/artifacts are trusted local blobs (corruption detection, not
  authentication). The store/cache is single-writer per sandbox/store with no
  cross-process lock: overlapping writers can race/lose updates and must be
  serialized externally.

## 6. Troubleshooting

| Symptom | Action |
|---|---|
| `not found in cache` | Run `dinoe image ls --json` (or MCP `image_ls`); cache the image host-side with `dinoe pull` or fix the reference tag. |
| `corrupt image store` / `image cache is corrupt` | A cached ref/manifest/blob failed validation; list with `dinoe image ls`/`doctor --json`, remove the broken ref (`dinoe image rm <ref>` works even when corrupt) and re-pull host-side. MCP errors intentionally omit store paths. |
| `invalid_snapshot` | The `.dinoesnap` artifact file failed validation/restore or is not accepted for that operation (malformed/truncated/foreign/non-tty import/live-network state). Inspect it with `dinoe snapshot inspect FILE --json`; recreate a corrupt/foreign artifact from a trusted local live session with `snapshot export`, or use ephemeral `snapshot restore FILE` for non-tty artifacts instead of durable `snapshot import`. Corrupt stored `session.dinoesnap` markers are `corrupt_store`; never restore untrusted artifacts. |
| `policy` / `OCI registry policy` | Add every registry/token/redirect host with `--registry-allow HOST[:PORT]`; loopback HTTP requires explicit loopback flags. |
| Guest command not found | Pass an absolute guest path or set `--env PATH=/guest/dir`. |
| Step limit (exit 124) | Rerun with a larger `--max-steps` or simplify the command. |
| `doctor --json` exit 1 | Read `issues[]`; remove/repull affected image refs (`dinoe image rm <ref>` works even when the ref's manifest/blob is corrupt/missing) or inspect/remove the corrupt sandbox/session (`dinoe rm <name>`), then rerun `doctor`. |
| `conflict` / session active | A detached shell session exists; resume with `dinoe shell <name>` or remove with `dinoe rm <name>`. |
| `pty_wait` / terminal errors | Use `--tty` with a host terminal driver (`run --tty`, `exec --tty`, `shell`, TS `attachTty`, MCP session tools); `--tty` conflicts with `--json`, `--max-output-bytes` and network allowlist flags. |
