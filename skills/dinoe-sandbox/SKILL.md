---
name: dinoe-sandbox
description: Run shell commands, offline templates, host-attached terminals and durable interactive shell sessions inside locally cached Linux/arm64 images with the Dinoe CLI, create named sandboxes from read-only cached images, inspect deterministic diagnostics with doctor, and respect default-deny network and isolation boundaries. Use for isolated AArch64 Linux command execution, template runs, PTY sessions or Dinoe image-cache workflows.
---

# Dinoe sandbox workflow

Use Dinoe when a task needs a deterministic, local-first AArch64 Linux command
runner with a host-side image cache and no daemon or account.

## Before running

1. Build or locate the release CLI: `cargo build --release -p dinoe-cli`.
2. Use an explicit store for repeatable work: `export DINOE_STORE="$PWD/.dinoe"`.
3. Check capabilities and store health:
   - `./target/release/dinoe --version`
   - `./target/release/dinoe doctor --json`
   - Treat `doctor` exit code 1 as a request to inspect `issues[]`; never ignore
     `ok: false`.

## Cache an image

- Prefer a local, already-trusted AArch64 rootfs or OCI layout when offline:
  - `./target/release/dinoe pull docker.io/library/alpine:3.22.8 --rootfs /path/to/alpine-rootfs`
  - `./target/release/dinoe pull demo:1 --oci ./layout --oci-ref demo`
- Registry pulls are pull-only and default-deny. Add every registry/token/
  redirect host explicitly with `--registry-allow HOST[:PORT]`; require a
  `@sha256:...` reference with `--registry-require-digest` when reproducibility
  matters. Do not add allowlist entries you were not asked to trust.
- References are canonical OCI-style names; inspect them with
  `./target/release/dinoe image ls --json`. `image rm <ref>` removes the
  reference (even when its manifest/blob is corrupt or missing) and best-effort
  prunes unreferenced content. The cache is single-writer: do not run concurrent
  image mutations against one store without external serialization.

## Run a command

- One-command run from the cache (no `--rootfs`):
  - `./target/release/dinoe run --json <image-ref> -- sh -c 'echo ok'`
  - With no command after `--`, Dinoe runs `/bin/sh`.
- Bare commands resolve inside the image via the fixed guest `PATH` or explicit
  `--env PATH=/guest/dir`; the host `PATH` is never used. Pass an absolute guest
  path if lookup is ambiguous.
- Use `--stdin`/`--stdin-file`, `--file`, `--env`, `--seed`, `--max-steps`,
  `--max-output-bytes`, identity flags and explicit literal-IP network flags as
  needed. Cached-image runs are ephemeral and do not mutate the image cache.
- Existing host modes (`dinoe run <host-ELF>` and `dinoe run --rootfs <DIR>
  <PROGRAM>`) remain available; named persistent sandboxes use
  `create`/`exec`/`shell`/`snap`/`fork`/`ls`/`rm`.
- Offline pinned templates such as `python:3.11-alpine3.22` (58 MB, 4,074
  entries) fit the bounded template defaults and run with no network flags;
  CLI `--max-steps` defaults to 500M. Do not try online `apk add` (unsupported
  `mount`/`umount2`, no guest DNS/TLS).
- Named sandboxes from the cache (M4b1, read-only cache):
  `./target/release/dinoe --store ./.dinoe create pybox --image py:3.11
  --dir /opt/work` then `dinoe --store ./.dinoe exec pybox /usr/local/bin/python3
  -- -S -c '...'`. `--image` never pulls and conflicts with
  `--rootfs`/`--oci`/`--oci-image`/registry flags; missing/invalid/corrupt cache
  refs are typed errors and create no sandbox. With no overlays the stored
  `fs.dinoefs` equals the cached canonical blob bytes; cache files are never
  modified by create/exec/MCP/TS. Only host `dinoe pull` writes/pulls images
  (`image rm`/best-effort prune removes entries). M4b1 Task 6 clean-tree
  evidence (`bench/results/raw/m4b1_template_access.json`, raw `git_head
  55f221c`, timestamp `2026-12-26T12:42:26Z`, evidence commit `54e4a24`, all 10
  checks true) and full local gates passed; cached Python runs `py-ok (3, 11)`
  in 55,776,036 steps across CLI/MCP/TS under the 500M template budget. M4b1
  is delivered: branch `m4b1-template-access` (tip `da6e23f`) merged to `main`
  as merge commit `f7924451a6e39835e7e3b859aeee2d229b5c69db`; reviews closed
  (fresh read-only reviews A/B, final whole-branch review Ready to merge,
  scoped re-review PASS); GitHub Actions delivery run `51954091632` succeeded
  on `f792445`; docs-only follow-up CI verified green before final delivery.
- MCP (17 tools) exposes read-only `image_ls` and `sandbox_create` accepts an
  optional cached `image` plus inline overlays; MCP accepts no host paths and
  MCP cache metadata/errors omit store paths. TS cache metadata omits store
  paths and TS errors follow existing local-store conventions (can include
  resolved cache/store paths); TS constructors still take a local store
  directory and existing `rootfs`/`ociLayout` options remain host-path inputs.
  TypeScript `@mavec/dinoe/control` exposes read-only `LocalImageCache`
  (`list`/`info`/`get`; close `get()`'s `FilesystemImage`) and
  `LocalSandboxStore.create({ image })`; `LocalSandboxStore.exec` defaults to
  the 500M `TEMPLATE_DEFAULT_MAX_STEPS` template budget (core `Sandbox` stays
  10M).
- Host-attached terminals: `dinoe run --tty` / `dinoe exec --tty` (optional
  `--rows/--cols`) stream PTY I/O. Scripted stdin is staged line/control-byte at
  a time; interactive stdin uses raw mode + resize handling. `--tty` conflicts
  with `--json`, `--max-output-bytes` and network allowlist flags.
- Durable interactive session:
  `dinoe shell NAME [--program GUEST] [--rows N --cols N]` (default `/bin/sh -i`;
  `HOME=/tmp` and fixed guest PATH defaults). Ctrl-] (`0x1d`) detaches and
  atomically saves the full live machine to
  `<store>/sandboxes/<name>/session.dinoesnap` as a format v1 artifact (raw
  snapshot v17 payload `<=384 MiB`; wrapped artifact max `MAX_ARTIFACT_BYTES =
  384 MiB + 24 + 64 KiB + 32`); rerun `dinoe shell NAME` to resume. Guest exit writes `fs.dinoefs` (removing the
  detached marker before committing the synced image rename, best-effort
  restoring the session on rename failure) and returns the guest code; step
  limit saves a resumable snapshot (124); timers/deadlines advance even while a
  shell waits on host input. While detached, `exec`/`snap`/`fork` reject with a
  `conflict` hint; resume or use `dinoe rm NAME`. Canonical lines >64 KiB are
  bounded (host input closes in scripts/MCP; MCP clears its queue and returns a
  typed error, then stays usable for output/close). `session.dinoesnap` is a
  portable `.dinoesnap` format v1 artifact (snapshot v17; raw payload max
  384 MiB). Legacy raw v17 session files still load for resume/doctor/export/
  fork and are rewritten as v1 only on the next session save (`save_session`);
  `snapshot export` returns a v1 wrapper without modifying the stored file, and
  `snapshot import` accepts only v1 artifacts.
- Portable live `.dinoesnap` artifacts (format 1, snapshot v17, **distinct from
  filesystem `dinoe snap`/`fork`**):
  - `dinoe snapshot export NAME FILE [--force] [--json]` — export a detached
    live session; `--json` metadata includes `formatVersion:1`,
    `snapshotVersion:17`, sizes and trailer `sha256` (no host paths); missing
    session is `not_found` with a `dinoe shell NAME` hint; `--force` is required
    to replace an existing destination.
  - `dinoe snapshot inspect FILE [--json]` — validate envelope + full restore
    and print metadata/`authenticated:false` plus the trusted-local notice
    without writing state.
  - `dinoe snapshot import FILE NAME [--json]` — tty-attached artifact only;
    transactionally creates named sandbox `NAME` with paused stored session
    (resume with `dinoe shell NAME`). Existing names/non-tty artifacts rejected.
  - `dinoe snapshot fork SOURCE NAME [--json]` — transactionally clone a
    detached live session into independent detached `NAME`; source paused and
    untouched.
  - `dinoe snapshot restore FILE [--max-steps N] [--json]` — ephemeral (never
    mutates the store). Tty artifacts use the host terminal driver (`--json`
    rejected); non-tty emit normal run/exec result/exit codes (`--json`
    supported). Default budget is restored `step_limit`.
  - **Trusted-local warning:** `.dinoesnap` files are unauthenticated blobs.
    SHA-256 + canonical manifest + core validation detect corruption/malformed/
    live-network state, not origin/tampering by a re-hashing writer. Never
    restore artifacts you did not create locally.
  - TypeScript: `const bytes = sandbox.snapshot(); const restored = await
    Sandbox.restore(bytes);` (WASM ABI 11, 0 imports, 82 exports = 79 functions +
    memory + 2 globals; `SNAPSHOT_ARTIFACT_FORMAT = 1`, `SNAPSHOT_VERSION = 17`).
    Invalid/oversize/foreign/live-network input throws `DinoeError`; restored
    sandboxes support run/runSteps/fork/tty/filesystemImage/network where state
    permits. MCP has 17 tools total, including read-only `image_ls`/cached
    `sandbox_create {image}` and chunked
    `sandbox_session_snapshot_start` / `sandbox_snapshot_export_read` /
    `sandbox_snapshot_import_start|write|finish` /
    `sandbox_snapshot_transfer_abort` (512 KiB canonical base64 raw chunks, 4
    active transfers, 4 live sessions, reserved bytes max `MAX_ARTIFACT_BYTES`,
    ephemeral unbound restored sessions require a tty-attached artifact and
    reject `save:true`, non-tty import finish is rejected and consumes the
    transfer, pending queued input blocks export, invalid imports consume the
    transfer; non-durable).

## Interpret results and errors

- `--json` run output is one object with `status` (`exited`, `step_limit`,
  `deadlock`, `network_wait`, `pty_wait`, `fault`), `exitCode`, `steps`, base64
  `stdout`/`stderr`, `unsupportedSyscalls`, `fault`, and an optional `hint`.
- Host/configuration failures with `--json` are one stdout object:
  `{"status":"error","error":{"kind":"...","message":"...","hint":"..."}}`
  with nothing on stderr and exit 1. Kinds: `invalid_input`, `not_found`,
  `conflict`, `corrupt_store`, `limit_exceeded`, `io`, `policy`,
  `invalid_image`, `invalid_snapshot`, `execution`, `internal`.
  `invalid_snapshot` means malformed/truncated/foreign/non-tty artifact-file
  input or artifact decode/import/restore failure; corrupt stored session
  markers are `corrupt_store`; never restore untrusted files.
- Follow the hint instead of retrying blindly. Common fixes: `dinoe pull` for a
  missing cached image (MCP hints at `image_ls` or host-side `dinoe pull`);
  `dinoe ls`/`create` for missing sandboxes; a larger `--max-steps` for step
  limits; explicit `--registry-allow` hosts for registry policy errors;
  `dinoe doctor --json` for corrupt stores; `corrupt image store`/`image cache
  is corrupt` -> list/inspect with `doctor`/`image ls`, remove the bad ref with
  `dinoe image rm` and re-pull host-side.

## Guardrails

- Never assume network access: there is no guest DNS/hostname resolution,
  ambient proxy, or default egress. Only exact literal `IP:PORT` allowlists are
  supported through host-mediated transports.
- The guest receives no host descriptors or host paths; do not copy secrets
  into image layers, files, command arguments or environment variables. Images
  and caches are not authenticated artifacts.
- PTY support is a bounded deterministic subset: no job-control stop/continue,
  packet mode, non-N_TTY line disciplines, baud/flow-control/`VMIN`/`VTIME`
  timing or SIGHUP-on-hangup; `/dev/pts` nodes are synthetic and cannot be
  guest-mutated. Host terminal bytes cross only as explicit API calls.
- Do not claim or rely on online guest package installation (`apk add` still
  fails on unsupported `mount`/`umount2`; no guest DNS/TLS gateway),
  authenticated `.dinoesnap` envelopes (no HMAC/signature/key management),
  snapshots of live host-mediated network state, MCP/TS cache writes or image
  pulling (M4b1 cache access is read-only; use host CLI `dinoe pull`),
  MCP session/transfer durability across server restarts (bounded in memory),
  x86-64 guests, or OCI runtime config application (`Entrypoint`/`Cmd`/`Env`/
  `WorkingDir`/`User`; cached runs default to `/bin/sh` plus an explicit
  command).
- Session snapshots (`session.dinoesnap`) and live `.dinoesnap` artifacts
  (format 1) are **unauthenticated trusted-local blobs**: canonical manifest +
  SHA-256 trailer + core validation (with FNV-1a inside the raw snapshot)
  detect corruption, not authentication. Caches/stores are single-writer per
  store/sandbox with no cross-process lock: serialize overlapping
  `shell`/`exec`/`snap`/`fork`/snapshot or control-plane writers externally.
  Never treat snapshots as secure transport or locks. MCP sessions/transfers
  are in-memory/non-durable; `args` max 256, queued input 1 MiB, output 16 MiB
  per call, raw snapshot chunks max 512 KiB, 4 active transfers, 4 live
  sessions; the shared CLI/MCP/TS store template step budget is 500M while the
  core/SDK default stays 10M. Encoded image cap is 384 MiB with metadata headroom; artifact max is
  `MAX_ARTIFACT_BYTES` (384 MiB raw payload + 65,592 bounded overhead).
- `flock` is advisory and does not exclude other guest processes; `statfs`/
  `fstatfs` report deterministic synthetic statistics derived from sandbox
  limits, not host filesystem capacity.
