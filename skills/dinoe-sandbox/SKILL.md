---
name: dinoe-sandbox
description: Run shell commands, offline templates, host-attached terminals and durable interactive shell sessions inside locally cached Linux/arm64 images with the Dinoe CLI, inspect deterministic diagnostics with doctor, and respect default-deny network and isolation boundaries. Use for isolated AArch64 Linux command execution, template runs, PTY sessions or Dinoe image-cache workflows.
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
- Host-attached terminals: `dinoe run --tty` / `dinoe exec --tty` (optional
  `--rows/--cols`) stream PTY I/O. Scripted stdin is staged line/control-byte at
  a time; interactive stdin uses raw mode + resize handling. `--tty` conflicts
  with `--json`, `--max-output-bytes` and network allowlist flags.
- Durable interactive session:
  `dinoe shell NAME [--program GUEST] [--rows N --cols N]` (default `/bin/sh -i`;
  `HOME=/tmp` and fixed guest PATH defaults). Ctrl-] (`0x1d`) detaches and
  atomically saves the full live machine to
  `<store>/sandboxes/<name>/session.dinoesnap` (max 384 MiB); rerun
  `dinoe shell NAME` to resume. Guest exit writes `fs.dinoefs` (removing the
  detached marker before committing the synced image rename, best-effort
  restoring the session on rename failure) and returns the guest code; step
  limit saves a resumable snapshot (124); timers/deadlines advance even while a
  shell waits on host input. While detached, `exec`/`snap`/`fork` reject with a
  `conflict` hint; resume or use `dinoe rm NAME`. Canonical lines >64 KiB are
  bounded (host input closes in scripts/MCP; MCP clears its queue and returns a
  typed error, then stays usable for output/close).

## Interpret results and errors

- `--json` run output is one object with `status` (`exited`, `step_limit`,
  `deadlock`, `network_wait`, `pty_wait`, `fault`), `exitCode`, `steps`, base64
  `stdout`/`stderr`, `unsupportedSyscalls`, `fault`, and an optional `hint`.
- Host/configuration failures with `--json` are one stdout object:
  `{"status":"error","error":{"kind":"...","message":"...","hint":"..."}}`
  with nothing on stderr and exit 1. Kinds: `invalid_input`, `not_found`,
  `conflict`, `corrupt_store`, `limit_exceeded`, `io`, `policy`,
  `invalid_image`, `execution`, `internal`.
- Follow the hint instead of retrying blindly. Common fixes: `dinoe pull` for a
  missing cached image; `dinoe ls`/`create` for missing sandboxes; a larger
  `--max-steps` for step limits; explicit `--registry-allow` hosts for registry
  policy errors; `dinoe doctor --json` for corrupt stores.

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
  fails on unsupported `mount`/`umount2`; no guest DNS/TLS gateway), live
  `.dinoesnap` CLI/TS/WASM/MCP artifact APIs beyond CLI `shell`, MCP session
  durability across server restarts (MCP sessions are bounded in memory),
  x86-64 guests, or OCI runtime config application
  (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`; cached runs default to
  `/bin/sh` plus an explicit command).
- Session snapshots (`session.dinoesnap`) are trusted local artifacts with
  FNV-1a corruption detection, not authentication. Caches/stores are
  single-writer per store/sandbox with no cross-process lock: serialize
  overlapping `shell`/`exec`/`snap`/`fork` or control-plane writers externally.
  Never treat snapshots as secure transport or locks. MCP sessions are
  in-memory/non-durable; `args` max 256, queued input 1 MiB, output 16 MiB per
  call. Encoded image cap is 384 MiB with metadata headroom.
- `flock` is advisory and does not exclude other guest processes; `statfs`/
  `fstatfs` report deterministic synthetic statistics derived from sandbox
  limits, not host filesystem capacity.
