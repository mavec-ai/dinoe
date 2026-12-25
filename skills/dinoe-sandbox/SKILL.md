---
name: dinoe-sandbox
description: Run a shell command inside a locally cached Linux/arm64 image with the Dinoe CLI, inspect deterministic diagnostics with doctor, and respect default-deny network and isolation boundaries. Use for isolated AArch64 Linux command execution or Dinoe image-cache workflows.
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
  `create`/`exec`/`snap`/`fork`/`ls`/`rm`.

## Interpret results and errors

- `--json` run output is one object with `status` (`exited`, `step_limit`,
  `deadlock`, `network_wait`, `fault`), `exitCode`, `steps`, base64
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
- Do not claim or rely on PTY/devpts, persistent interactive sessions,
  streaming exec, live `.dinoesnap` CLI/MCP snapshots, x86-64 guests, or OCI
  runtime config application (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`):
  `doctor --json` reports PTY as unsupported, and cached runs default to
  `/bin/sh` plus an explicit command.
- `flock` is advisory and does not exclude other guest processes; `statfs`/
  `fstatfs` report deterministic synthetic statistics derived from sandbox
  limits, not host filesystem capacity.
