# Dinoe agent quickstart

Dinoe runs commands from a locally cached Linux/arm64 filesystem image with a
deterministic user-space kernel and no daemon. This guide covers the verified
M4a1 workflow: cache an image, run a command, inspect diagnostics, and handle
errors without exposing host files or relaxed network defaults.

## 1. Build and check capabilities

```sh
cargo build --release -p dinoe-cli
./target/release/dinoe --version
./target/release/dinoe doctor --json
```

`doctor` is read-only. Its JSON reports `version`, `wasmAbi` (9),
`snapshotVersion` (15), `syscalls` (131), default `limits`, default-deny
`network` policy, `pty` prerequisites (`supported: false` until PTY/sessions
land), store/cache counts and any `issues`. Exit code is 0 when healthy and 1
when issues are reported.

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

## 3. Run a command from the cache

```sh
./target/release/dinoe run alpine:3.22.8 -- sh -c 'echo ok'
# ok

./target/release/dinoe run --json alpine:3.22.8 -- sh -c 'echo ok'
```

- With no command after `--`, Dinoe runs `/bin/sh`.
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

JSON run reports use `status` values `exited`, `step_limit`, `deadlock`,
`network_wait` or `fault`; `stdout`/`stderr` are base64. Step-limit reports
include `hint: "rerun with a larger --max-steps"`.

## 4. Handle errors

With `--json`, runtime host/configuration failures emit exactly one object on
stdout, nothing on stderr, and exit code 1:

```json
{"status":"error","error":{"kind":"not_found","message":"image \"docker.io/library/alpine:latest\" not found in cache","hint":"pull the image with `dinoe pull docker.io/library/alpine:latest --rootfs <DIR>` or `--oci <DIR>` (or an allowlisted registry), or list cached images with `dinoe image ls`"}}
```

Stable error kinds: `invalid_input`, `not_found`, `conflict`, `corrupt_store`,
`limit_exceeded`, `io`, `policy`, `invalid_image`, `execution`, `internal`.
Human mode writes `dinoe: <message>` followed by `dinoe: hint: <hint>` when a
hint is available. Clap usage errors remain plain text with exit code 2. Guest
outcomes keep their shell-style exit codes (`124` step limit, `125` deadlock,
`126` network wait, `128+signal` fault).

## 5. Limits, network and security

- Default limits: 64 MiB guest pages, 4 MiB captured output, 16 MiB total
  filesystem bytes (8 MiB max file), 4096 files, 64 processes, and bounded
  pipes/threads/event objects/sockets; see `doctor --json` for the exact table.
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
  locked). Use one CLI/agent process per store for cache mutations.
- Do not place secrets in image layers or command arguments. There is no
  authentication envelope on caches/images in M4a1.
- PTY/devpts/termios, persistent interactive sessions, streaming MCP exec and
  live `.dinoesnap` CLI/MCP artifacts are not implemented yet. OCI runtime
  config fields (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`) are not applied.

## 6. Troubleshooting

| Symptom | Action |
|---|---|
| `not found in cache` | Run `dinoe image ls --json`; cache the image with `dinoe pull` or fix the reference tag. |
| `policy` / `OCI registry policy` | Add every registry/token/redirect host with `--registry-allow HOST[:PORT]`; loopback HTTP requires explicit loopback flags. |
| Guest command not found | Pass an absolute guest path or set `--env PATH=/guest/dir`. |
| Step limit (exit 124) | Rerun with a larger `--max-steps` or simplify the command. |
| `doctor --json` exit 1 | Read `issues[]`; remove/repull affected image refs (`dinoe image rm <ref>` works even when the ref's manifest/blob is corrupt/missing) or inspect/remove the corrupt sandbox, then rerun `doctor`. |
