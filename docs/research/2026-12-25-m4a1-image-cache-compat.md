# M4a1 — Content-addressed image cache, one-command run, doctor and compatibility syscalls (2026-12-25)

> Scope: implement the M4a1 vertical slice from
> `docs/research/2026-12-25-m4a-comparative-gap-study.md` §5.1 on top of
> Dinoe 0.17.0. Result: workspace/SDK **0.18.0**, **131** implemented AArch64
> syscalls (`flock`, `statfs`, `fstatfs` added), snapshot **v15** unchanged,
> WASM ABI **9** unchanged (0 imports, 73 exports), `DINOEFS` v3 and sandbox
> manifest format 2 unchanged. Plan/ledger:
> `docs/superpowers/plans/2026-12-25-m4a1-image-cache-run-doctor.md`.

## 1. Delivered behavior

### 1.1 Host-side content-addressed image cache (`dinoe-control`)

`ImageStore` lives in the existing store root and adds only host-side
persistence (the deterministic guest engine remains host-I/O-free):

```text
<store>/
  images/
    refs.json
    manifests/sha256/<64 lowercase hex>.json
    blobs/sha256/<64 lowercase hex>
```

Canonical layouts (strict JSON, bounded reads, compact deterministic bytes):

- `refs.json`: `{"format":1,"refs":[{"reference":"<canonical>","digest":"sha256:<64 hex>"}]}`
  sorted strictly ascending by canonical reference.
- Manifest: `{"format":1,"architecture":"linux/arm64","rootfs":"sha256:<64 hex>","provenance":{...}}`;
  the manifest filename/digest is SHA-256 over the exact manifest bytes.
- Blob: exact canonical `FilesystemImage::encode` v3 bytes; its
  filename/digest is SHA-256 over the blob bytes. `get` verifies the digest,
  decodes/validates under default limits, and re-encodes to reject legacy
  v1/v2 or otherwise non-canonical encodings.

References are parsed/canonicalized with the existing OCI reference grammar
(`dinoe-oci`): `alpine` → `docker.io/library/alpine:latest`. References are
never used as host path components; only verified 64-hex digests name files.
Every directory component (`images`, `images/manifests`,
`images/manifests/sha256`, `images/blobs`, `images/blobs/sha256`) is validated
with no-follow metadata and created one component at a time, so symlinked
intermediate directories cannot redirect reads/writes outside the cache. File
reads open with `O_NOFOLLOW|O_NONBLOCK` on Unix and validate the opened
descriptor (regular file, size bound) before reading, eliminating leaf
symlink/FIFO-block windows. The cache is **single-writer** host state:
`refs.json` read-modify-write and pruning are not locked across processes, so
concurrent image mutations require external serialization (documented limit).

`ImageStore::put` validates image limits (`Limits::default()`), provenance and
reference rules before writing, creates content objects exclusively/idempotently
(temp file + hard link, verifying any existing object's digest), and atomically
replaces `refs.json` (temp + rename). Failures before the ref update remove
content objects created by that call. After the atomic ref commit, pruning
unreferenced manifests/blobs is **best-effort** and never rolls back or errors a
committed `put`/`rm`; it removes only valid-named regular unreferenced objects
and leaves unexpected/symlinked entries untouched. Tag updates replace the
mapping and attempt pruning; digest-pinned (`@sha256:...`) references are
immutable and reject different content with `ImagePinConflict` before writes.
Local `--rootfs`/`--oci` sources reject digest-pinned cache refs because no
source registry manifest digest exists to verify. `rm` removes the ref from the
validated index even if that ref's manifest/blob is corrupt or missing, and
`references()` exposes the sorted ref/digest index for diagnostics without
loading manifests.

Provenance rules: registry source requires `reference == Some(canonical ref)`;
rootfs source forbids a reference (host paths are never stored); layout source
allows a bounded logical OCI-style name or digest (`--oci-ref`: ASCII
alphanumerics plus `. _ - : @ +`, no leading `.`, `/`, `\`, URL scheme or drive
prefix); `--license` is 1–256 bytes of printable operator-supplied metadata
(stored verbatim, not verified legal advice). Indexes/manifests/blobs are
bounded (1024 refs, 512 KiB index, 16 KiB manifest, encoded filesystem limit),
reject symlinks/non-regular files, unknown JSON fields, unsorted/duplicate/
non-canonical refs and digest mismatches. `get` hashes/decodes/validates the
blob and canonical v3 encoding; `ls` verifies index and manifest bytes plus blob
metadata; `doctor` reads `references()` and deep-loads every ref individually,
reporting corrupt refs as per-reference issues without hiding healthy refs.

### 1.2 CLI image workflow and cached-image `run`

- `dinoe pull <REFERENCE>` sources:
  - registry (default): existing explicit `RegistryPolicy` flags
    (`--registry-allow`, loopback HTTP opt-in flags, `--registry-require-digest`),
    `UreqTransport`, policy-gated pull-only OCI import, default devices added;
  - `--oci DIR [--oci-ref REF]`: bounded local OCI layout import, default
    devices added; provenance records the logical `--oci-ref` only, never the
    host layout path;
  - `--rootfs DIR`: bounded host rootfs collection + image build;
  - `--license TEXT` optional operator annotation; `--json` emits `ImageInfo`.
  Mutating success is silent in human mode, matching other control verbs.
- `dinoe image ls [--json]` lists canonical references sorted; `dinoe image rm`
  removes a cached reference (even when its manifest/blob is corrupt or missing)
  and best-effort prunes unreferenced content after the atomic index update.
- `dinoe run <TARGET>` resolution preserves existing host workflow:
  - host mode if `--rootfs` is present, target is non-UTF-8, absolute, starts
    with `.`, ends with `.elf`, or any filesystem entry exists at the target;
  - otherwise a valid OCI reference selects a cached image (missing image →
    not-found error with pull/list hints); an invalid reference falls through
    to the existing host-program error path;
  - cached-image mode runs `/bin/sh` by default; an explicit command with `/`
    is used as a guest path; a bare command resolves through the fixed guest
    `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`) or
    the last explicit `--env PATH=...`, never the host `PATH`. Image mode
    injects that default guest `PATH` when no explicit `PATH` is supplied.
  - existing stdin/env/file/device/identity/seed/limit/network/JSON flags apply;
    cache contents are never mutated by `run`.
- OCI runtime config (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User`) is not
  applied (same documented limitation as `create --oci`).

### 1.3 Typed errors, JSON contract and `dinoe doctor`

Runtime host/configuration failures in any `--json` command emit exactly one
object on stdout, nothing on stderr, and exit 1:

```json
{"status":"error","error":{"kind":"not_found","message":"...","hint":"..."}}
```

Stable kinds: `invalid_input`, `not_found`, `conflict`, `corrupt_store`,
`limit_exceeded`, `io`, `policy`, `invalid_image`, `execution`, `internal`.
Human mode keeps `dinoe: <message>` and adds `dinoe: hint: <hint>` when a hint
exists. Clap usage errors remain clap text on stderr with exit 2. Run JSON
reports remain normal `RunResult` reports (status/exitCode/steps/base64
stdout/stderr/unsupportedSyscalls/fault) and add an optional `hint` for
`step_limit` (`rerun with a larger --max-steps`) and `network_wait`. Context
hints cover missing cached images/sandboxes/snapshots/programs, corrupt
stores/caches (`dinoe doctor --json`), registry policy allowlists, invalid
inputs and limits.

`dinoe doctor [--json]` is read-only (never creates directories) and reports:

- `version`, `wasmAbi: 9`, `snapshotVersion: 15`, `syscalls: 131`;
- the full default `Limits` table (camelCase);
- `network`: `defaultPolicy: "deny"`, `hostMediated: true`,
  `literalIpRules: ["tcp","udp","tcp-inbound","udp-inbound"]`,
  `guestDns: false`, `ambientProxy: false`;
- `pty`: all capability booleans `false`, reason pointing to M4a2 (honest
  unsupported status);
- `store`: resolved root and sandbox count; `images`: count, aggregate
  `/bin/sh` presence, per-reference `{reference, manifestDigest,
  rootfsDigest?, architecture?, provenance?, hasShell, ok}` built from
  `ImageStore::references()` and individual deep loads;
- `issues[]` with `{kind, message, hint?}` in deterministic order (sorted
  sandbox names, image index, sorted refs). Exit 0 when `ok: true`, 1 when
  issues exist. Corrupt image bytes/manifests are reported per reference
  without hiding healthy references; `dinoe image rm <ref>` removes the broken
  ref so `doctor` can return to healthy state after corruption. Corrupt
  `refs.json` itself yields one deterministic cache-index issue.

### 1.4 Compatibility syscalls (`flock`, `statfs`, `fstatfs`)

Implemented AArch64 asm-generic numbers **32 (`flock`)**, **43 (`statfs`)**,
**44 (`fstatfs`)** — **131** total implemented syscalls. No serialized kernel
state was added, so snapshot v15 bytes/format and `DINOEFS` v3/manifest 2 are
unchanged.

- `flock(fd, op)`: validates fd first (`EBADF`, including u32 overflow/missing
  fd) then operation `op & ~LOCK_NB` ∈ {`LOCK_SH=1`, `LOCK_EX=2`, `LOCK_UN=8`}
  (`EINVAL` otherwise; `LOCK_NB=4` optional). Valid operations return 0
  immediately and never block. This is a deterministic **advisory no-op** with
  no lock table and no exclusion between concurrent guest processes; it is
  sufficient for single-process offline `apk` lock acquisition and is
  documented as a deviation. No host locks exist.
- `statfs(path, buf)` / `fstatfs(fd, buf)`: exact 120-byte arm64 `struct statfs`
  layout (little-endian): `f_type=TMPFS_MAGIC (0x01021994)` at 0, `f_bsize=4096`
  at 8, `f_blocks = max_fs_bytes.div_ceil(4096)` at 16, `f_bfree=f_bavail =
  f_blocks - used_blocks` (`used = total_bytes().div_ceil(4096)`, clamped) at
  24/32, `f_files = max_files + 1` at 40 (root counts as one inode),
  `f_ffree = f_files - (entry_count + 1)` at 48, fixed `f_fsid` pair
  `[0x64696e6f, 1]` at 56, `f_namelen=255` at 64, `f_frsize=4096` at 72,
  `f_flags=0` at 80, zeros at 88..120. Values derive deterministically from the
  sandbox's configured limits and current reachable file bytes/entries, never
  host `statfs`. Errors: bad/missing path pointer or bad output buffer →
  `EFAULT` (path read/pointer failures precede buffer writes), empty/missing
  path → `ENOENT`, non-directory component → `ENOTDIR`, symlinks followed,
  synthetic existing `/proc` paths accepted, invalid `fstatfs` fd → `EBADF`.
  `statfs` on a regular file is accepted like Linux.

A committed freestanding C fixture `guest/programs/flockfs.c` →
`guest/fixtures/flockfs.elf` exercises success/error paths; copies are seeded
in `fuzz/seeds/{elf,sandbox}/flockfs.elf`. Kernel/ABI/core/CLI tests pin
layout, bounds, error precedence, snapshot v15 roundtrip determinism and CLI
JSON (`unsupportedSyscalls: []`).

## 2. Threat-model delta

- **Untrusted image cache state:** index/manifests/blobs may be corrupt or
  hostile local files. Dinoe parses strict bounded JSON, verifies SHA-256
  content digests on every load, validates architecture/format/provenance,
  requires canonical `DINOEFS` v3 re-encoding, validates every directory
  component without following symlinks, opens files no-follow/non-blocking and
  checks opened-descriptor metadata, decodes and validates `FilesystemImage`
  under default limits, never derives filesystem paths from references, and
  fails closed with typed corruption errors. Writes are bounded, temp+atomic,
  idempotent and pin-protected; failures before the index commit clean up
  created objects; post-commit pruning is best-effort and never removes live
  content or follows symlinks. The cache contains no host filesystem paths or
  credentials and is explicitly single-writer (external synchronization needed
  for concurrent mutations).
- **Registry/local imports:** reuse the existing M3b/M3g bounded OCI layout and
  policy-gated registry paths (exact host allowlist, loopback HTTP opt-in,
  digest verification, default deny). Local imports use existing bounded rootfs
  collection. No new network path or DNS/hostname resolution was added.
- **Cached-image run isolation:** executable bytes and command resolution come
  only from the verified image plus fixed/default guest PATH or explicit
  `--env PATH`; host environment/PATH/time/RNG/network are not consulted. The
  guest still receives no host fds/paths; `run` remains default-deny network and
  never persists image/sandbox state.
- **Doctor:** read-only; does not create/repair state, read host files other
  than the store, or open network connections. Output is timestamp-free and
  deterministically ordered.
- **Syscalls:** `flock` is advisory (Linux makes no mandatory-lock security
  claim), stores no state, cannot block and never touches host locks;
  `statfs`/`fstatfs` expose only synthetic limits-derived counters and bounded
  pointer writes. No snapshot fields/ABI exports/new unsafe code were added.
- **Docs/skills:** `llms.txt`, `docs/agent-quickstart.md` and
  `skills/dinoe-sandbox/SKILL.md` state only verified M4a1 capabilities and list
  PTY/sessions, package/network provisioning, live `.dinoesnap` CLI/MCP and
  x86-64 as unavailable.

## 3. Measured time-to-first-task (2026-12-25 UTC)

Harness: `bench/run_m4a1_dx.py` + `bench/m4a1_dx_harness.py` (8 unit tests).
Inputs: release `dinoe 0.18.0` (`6,004,640` bytes, sha256
`1473c86253e1d3c39d3681c9c513025e784f80685e85091c356c2500b18a37f7`), pinned
Alpine 3.22.8 rootfs (`sha256 53a025b0…`, 524 entries, 8,531,961 file bytes).
Raw JSON: `bench/results/raw/m4a1_dx.json` (validated by `validate_payload`).
All runs exited 0 with empty stderr and exact stdout; cached image check
reported `unsupportedSyscalls: []`.

| Measurement | Result |
|---|---|
| `dinoe pull alpine:3.22.8 --rootfs <pinned> --json` | 67.17 ms (blob 8,578,361 bytes) |
| Cached image manifest / rootfs digests | `sha256:d2d4bef1…` / `sha256:9b3ded59…` |
| First `run alpine:3.22.8 -- sh -c 'echo ok'` | 53.70 ms |
| Cached image run, 10 sequential runs | min 48.68 / median **49.82** / max 51.74 ms |
| Noop host fixture (`run guest/fixtures/hello.elf`), 10 runs | min 2.96 / median **3.20** / max 4.49 ms |
| Manual rootfs (`run --rootfs <pinned> .../busybox -- sh -c 'echo ok'`), 10 runs | min 13.16 / median **14.25** / max 14.76 ms |

Honest interpretation: pull+first task is ~121 ms from a pinned local rootfs;
subsequent cached-image commands start in ~50 ms with no `--rootfs` flag.
The manual `--rootfs` path is faster (~14 ms) in this warm local comparison
because the cached path reads and SHA-256-verifies the 8.58 MB blob (the
workspace pins sha2 0.11.0's pure-Rust soft backend for MSRV/Miri safety),
decodes/validates the `FilesystemImage`, and re-encodes it to enforce canonical
v3 bytes before boot; that verification is part of the cache's fail-closed
integrity guarantee, not host execution time.
No performance claim is made against gVisor/unkernel/nixvm here.

## 4. Gap battery refresh (2026-12-25 UTC; post-M4a1)

`python3 bench/run_gap_probes.py` re-ran the six-engine battery with the release
0.18.0 CLI (`bench/results/raw/gap_probes.json`, updated; deterministic probes
all match, `special_checks` literal HTTP ok/hostname blocked true):

- **Pre-M4a1 (0.17.0, historical):** Dinoe offline `apk` failed lock/open with
  unsupported `[32 (flock), 44 (fstatfs)]`.
- **Post-M4a1 (0.18.0):** unsupported lock/statfs calls are gone. `package_offline`
  now reports unsupported **`[39 (umount2), 40 (mount)]`** after 10,310,130
  guest steps, with:
  > `apk_version=apk-tools 2.14.13, compiled for aarch64.`
  > `ERROR: You tried to add a non-repository package to system, but it would be lost on next reboot. Enable package caching (apk cache --help) or use --force-non-repository if you know what you are doing.`
  > `package_probe=done`
  (Linux/gVisor/nixvm report the missing local `.apk` file; their package
  mirrors/network are not modeled by Dinoe. This is progress past the database
  lock, not package provisioning.)
- Literal-IP HTTP allowlist still works (`gap-http-ok`, `wget_literal_rc=0`,
  no unsupported syscalls); hostname `localhost` still fails (`bad address`)
  because no DNS/hostname path exists.
- `mount`/`umount2` are not implemented by M4a1; offline/package provisioning
  and explicit pinned network gateway remain M4a2.

## 5. Verification and limits

- Added/expanded tests: `dinoe-control` image cache contract **10** tests
  (lifecycle/dedupe/pins, corruption/symlink-bounds including intermediate
  directories, corrupt-ref removal, best-effort prune, non-canonical v3 legacy
  blob, invalid refs/metadata/path-like provenance/limits); `dinoe-abi` ABI
  constants/syscall count expanded; `dinoe-kernel` flock/statfs/fstatfs
  contract **3** tests (including statfs symlink-follow/relative/trailing-slash/
  dangling/loop); `dinoe-core` fixture snapshot v15 roundtrip (1); `dinoe-cli`
  image lifecycle (3), registry pull + digest pin (1), diagnostics/doctor/JSON
  errors **4** tests (including per-ref corrupt-manifest recovery, sorted
  multiple-corrupt-sandbox determinism, pinned hint), fixture CLI (1); SDK
  control JSON-error expectation aligned; Python DX harness (8) plus existing
  gap harness (28).
- Full local gate evidence (2026-12-26 local run; logs in `target/m4a1_gates_stage*.log`,
  ignored): `cargo test --workspace --locked` passed **583 tests / 74 suites**;
  fmt/clippy native+WASM/fuzz clean; MSRV 1.87 check clean; `cargo-deny` root+fuzz clean;
  Miri `dinoe-wasm --lib` 8/8; fuzz smoke 8 targets / 3,470 inputs including new
  `flockfs.elf` seeds; release WASM **1,587,888 bytes** sha256 `854a6bf0…` with 0 imports /
  73 exports; release CLI 0.18.0 sha256 `1473c862…`; Bun typecheck + **101 tests / 5 files**
  pass; Python **36 tests** pass; `bench/aggregate.py` and raw JSON validation pass.
- Fresh read-only review round 1 findings were fixed with regression tests; round 2
  verification at `619a442` confirmed resolution with only three low documentation
  corrections (fixed in `c647561`). Delivery commit `c647561` pushed to `main`;
  GitHub Actions CI run `51841067655`
  (https://github.com/mavec-ai/dinoe/actions/runs/51841067655) completed success at
  2026-12-25T20:11:42Z across `msrv`, `rust-and-sdk` (583 tests, ABI 0/73, Bun 101),
  `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`. This docs follow-up
  records the run; its docs-only CI is verified green before final delivery.
- Remaining limits: no MCP/TS image-cache API in M4a1 (host-side Rust/CLI `ImageStore`
  only; TS/MCP remain unchanged); no OCI runtime config application; no
  multi-process `flock` exclusion; synthetic `statfs` is not host capacity;
  no PTY/sessions, no package/network provisioning, no live snapshot artifact,
  no x86-64.
