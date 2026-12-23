# M3b research: OCI local image layout import into DINOEFS

**Date:** 2026-12-24
**Scope:** design road map item 5 (`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8) —
M3b local OCI image layout import/flatten after M3a (inode metadata + hard links).
This document compares remaining M3 slices, records the OCI/layout/tar facts verified for M3b,
and fixes the exact scope/limits/deviations before design and implementation.

No upstream source code was copied. OCI rules, tar format rules and Linux ABI facts below are
specification/UAPI facts; implementation remains clean-room Apache-2.0.

## 1. Inputs reviewed

- `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8, §12, §13 and README current limits,
  store layout and documented deviations.
- `docs/research/2026-12-24-m3a-filesystem-metadata-hardlinks.md` (slice comparison and M3a
  metadata/hardlink decisions), `docs/superpowers/plans/2026-12-24-dinoe-m3a-filesystem-metadata-hardlinks.md`.
- Current `dinoe-core` `FilesystemImage`/`MemFs` builder APIs and `dinoe-control` host
  rootfs/store code, CLI `create`, WASM ABI v2 and TS `FilesystemImage`/`LocalSandboxStore`.
- **OCI Image Format Specification v1.1.1** (latest release verified 2026-12-24 via
  `https://api.github.com/repos/opencontainers/image-spec/releases/latest` → `v1.1.1`,
  2025-03-03), documents fetched from the v1.1.1 tag / main: `spec.md`, `image-layout.md`,
  `descriptor.md`, `manifest.md`, `image-index.md`, `layer.md`, `config.md`, `media-types.md`,
  `annotations.md`.
- **Real OCI layout check:** `docker save python:3.11-slim` (Docker 29 on linux/arm64) produced
  an OCI image layout (not a legacy Docker archive): `oci-layout`, `index.json`, `blobs/sha256/`.
  Inspected only as research/verification in temp storage (third-party image not committed):
  - `index.json` manifest descriptor was a **nested image index** annotated
    `org.opencontainers.image.ref.name = "3.11-slim"`; the nested index had platform-specific
    manifests including `linux/arm64` with `variant: "v8"` plus `unknown/unknown` attestation
    manifests; selecting the arm64 manifest with `os=linux`, `architecture=arm64`,
    `variant=v8` worked.
  - The arm64 manifest used `application/vnd.oci.image.config.v1+json` and four
    `application/vnd.oci.image.layer.v1.tar+gzip` layers. Config `architecture=arm64`,
    `os=linux`, `rootfs.type=layers`, and each `sha256` DiffID matched SHA-256 of the
    decompressed tar.
  - Across all four layer tars: regular files (`0x30`), directories (`0x35`), symlinks (`0x32`)
    and one hardlink (`0x31`) appeared; GNU/PAX handling was needed for PAX `path`/`linkpath`
    entries; there were no duplicate paths, no device/FIFO/block/socket entries, no xattrs, no
    implicit missing parent directories, no `./` or absolute paths. The hardlink entry's
    mode/uid/gid/mtime matched its target (32-bit target was earlier in the same layer).
- **Rust crates** (docs via Context7/docs.rs and `cargo info`, fetched 2026-12-24):
  - `tar` 0.4.47 — MIT OR Apache-2.0, pure Rust streaming archive reader; default feature
    `xattr` is only for filesystem extraction (`tar` default features are disabled).
  - `flate2` 1.1.11 — MIT OR Apache-2.0, pure-Rust `rust_backend` (miniz_oxide) gzip decoder.
  - `ruzstd` 0.9.1 — MIT, pure-Rust zstd decoder; `StreamingDecoder` supports a bounded window
    (`new_with_max_window_size`) and `FrameDecoder` is available for multi-frame handling.
  - `sha2` 0.11.x — MIT OR Apache-2.0, pure-Rust SHA-256 (`Sha256::digest`).
  All support `wasm32-unknown-unknown` with `std`, so the layer parser can be shared by native
  CLI/Rust and the browser-safe WASM SDK.

## 2. Candidate slices compared

| Slice | Value | Dependencies/risk | Verdict |
|---|---|---|---|
| **M3b — OCI local image layout import/flatten** | Real images' filesystems enter the Dinoe store with metadata, hardlinks and whiteouts; CLI + TS parity | Needs tar/gzip/zstd/SHA-256 crates, bounded layout reader, tar/whiteout correctness, ABI v3 layer export for TS; M3a metadata/hardlinks already done | **Chosen** |
| M3c — DAC permissions + credentials | Enforces stored mode/uid/gid, root/uid switching, setuid/setgid; makes metadata an isolation boundary | Large cross-cutting ABI/config/CLI/SDK/manifest changes; not required to import layers faithfully | Next after M3b (or later slice) |
| M3d — Deterministic timers | `timerfd`, `setitimer`, POSIX timers, signals | Requires scheduler deadline integration and snapshot bump; orthogonal to image import | Later M3 slice |
| M3e — `/proc` + device nodes | Better BusyBox/real-app compatibility | New virtual node layer + format changes; device/FIFO/socket nodes not modeled | Later M3 slice |
| M3f — shared/write-back mmap / sockets | Runtime memory/network compatibility | Memory-model or host-boundary redesign; large | Deferred |
| Hardening | Fuzz/differential testing | Can run in parallel | Parallel track |

M3b is the direct continuation of the M3a plan/roadmap: metadata and inode groups exist, so
layer entries can be materialized without losing attributes or hardlink identity. Registry
network pull is explicitly deferred (the WASM module has zero imports and deterministic
snapshots; network needs a separate host capability boundary). M3b therefore imports a
**local OCI image layout** only.

## 3. Verified OCI facts used by M3b

- **Image layout (`image-layout.md`):** root contains `oci-layout` (required JSON with
  `imageLayoutVersion`, spec example `"1.0.0"`), `index.json` (required image index), optional
  `blobs/<algorithm>/<encoded>` content-addressed blobs. Blob content MUST match its digest; the
  character set of algorithm/encoded components is constrained by the descriptor digest grammar.
  Unknown files in the layout are ignored; missing blobs may be fulfilled externally (M3b
  rejects missing blobs clearly).
- **Descriptor/digests (`descriptor.md`, `media-types.md`):** descriptor requires `mediaType`,
  `digest`, `size`; optional `urls`, `annotations`, `data`, `artifactType`, plus `platform` in
  image-index descriptors. `digest` grammar is `algorithm ":" encoded`; SHA-256 MUST be verified
  for descriptors and uses lowercase `sha256:[a-f0-9]{64}`. Descriptor `size` is the raw content
  byte size; content should be verified before processing. Unknown media types on index entries
  MUST NOT error; implementations that cannot parse an unknown config/layer media type cannot
  apply it and should reject clearly during import.
- **Image index (`image-index.md`):** `schemaVersion` MUST be `2` (`mediaType` optional but if
  present must be `application/vnd.oci.image.index.v1+json`); `manifests` is required (may be
  empty); descriptors may point to image manifests or nested image indexes (SHOULD support);
  `platform` is optional (`architecture`/`os` required when present, optional `variant`,
  `os.version`, `os.features`). **If multiple manifests match, the first matching entry SHOULD
  be used.** `org.opencontainers.image.ref.name` annotations provide references in
  `index.json`; annotation maps are string→string and unknown annotation keys must not error.
- **Manifest (`manifest.md`):** `schemaVersion` MUST be `2`; `mediaType` optional but if present
  must be `application/vnd.oci.image.manifest.v1+json`; `config` descriptor is required (must
  point to `application/vnd.oci.image.config.v1+json` for a runnable image);
  `layers` descriptors are ordered base → top. Layer media types MUST support
  `application/vnd.oci.image.layer.v1.tar` and `...tar+gzip`; SHOULD support `...tar+zstd`;
  nondistributable `.v1.tar`/`+gzip`/`+zstd` variants are deprecated but existing images should
  be supported (M3b supports all six). Extra unknown JSON fields are tolerated.
- **Image config (`config.md`):** `architecture`/`os` REQUIRED (`arm64`/`linux` for Dinoe's
  AArch64 engine; Go `GOARCH`); `rootfs` REQUIRED with `type == "layers"` and `diff_ids` array
  REQUIRED (DiffIDs are digests of **uncompressed** layer tars); `config` optional (runtime
  defaults such as `User`, `Env`, `Entrypoint`, `Cmd`, `WorkingDir`, `StopSignal`, `Volumes`,
  `Labels`); unknown fields MUST NOT error. M3b validates architecture/os/rootfs/diff_ids and
  verifies every layer's uncompressed SHA-256 against its DiffID; runtime config fields are
  intentionally not applied yet.
- **Layer changesets/whiteouts (`layer.md`):**
  - Layer tars MUST NOT contain duplicate entries for a path.
  - Whiteout marker basename `.wh.<name>` deletes that name from **lower/parent layers**; the
    marker itself is never visible; `.wh.` with an empty basename is invalid; files prefixed
    `.wh.` cannot exist as ordinary filesystem entries.
  - Opaque whiteout `basename == ".wh..wh..opq"` hides all lower children/descendants of that
    directory; it is applied before new entries in the same layer regardless of tar order.
  - Whiteouts in a layer never hide entries added in that same layer. M3a/M3b therefore applies
    all whiteouts of a layer first, then additions in tar order.
  - Applying an entry over an existing path: directory over directory replaces attributes;
    all other cases are semantically remove-then-recreate. M3b performs recursive removal for an
    existing directory when replaced by a non-directory (deterministic flatten; documented).
  - File attributes "where supported": mode, uid, gid, mtime, xattrs, symlink reference,
    hardlink reference; M3b preserves mode/uid/gid/mtime (integer seconds) and hardlinks;
    xattrs are not modeled (ignored, documented), device/block/FIFO/sparse entries are rejected
    explicitly rather than silently dropped.
  - Non-directory hardlinks share inode/data/metadata; tar typeflag `1` + `linkname`; link
    targets may be in lower layers or earlier in the same layer; references to missing targets
    or outside the layer may fail.

## 4. Chosen design decisions

### 4.1 Architecture/reuse

- New crate **`dinoe-oci`** (`#![forbid(unsafe_code)]`):
  - `layer` module (always compiled): bounded OCI layer media-type decompression
    (tar/gzip/zstd), SHA-256 DiffID verification, bounded tar parsing, metadata/hardlink/
    whiteout application to `FilesystemImage`, atomic layer application (`clone + validate +
    swap`).
  - `model` module: strict OCI JSON models/digest validation/platform matching/selection rules
    shared by host layout and future registry pull.
  - `layout` module behind the **`layout` feature** (enabled by default for the crate; host
    layout reader using `std::fs` bounded reads, `oci-layout`/`index.json`/blob verification,
    selection and multi-layer import). The workspace dependency defaults it off; the CLI
    enables `layout`, while WASM compiles only the pure layer/model code into the browser
    engine.
- **Core (`dinoe-core`)** gains builder-friendly exact image mutation APIs (no implicit
  rewrite of existing parent/sibling metadata): `entry_kind`, `remove_path` (recursive,
  idempotent, preserves parent metadata), `clear_dir` (opaque whiteout, preserves directory
  metadata), `set_metadata`, `add_hard_link_with_meta`; `FilesystemImage` builder add/remove
  methods preserve existing parent directory metadata (structural nlink counts still update);
  guest syscalls keep Linux mtime/ctime mutation behavior. This also fixes ordering surprises
  for OCI: layer attributes are not clobbered by later child additions.
- **WASM ABI v3 / TS SDK parity:** add
  `dinoe_fsimage_apply_oci_layer(handle, media_type_ptr, media_type_len, blob_ptr, blob_len,
  diff_id_ptr, diff_id_len) -> i32` (errors in the existing image error slot). Browser-safe
  `FilesystemImage.applyOciLayer(mediaType, blob, diffId)` wraps it. `@mavec/dinoe/control`
  gains `create({ ociLayout, ociRef? })` (mutually exclusive with `rootfs`) with a bounded
  Node `fs` layout reader that mirrors Rust selection/validation and calls the shared WASM
  layer applier. The WASM module remains zero-import.
- **CLI:** `create <name> --oci <DIR> [--oci-ref <REF>]`; `--oci` conflicts with `--rootfs`;
  `--file`/`--dir`/`--symlink` extras are applied after the imported image (same ordering as
  rootfs extras). `--oci-ref` without `--oci` is a clap usage error. Store layout/manifest
  format stay unchanged. MCP remains host-path free and does not expose OCI layout tools.

### 4.2 Bounded resource model

- `MAX_OCI_JSON_BYTES = 4 MiB` (oci-layout/index/manifest/config), `MAX_OCI_BLOB_BYTES = 64 MiB`
  (compressed layer descriptor/blob), `MAX_OCI_LAYER_BYTES = 64 MiB` (decompressed tar),
  `MAX_OCI_TAR_ENTRIES = 65_536` (structural cap), `MAX_OCI_INDEX_DEPTH = 8`,
  `MAX_OCI_DESCRIPTORS = 4_096`, `MAX_ZSTD_WINDOW_BYTES = 32 MiB`,
  `MAX_OCI_INDEX_TOTAL_BYTES = 64 MiB` (cumulative JSON metadata reads per import), and
  `MAX_OCI_LAYERS` bounded by the manifest layer descriptor count.
- Host layout reads: `symlink_metadata` must be a real regular file (symlinks, dirs, devices
  rejected), bounded read (`take(max+1)`/chunk loop), size checked before reading; digest path
  is reconstructed solely from validated `sha256:<64 lowercase hex>` (no traversal); `blobs`
  and algorithm directories must be real directories. Exact size and SHA-256 verified for every
  descriptor; layer decompression bounded while reading (gzip/zstd bombs rejected before
  unbounded allocation; zstd window bounded); final `FilesystemImage::validate(limits)`
  enforced after every layer (atomic).
- Tar parser: `tar` crate (default features off) over a `Cursor` of bounded decompressed bytes;
  after entries, remaining tar bytes must be all zero (nonzero trailing garbage rejected);
  entry size capped by `limits.max_file_bytes` before allocation; every header field validated
  (`mode & 07777`, uid/gid u32, mtime i64 seconds); paths UTF-8, relative, no `..`, no NUL,
  no `.wh.` prefix except valid markers, <= `PATH_MAX`; duplicate normalized paths rejected
  across all entries including markers; unexpected tar extension/sparse/device/FIFO/socket/
  block entries rejected; PAX `path`/`linkpath`/`size`/`uid`/`gid` are handled by `tar`; PAX
  `mtime` is parsed and truncated (floor) to integer seconds, subsecond precision and xattrs
  (`SCHILY.xattr.*`/similar) are not modeled and are ignored; `GNU.sparse.*` PAX keys and
  global PAX headers are rejected; GNU long names/links supported by `tar`; tar archives must
  be 512-byte aligned with zero end-of-archive blocks, and any non-zero trailing bytes are
  rejected.

### 4.3 Selection rules (local layout)

- Read and validate `oci-layout` (`imageLayoutVersion == "1.0.0"`) and `index.json` (strict
  image index). `index.json` may contain nested indexes; traverse in array order, depth-bound,
  visiting at most `MAX_OCI_DESCRIPTORS` descriptors.
- A manifest descriptor is platform-compatible when `platform` is absent or has
  `os == "linux"`, `architecture == "arm64"`, and `variant` absent or `"v8"`. Unknown
  media-type descriptors are skipped (`MUST NOT error`). If multiple compatible manifests
  match, the **first matching entry** in index order is chosen (per OCI spec SHOULD).
- If `--oci-ref`/`ociRef` is given: match descriptors whose
  `annotations["org.opencontainers.image.ref.name"]` equals the ref or whose `digest` equals
  the ref (first match); if it identifies a nested index, select the first compatible manifest
  inside it; if no match/unsupported media type -> error. Without a ref, select the first
  platform-compatible manifest; if none -> error.
- Selected manifest config must have OCI config media type; validate `architecture == "arm64"`,
  `os == "linux"`, `rootfs.type == "layers"`, `diff_ids.len() == layers.len()`, each DiffID
  `sha256:<64 lowercase hex>`, and supported layer media type. Unknown extra JSON fields are
  tolerated in all OCI JSON objects; required fields/types are strict.

### 4.4 Layer application semantics

- Decompress input according to media type (tar raw, multi-member gzip, and concatenated
  standard zstd frames via a bounded decoder) into bounded tar bytes; verify
  `sha256(tar) == diff_id`. Zstd skippable frames are rejected clearly rather than silently
  skipped.
- Pass 1 over tar: validate every entry's path/type/metadata/size/link target, reject
  duplicates/invalid entries, collect whiteouts (opaque/explicit). Pass 2: apply whiteouts
  first to a clone of the input image (opaque clears children of existing directory if any;
  explicit recursively removes existing path if any; missing targets, paths under missing
  parents, and paths under a lower regular-file ancestor are no-ops (so upper layers can
  replace a lower file with a directory plus opaque/child whiteouts); root opq clears all
  root children; symlink parents are not followed and reject), then apply additions in tar
  order:
  - directory: if existing path is a directory update its metadata; if existing non-directory
    remove it recursively then create directory; missing parents are created with deterministic
    default dir metadata (`0755`, uid/gid 1000, fixed epoch) — documented;
  - regular file: remove existing path recursively if it is a directory (or detach non-dir);
    create file with exact metadata/content;
  - symlink: remove existing path recursively; create symlink with verbatim target (UTF-8,
    nonempty, no NUL, <= PATH_MAX) and exact metadata;
  - hardlink: normalize link target; target must exist in the working image and be
    non-directory; remove existing destination recursively; link with entry metadata (applied
    to shared inode) — if destination is same inode special cases handled by remove+link;
    missing target/dir target -> error;
  - device/block/FIFO/socket/continuous/sparse/unknown tar types -> explicit unsupported error;
    whiteout marker entries must be empty regular files; marker basename `.wh.` invalid;
  - xattrs (PAX `SCHILY.xattr.*`) are not modeled and are ignored explicitly (documented);
    whiteout markers are validated as empty regular files with valid paths/headers and are
    never materialized in the image.
- Atomicity: apply each layer to a clone of the image; if parsing/validation/decompression/
  diff_id/limits fails, the original image is untouched. After all layers, validate against
  `Limits` (and final encode format v2 remains unchanged).
- Image metadata: entries get `atime = ctime = mtime` (tar provides mtime seconds, PAX mtime
  is floored to seconds); root directory metadata can be updated by a root directory entry;
  implicit parents default as above. `FilesystemImage` builder mutations preserve existing
  parent/sibling metadata. Import starts from Dinoe's standard empty image (root plus `/tmp`);
  a layer root/opaque whiteout can remove `/tmp`, otherwise `/tmp` remains as the platform
  baseline entry (documented deviation from a strictly empty OCI base).

### 4.5 CLI / API surface

- CLI `dinoe create <name> --oci DIR [--oci-ref REF] [--file GUEST=HOST]... [--dir GUEST]...
  [--symlink GUEST=TARGET]... [--seed U64] [--json]`. `--oci` and `--rootfs` conflict;
  `--oci-ref` requires `--oci`. Host OCI layout is read at create time; store persists only
  the flattened `fs.dinoefs` v2 (no store layout/manifest change).
- TypeScript `LocalSandboxStore.create(name, { ociLayout: string; ociRef?: string; files?,
  dirs?, symlinks?, seed? })` with exact parity; `rootfs` and `ociLayout` conflict;
  `ociRef` requires `ociLayout`. Exports/errors use `DinoeError`/`DinoeControlError` wording
  consistent with Rust. Main SDK entry remains browser-safe; `FilesystemImage.applyOciLayer`
  is browser-safe and works on layer blobs.
- Rust `dinoe-oci::{import_layout, apply_oci_layer}` (`apply_layer` alias) and
  `FilesystemImage` helper methods as above.

### 4.6 Explicit M3b non-goals/deviations

- **No registry/network pull and no OCI distribution protocol**; local layout files only.
- **Filesystem image only:** OCI runtime config (`Entrypoint`, `Cmd`, `Env`, `WorkingDir`,
  `User`, `Volumes`, `StopSignal`, labels, history, annotations) is validated for required
  envelope (`architecture/os/rootfs`) but not stored/applied to sandboxes; manifest stays
  format 1 and `exec` still requires explicit guest program/args/env.
- **Unsupported layer features:** xattrs/ACLs/SELinux/capabilities are not stored (PAX xattr
  keys ignored), PAX subsecond mtime is truncated by flooring to integer seconds, global PAX
  headers and PAX `GNU.sparse.*`/GNU sparse/device/block/FIFO/socket/continuous/unknown tar
  entries are rejected, symlinked parent traversal in a layer is rejected (`ENOTDIR`),
  hardlinks to missing/dir targets fail, implicit parents use deterministic defaults, and
  replacing non-empty directories with non-directories removes recursively. Hardlink entries
  apply their metadata to the shared inode.
- **Digest algorithms:** only `sha256` supported (OCI MUST); other algorithms rejected clearly.
- **Zstd:** `zstd` layer media types are supported with a 32 MiB maximum window and
  concatenated standard frames are decoded in order; skippable frames are rejected clearly.
- **Baseline image:** import starts from the standard Dinoe empty image (root plus `/tmp`);
  images that do not mention or remove `/tmp` retain it, and layer root metadata defaults to
  Dinoe's directory defaults unless the layer includes a root directory entry.
- **DAC/credentials:** M3a metadata remains stored/reported, not enforced; OCI `User` is not
  applied. OCI image import works with guest uid/gid 1000 for execution; file metadata is
  preserved faithfully in the image for future M3c enforcement.
- **WASM ABI:** bumps 2 → 3 due new layer export; all existing symbols remain; zero imports.
  Snapshot v6 and `DINOEFS` v2 unchanged; version bumped to `0.7.0`.

## 5. Verification plan

- **`dinoe-oci` unit/integration tests:** build synthetic OCI layouts/layers with our own
  fixtures (tar/gzip/zstd/tar formats, PAX/GNU long names, whiteouts/opaque, metadata,
  symlinks/hardlinks, implicit parents, replacement/removal, diff_id mismatch, bad digests/
  sizes, missing blobs/symlinks, malformed JSON/oci-layout, platform/ref selection, path
  traversal/absolute/duplicate/invalid markers, device/FIFO/sparse rejection, gzip/zstd bombs,
  zstd window bound, trailing tar garbage, atomicity, per-layer/fs limits).
- **Core tests:** builder metadata preservation across child additions/removals; remove_path/
  clear_dir/hardlink_with_meta/entry_kind/set_metadata; v2 encode/decode and limits still hold.
- **CLI tests:** `--oci`/`--oci-ref` lifecycle, extras, error flags/usage, persisted image
  metadata/whiteouts/hardlinks verified via guest fixtures/control decode; store layout
  unchanged; `create` remains atomic on errors.
- **WASM/TS tests:** ABI v3 export layer apply via `FilesystemImage.applyOciLayer`, gzip/tar/
  zstd layers (zstd fixture generated in Rust/test or committed bytes), TS `create({ociLayout})`
  parity with CLI on the same layout (byte-identical `fs.dinoefs` when same seed/extras),
  negative layout/digest/platform/ref tests, browser-safe entry imports no Node modules, zero
  WASM imports, size measured.
- **Real-world smoke (not committed):** import a real local `docker save` OCI layout (small
  Alpine/BusyBox image or constructed equivalent within limits) and execute a guest under
  `dinoe`; compare metadata/whiteout/hardlink behavior; re-run existing musl/event/BusyBox
  regression battery.
- **Full gates:** fmt, clippy native+wasm, workspace tests, WASM release size/imports, SDK
  build/typecheck/Bun tests, release CLI/MCP smoke, `git diff --check`, independent review,
  commit/push/CI green; docs version/counts accurate.

## 6. Implementation outcome and verification

Implemented as designed in the `dinoe-oci` crate (`model`, `layer`, feature-gated `layout`),
core structural image APIs, CLI `create --oci [--oci-ref]`, WASM ABI v3
`dinoe_fsimage_apply_oci_layer`, browser-safe `FilesystemImage.applyOciLayer` and TypeScript
`LocalSandboxStore.create({ ociLayout, ociRef? })`. Key finalized specifics beyond the
provisional plan above:

- Zstd layers decode concatenated standard frames sequentially with a 32 MiB bounded
  window; skippable zstd frames are rejected clearly. Gzip layers accept multiple members;
  trailing invalid gzip bytes are rejected by `flate2`.
- PAX `mtime` is parsed (floored to integer seconds) rather than read only from the tar
  header; PAX xattrs are ignored; global PAX headers and `GNU.sparse.*` are rejected.
- Whiteout markers validate their path/header fields but their metadata is ignored; the
  `tar` crate handles GNU longname/longlink and PAX path/linkpath/size/uid/gid; tar archives
  must be 512-byte aligned with zero end blocks and no non-zero trailing bytes.
- Import starts from Dinoe's standard image (root + `/tmp`); a layer root/opaque or
  `.wh.tmp` can remove `/tmp` (documented deviation from a strictly empty OCI base).
- Layout selection adds optional index/manifest annotation type validation and a cumulative
  64 MiB JSON metadata read bound (`MAX_OCI_INDEX_TOTAL_BYTES`) in addition to the planned
  per-document bounds; `dinoe-oci::apply_layer` is an alias of `apply_oci_layer`.

Local verification at M3b:

- `cargo fmt --all -- --check`, native `cargo clippy --workspace --all-targets -- -D warnings`
  and wasm32 `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`
  clean.
- `cargo test --workspace`: **210 tests** pass (4 ABI, 10 memory, 12 ELF, 28 CPU, 57 kernel,
  49 core, 19 CLI, 7 control, 10 MCP, 14 `dinoe-oci`: 10 layer + 4 layout).
- WASM release: **960,060 bytes**, zero imports, ABI v3; SDK `bun run build` embed,
  `bun run typecheck`, `bun test`: **25 tests** pass (18 engine SDK + 7 control-plane).
- Release CLI `0.7.0` fixture smoke and OCI CLI tests pass. Real smoke: local Docker 29
  `docker save alpine:3.22` OCI layout imported with default limits via `dinoe create --oci`;
  `/bin/busybox echo hello-from-alpine` and `/bin/busybox ls -l /bin/sh` ran in the stored
  sandbox and reported the imported symlink target/metadata. `python:3.11-slim`'s 103 MiB
  decompressed base layer is rejected at the documented 64 MiB decompressed-layer bound.
- CLI↔SDK parity test imports the same synthetic OCI layout and extras with both paths and
  asserts byte-identical `fs.dinoefs` and `meta.json`.
