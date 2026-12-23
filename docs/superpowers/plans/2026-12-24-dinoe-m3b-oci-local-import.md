# M3b — Local OCI image layout import Implementation Plan

> **For agentic workers:** follow task-by-task, keep tests failing-then-passing where
> practical, and verify with the full gates at the end. Steps use checkbox (`- [x]`) syntax
> for tracking.

**Goal:** Import a local OCI image layout (`linux/arm64`) into the validated `DINOEFS` v2
filesystem image and daemonless store through CLI `create --oci [--oci-ref]`, shared
Rust/WASM layer engine, browser-safe `FilesystemImage.applyOciLayer`, and TypeScript
`LocalSandboxStore.create({ ociLayout, ociRef? })`, with metadata, whiteouts, symlinks and
hard links preserved and exact CLI↔SDK byte parity.

**Architecture:** New `dinoe-oci` crate (`#![forbid(unsafe_code)]`) owns OCI JSON models,
digest/media-type/platform rules, bounded layer decompression/parsing/application
(`layer`, compiled for WASM) and the host layout reader (`layout`, feature enabled by the
CLI). `dinoe-core`/`dinoe-kernel` gain structural builder mutation APIs that preserve
existing parent metadata. `dinoe-control` exposes `apply_image_extras`; the CLI enables
`dinoe-oci/layout`; WASM ABI v3 adds `dinoe_fsimage_apply_oci_layer`; TypeScript mirrors the
bounded layout reader and delegates layer application to WASM.

**Tech Stack:** Rust 1.96.1 workspace, `tar 0.4` (default features off), `flate2 1.1`
(pure-Rust backend), `ruzstd 0.9`, `sha2 0.11`, serde/serde_json, TypeScript/Bun,
committed tiny zstd fixtures (generated independently with Python 3.14 `compression.zstd`,
not source code).

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 and §14; research in
`docs/research/2026-12-24-m3b-oci-local-import.md` (OCI Image Spec v1.1.1 facts verified
2026-12-24).

## Global Constraints

- Apache-2.0 clean-room only; no GPL/upstream code copied; engine/OCI/kernel/core/control/
  mcp crates stay `#![forbid(unsafe_code)]`; only `dinoe-wasm` FFI may use unsafe.
- Deterministic plain serializable state; bounded resources/allocation/reads; explicit typed
  errors; no panics on malformed/untrusted layouts, blobs, JSON, tar headers/entries or
  resulting images; documented deviations, no silent gaps.
- Local OCI layout filesystem import only: no registry/network pull, no OCI runtime config
  persistence/application, no new guest syscalls, no DAC enforcement.
- `DINOEFS` v2 (v1 decode), snapshot v6, manifest format 1 and store layout unchanged;
  WASM ABI `2 -> 3` additive; version `0.7.0`.
- Zero fmt/clippy warnings native+wasm; all Rust/Bun tests pass; release CLI/WASM/SDK smoke
  and CI green; docs counts/sizes verified only after final rebuild.

## Review Focus

- **Layout/blobs:** strict `oci-layout`/`index.json` envelope, unknown fields tolerated,
  nested index depth/descriptor/metadata bounds, first compatible `linux/arm64` (`v8` or
  absent) selection, ref annotation/digest matching, unknown media types skipped while
  scanning, missing/symlinked/non-regular blobs and dirs rejected, descriptor size/SHA-256
  verified, config arch/os/rootfs/DiffIDs/layers checked.
- **Layers:** tar/gzip (multi-member)/zstd (concatenated standard frames, bounded window,
  skippable rejected) decompression bounds; exact DiffID; tar alignment/end blocks/trailing
  bytes; duplicate normalized paths; absolute/`..`/NUL/non-UTF-8 paths; invalid markers;
  PAX mtime floor/xattr ignore/uid/gid/path/linkpath/GNU longnames; global PAX and
  sparse/device/FIFO/socket/continuous rejected; whiteouts before same-layer additions;
  opaque/explicit/root semantics; recursive replacement; hardlink existing non-dir target and
  shared metadata; implicit parent defaults; symlink parent traversal rejected; atomicity on
  every failure and post-layer limits.
- **Core structural APIs:** builder metadata preservation; parent/nlink consistency;
  `remove_path` recursive/idempotent; `clear_dir` opaque semantics/metadata; `set_metadata`
  shared hardlink update; `entry_kind` no-follow; encode/decode canonical validation.
- **CLI/SDK parity:** `--oci`/`--rootfs` conflict, `--oci-ref` requires `--oci`, extras order,
  errors leave no partial store; TS reader mirrors Rust validation/selection and shares WASM
  layer engine; CLI↔SDK byte-identical `fs.dinoefs`/`meta.json`; browser-safe main entry;
  zero WASM imports; ABI version 3.
- **Docs/compat:** version 0.7.0, ABI v3, unchanged snapshot/image/manifest formats, explicit
  local-only/runtime-config/xattr/tar-type/bounds/`/tmp` baseline deviations; all prior
  behavior/tests remain green.

---

### Task 1: Core structural image mutation APIs and builder metadata preservation

**Files:**
- Modify: `crates/dinoe-kernel/src/vfs.rs` (structural insert/detach, parent metadata
  preservation for builder add methods, `remove_path_structural`, `clear_dir_structural`,
  `add_hard_link_with_meta`)
- Modify: `crates/dinoe-core/src/fsimage.rs` (`add_hard_link_with_meta`, `entry_kind`,
  `remove_path`, `clear_dir`, `set_metadata`)
- Modify: `crates/dinoe-core/src/lib.rs` (re-export `FileKind`)
- Test: `crates/dinoe-core/tests/structural_image_contract.rs`

- [x] Step 1: Write tests for structural operations/metadata preservation/hardlink sharing/
  recursive removal/clear/symlink-parent rejection/encode-decode roundtrip.
- [x] Step 2: Implement structural kernel/core helpers while keeping syscall mutation
  timestamp semantics unchanged.
- [x] Step 3: Run kernel/core tests, fmt and clippy.

### Task 2: `dinoe-oci` crate — models, layer engine and synthetic zstd fixtures

**Files:**
- Create: `crates/dinoe-oci/{Cargo.toml,src/lib.rs,src/model.rs,src/layer.rs}`
- Create: `crates/dinoe-oci/tests/layer_contract.rs`
- Create: `crates/dinoe-oci/tests/fixtures/{zstd_layer.tar,zstd_layer.tar.zstd,zstd_multi.tar.zstd}`
- Modify: `Cargo.toml` (workspace member/dependencies/version)

- [x] Step 1: Add models/constants/media-type+digest+platform helpers and SHA-256 helper.
- [x] Step 2: Implement bounded decompression (tar/multi-member gzip/standard zstd frames
  with bounded window), DiffID check, tar parse/validation, PAX/GNU handling, whiteout
  collection/application, metadata/symlink/hardlink/resource-limit handling and atomic clone.
- [x] Step 3: Build tests covering raw/gzip/gzip-multi/zstd single+multi fixtures, PAX/GNU,
  whiteouts/opaque/root, replacements, hardlinks, implicit parents, malformed/unsupported/
  traversal/duplicate/limit/atomicity cases; generate committed tiny zstd fixtures
  independently and verify import through real OCI layout fixtures.
- [x] Step 4: Run `dinoe-oci` tests, fmt and clippy.

### Task 3: Local OCI layout reader and selection

**Files:**
- Modify: `crates/dinoe-oci/src/{lib.rs,layout.rs,model.rs}` (add `layout` module/feature,
  `LayoutOptions`, `import_layout`, optional index/manifest annotations validation)
- Test: `crates/dinoe-oci/tests/layout_contract.rs`

- [x] Step 1: Implement bounded real-file/real-dir reads, `oci-layout`/`index.json`/
  descriptor/blob size+SHA-256 validation, nested index traversal/depth/descriptor/metadata
  caps, platform/ref/digest selection, manifest/config envelope validation and layer
  application.
- [x] Step 2: Add layout tests for deterministic multi-layer import, nested refs/digest
  selection, unknown/incompatible skipping, zstd/nondistributable, malformed JSON/layout/
  index/manifest/config, digest/size/missing/symlink blobs, unknown media skip, depth and
  descriptor limits.
- [x] Step 3: Run layout tests, fmt and clippy.

### Task 4: CLI integration, control extras helper and CLI tests

**Files:**
- Modify: `crates/dinoe-control/src/{hostfs.rs,lib.rs}` (`apply_image_extras`)
- Modify: `crates/dinoe-cli/src/main.rs` and `crates/dinoe-cli/Cargo.toml`
  (`create <name> --oci DIR [--oci-ref REF]`, conflicts/requires, extras after import)
- Test: `crates/dinoe-cli/tests/oci.rs`

- [x] Step 1: Add clap flags and layout import path; factor extras application and keep
  existing rootfs/create behavior unchanged.
- [x] Step 2: Add CLI tests for create/ref/digest/no-ref import, metadata/whiteout/hardlink/
  extras, imported ELF execution, store layout unchanged, usage conflicts/requires, missing
  ref, invalid layout and corrupted blob with no partial state.
- [x] Step 3: Run CLI tests, fmt and clippy.

### Task 5: WASM ABI v3 and TypeScript SDK/control parity

**Files:**
- Modify: `crates/dinoe-wasm/{Cargo.toml,src/lib.rs}` (ABI version 3, new layer export)
- Modify: `sdk/typescript/src/index.ts` (`EXPECTED_ABI=3`, export signature,
  `FilesystemImage.applyOciLayer`)
- Modify: `sdk/typescript/src/control.ts` (`CreateOptions.ociLayout/ociRef`, bounded layout
  reader/selection/validation with `node:crypto` SHA-256, WASM layer apply, option conflicts)
- Test: `sdk/typescript/test/sdk.test.ts`, `sdk/typescript/test/control.test.ts`

- [x] Step 1: Add WASM export copying FFI bytes before layer application, bounded blob
  length, atomic error-slot behavior; bump ABI to 3.
- [x] Step 2: Add TS `applyOciLayer` and Node control OCI layout import; enforce
  rootfs/ociLayout conflict and ociRef requires ociLayout.
- [x] Step 3: Add SDK tests for raw/gzip/zstd/multi-frame layer apply, invalid media/diff,
  unsupported entry type and atomicity; add control tests for CLI↔SDK byte-identical OCI
  import/images/manifests, digest/no-ref selection, option errors, wrong arch/media/corrupt
  blob rejection and no partial state.
- [x] Step 4: Build WASM release, embed, typecheck and Bun tests; verify zero imports.

### Task 6: Documentation, version bump, full verification and independent review

**Files:**
- Create: `docs/research/2026-12-24-m3b-oci-local-import.md` (finalized decisions/deviation
  record), `docs/superpowers/plans/2026-12-24-dinoe-m3b-oci-local-import.md`
- Modify: `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§8 roadmap, status header,
  §14 addendum), `README.md`, `sdk/typescript/README.md`
- Modify: `Cargo.toml`/`Cargo.lock`, `sdk/typescript/package.json`, MCP version assertions

- [x] Step 1: Bump workspace/SDK version to `0.7.0`; update MCP version tests/docs; document
  all delivered behavior, bounds and deviations (local-only/filesystem-only, runtime config
  ignored, xattrs ignored, PAX global/sparse/device/etc rejected, zstd skippable rejected,
  `/tmp` baseline, metadata not enforced).
- [x] Step 2: Run full local gates: fmt, clippy native+wasm, workspace tests, WASM release
  size/imports, SDK embed/typecheck/Bun tests, release CLI fixture/OCI smoke, Alpine OCI
  layout smoke, `git diff --check`.
- [x] Step 3: Independent review of the full diff against the review focus; fix findings and
  re-run gates.
- [x] Step 4: Commit and push; watch CI green.

---

## Verification Record (local, pre-push)

- `cargo fmt --all -- --check` clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` clean.
- `cargo test --workspace`: **210 tests pass** — 4 ABI, 10 memory, 12 ELF, 28 CPU
  interpreter, 57 kernel, 49 core (including 2 structural-image tests), 19 CLI (including 2
  OCI integration tests), 7 control-plane store, 10 MCP, and 14 `dinoe-oci` (10 layer + 4
  layout). Legacy v1 image decode and snapshot v6 behavior remain green.
- WASM release: **960,060 bytes**, zero imports, ABI version 3.
- SDK: `bun run build` embed succeeded, `bun run typecheck` clean, `bun test`: **25 tests
  pass** (18 engine SDK including raw/gzip/zstd/multi-frame `applyOciLayer` and browser-safe
  entry; 7 control-plane including CLI↔SDK byte-identical `fs.dinoefs`/`meta.json` OCI
  import parity, digest/no-ref selection, conflicts and malformed layouts). Existing 23
  tests remain green.
- Release CLI: version `0.7.0`; `dinoe run guest/fixtures/hello.elf` → `hello from dinoe`;
  committed CLI OCI lifecycle tests pass.
- Real-world smoke (not committed): Docker 29 `docker save alpine:3.22` OCI layout imported
  with default limits via `dinoe create --oci`; `/bin/busybox echo hello-from-alpine` and
  `/bin/busybox ls -l /bin/sh` ran in the stored sandbox (symlink target `/bin/busybox` and
  metadata preserved). `python:3.11-slim` (103 MiB decompressed base layer) was rejected by
  the documented 64 MiB decompressed-layer bound.
- Independent review fixes: reject `.`/`..` whiteout marker targets; bound raw path bytes
  before normalization/allocation; treat lower regular-file ancestors as whiteout no-ops so
  file-to-directory replacement layers work (symlink ancestors still rejected); strip trailing
  separators before layout-root `lstat`/`symlink_metadata`; enforce the 64 MiB blob bound
  before TypeScript WASM allocation; document early FFI code-only errors and TS numeric
  strictness deviation; add focused tests for dot markers, oversized PAX paths, file-to-dir
  whiteouts, zstd skippable/large-window frames, global PAX headers and symlinked layout
  roots with trailing slashes.
- Remaining M3 slices after M3b: DAC permission/credential/setuid enforcement,
  registry/network pull + policy/sockets, deterministic timers, `/proc` and device nodes,
  shared/write-back mmap, plus fuzzing/differential hardening.
