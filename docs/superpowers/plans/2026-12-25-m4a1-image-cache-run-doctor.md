# M4a1 — image/template cache, one-command run, doctor/errors and compatibility syscalls Implementation Plan

> **For agentic workers:** follow task-by-task with TDD (write tests first, watch them
> fail, implement the minimum, watch the full relevant suite pass, commit). Steps use
> checkbox (`- [x]`) syntax for tracking. Keep the working tree free of generated
> rootfs, binaries outside our own guest fixtures, `target/` and `__pycache__`.

**Goal:** A new user can cache a Linux/arm64 image or rootfs locally, run a command
against it with one `dinoe run <image> -- <cmd>` invocation with no `--rootfs`, inspect
deterministic diagnostics via `dinoe doctor --json`, receive consistent JSON errors with
actionable hints, and let single-process offline `apk` get past its database lock
(`flock`, `statfs`, `fstatfs`) without weakening Dinoe's determinism, clean-room or
default-deny boundaries.

**Architecture:** A new host-side `ImageStore` in `dinoe-control` owns a content-addressed
image cache under the existing store root (`images/refs.json`,
`images/manifests/sha256/<digest>.json`, `images/blobs/sha256/<digest>`), reusing the
existing bounded/atomic store helpers and `ImageReference`/`FilesystemImage` validation.
The CLI adds `dinoe pull`, `dinoe image ls|rm`, image-target resolution in `dinoe run`
(host ELF/`--rootfs` paths keep precedence), a typed `CliError` layer with JSON error
objects/hints, and read-only `dinoe doctor`. The kernel adds stateless deterministic
`flock(32)`, `statfs(43)` and `fstatfs(44)` handlers so snapshot v15 has no new wire
fields; a tiny committed guest fixture plus kernel/ABI/CLI/fuzz-seed coverage pins the
behavior. A reproducible DX harness measures time-to-first-task from a cached pinned
Alpine rootfs; the gap-probe battery is re-run for updated evidence. Agent docs
(`llms.txt`, quickstart, skill draft) and reference docs describe only verified behavior.

**Tech Stack:** Rust 1.96.1 workspace (MSRV 1.87), `dinoe-control`, `dinoe-oci`,
`dinoe-abi`, `dinoe-kernel`, `dinoe-core`, `dinoe-cli`; clap/serde/serde_json; zig-built
AArch64 freestanding guest fixture; Python 3 stdlib bench harness; Bun/TypeScript SDK
regression gates.

**Spec:** `docs/research/2026-12-25-m4a-comparative-gap-study.md` §5.1 (M4a1),
`docs/superpowers/specs/2026-12-23-dinoe-design.md` (existing image/control/ABI contracts).

## Global Constraints

- Apache-2.0 clean-room boundary: no copied gVisor/microsandbox/nixvm/unkernel source;
  unkernel stays black-box only; no third-party binaries/rootfs committed.
- `#![forbid(unsafe_code)]` outside `dinoe-wasm`; no new `unsafe`; MSRV 1.87; pinned
  toolchains (`rust-toolchain.toml`, Miri/fuzz `nightly-2026-07-02`), locked dependencies.
- Snapshot v15 bytes/format unchanged; `DINOEFS` v3, sandbox manifest format 2 and store
  layout unchanged; WASM ABI 9 unchanged (**0 imports, 73 exports**); implemented
  AArch64 syscalls grow from 128 to **131** (`flock`, `statfs`, `fstatfs`); workspace and
  SDK package version bump to **0.18.0**.
- Determinism/default-deny: no host time/RNG/filesystem/network access in the guest
  engine; no guest DNS, hostname allowlist or ambient proxy; image cache is host-side
  only, bounded, digest-verified, atomic and rejects symlinks/path traversal; no host
  paths recorded in image provenance.
- Every new parser/path has error tests, bounds tests, no panic, no partial state;
  zero fmt/clippy warnings; all existing workspace/SDK/bench/fuzz/Miri/deny/ABI gates
  green; docs only claim measured/verified results.
- Host-side scratch state lives outside the repository (temp dirs cleaned in `finally`);
  only own fixture binaries, source, docs and raw benchmark/probe JSON are committed.

## Review Focus

1. **Untrusted cache inputs:** tampered blobs/manifests (same size or truncated), symlinked
   `images/` subdirs/files, malformed/oversized/duplicate/unsorted `refs.json`, invalid
   manifests/provenance or path-like references must fail closed with typed corruption
   errors, never read through symlinks, never use a reference as a path, and never leave a
   partial/half-updated cache. Owning task: Task 1 tests + Task 2/4 CLI tests.
2. **`run` target disambiguation and command resolution:** existing `dinoe run <host-ELF>`
   and `--rootfs DIR PROGRAM` behavior/errors stay unchanged; `run <image>` resolves only
   cached canonical image references, default command `/bin/sh`, bare commands via a fixed
   guest PATH or explicit `--env PATH=...` (never host env), missing commands get a hint,
   and image runs never mutate the cache or leak host env/time/network. Host-mode
   classification is explicit: `--rootfs` set, non-UTF-8 target, filesystem entry exists
   at target, absolute path, path starting with `.`, or target ending `.elf`; otherwise a
   valid OCI reference is image mode (so `docker.io/library/alpine:3.22` works) and an
   invalid reference falls through to the existing host-program error. Owning task:
   Task 2 CLI tests.
3. **JSON/error contract and doctor determinism:** every runtime failure in a `--json`
   command writes exactly one JSON error object to stdout with no stderr, exit 1; human
   errors keep `dinoe: <message>` plus `dinoe: hint: <hint>`; clap usage errors stay exit
   2; `doctor --json` is timestamp-free/ordered, reports version/ABI/limits/network/PTY/
   cache state honestly, returns exit 1 with issues for corrupt stores, and never creates
   or repairs state. Owning task: Task 4 tests.
4. **Syscall ABI/snapshot boundary:** `flock` validates fd before operation
   (`EBADF`/`EINVAL`), accepts `LOCK_SH|LOCK_EX|LOCK_UN` with optional `LOCK_NB`, never
   blocks and stores no state; `statfs`/`fstatfs` write the exact 120-byte arm64 layout
   with deterministic limits-derived values and `EFAULT`/`EBADF`/`ENOENT` semantics; no
   serialized struct changes and snapshot v15 roundtrips still hold. Owning task: Task 3
   tests (ABI, kernel, core snapshot, guest fixture, CLI, fuzz seeds).
5. **Version/ABI/docs drift and stale artifacts:** 131-syscall claim appears only where
   current (historical sections stay historical); WASM ABI stays 9/73 exports; all old
   fixtures/differentials/bench harnesses still validate; new docs (`llms.txt`,
   quickstart, skill) do not claim PTY/session/DNS/live-snapshot capability; raw evidence
   matches committed commands; clean tree after commit; CI runs recorded. Owning tasks:
   Task 5/6.

---

### Task 1: Content-addressed image cache in `dinoe-control`

**Files:**
- Create: `crates/dinoe-control/src/fsutil.rs` (move existing private bounded/atomic
  store helpers unchanged in behavior; `store.rs` imports them)
- Create: `crates/dinoe-control/src/image.rs`
- Modify: `crates/dinoe-control/Cargo.toml` (add `dinoe-oci = { workspace = true, features = ["registry"] }`)
- Modify: `crates/dinoe-control/src/lib.rs` (modules, re-exports, new `ControlError`
  variants, image constants)
- Test: `crates/dinoe-control/tests/image_cache_contract.rs`

**Interfaces:**
- Constants in `dinoe-control`:
  `IMAGES_DIR = "images"`, `IMAGE_REFS_FILE = "refs.json"`,
  `IMAGE_MANIFEST_DIR = "manifests/sha256"`, `IMAGE_BLOB_DIR = "blobs/sha256"`,
  `IMAGE_FORMAT: u32 = 1`, `IMAGE_ARCHITECTURE: &str = "linux/arm64"`,
  `MAX_IMAGE_REFS: usize = 1024`, `MAX_IMAGE_REFS_BYTES: usize = 512 * 1024`,
  `MAX_IMAGE_MANIFEST_BYTES: usize = 16 * 1024`,
  `MAX_IMAGE_LICENSE_BYTES: usize = 256`.
- `pub struct ImageStore { root: PathBuf }` (`root` is the existing store root;
  images live under `root/images`) with:
  - `pub fn new(root: impl Into<PathBuf>) -> Self`
  - `pub fn root(&self) -> &Path`
  - `pub fn put(&self, reference: &str, image: FilesystemImage, provenance: ImageProvenance) -> Result<ImageInfo, ControlError>`
  - `pub fn get(&self, reference: &str) -> Result<CachedImage, ControlError>`
  - `pub fn info(&self, reference: &str) -> Result<ImageInfo, ControlError>`
  - `pub fn ls(&self) -> Result<Vec<ImageInfo>, ControlError>`
  - `pub fn references(&self) -> Result<Vec<(String, String)>, ControlError>` (validated sorted ref/digest index without loading manifests)
  - `pub fn rm(&self, reference: &str) -> Result<String, ControlError>` (canonical removed reference; works even if content is corrupt/missing)
- `#[derive(Debug, Clone, PartialEq, Eq)] pub struct CachedImage { pub info: ImageInfo, pub image: FilesystemImage }`
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "camelCase")] pub struct ImageInfo { pub reference: String, pub manifest_digest: String, pub rootfs_digest: String, pub architecture: String, pub provenance: ImageProvenance }`
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "camelCase", deny_unknown_fields)] pub struct ImageProvenance { pub source: ImageSource, #[serde(skip_serializing_if = "Option::is_none")] pub reference: Option<String>, #[serde(skip_serializing_if = "Option::is_none")] pub license: Option<String> }`
- `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "kebab-case")] pub enum ImageSource { OciRegistry, OciLayout, Rootfs }`
- New `ControlError` variants:
  - `ImageNotFound(String)` → `"image {0:?} not found in cache"`
  - `InvalidImageReference { reference: String, message: String }` → `"invalid image reference {reference:?}: {message}"`
  - `InvalidImageMetadata(String)` → `"invalid image metadata: {0}"`
  - `ImagePinConflict { reference: String, existing: String, incoming: String }` → `"digest-pinned image {reference:?} already resolves to {existing}, refusing to replace with {incoming}"`
  - `CorruptImageStore(String)` → `"corrupt image store: {0}"`
- References: canonicalized via `dinoe_oci::ImageReference::parse`; stored/reported canonical
  (`alpine` → `docker.io/library/alpine:latest`). `ImageStore` methods canonicalize input
  and exact-match canonical keys. Digest-pinned refs (`@sha256:...`) are accepted only for
  `ImageSource::OciRegistry`; local sources reject them. A digest-pinned ref mapping to a
  different manifest digest (or any local provenance change) returns `ImagePinConflict`.
- On-disk formats (compact deterministic JSON, strict `deny_unknown_fields`):
  - `images/refs.json`: `{"format":1,"refs":[{"reference":"<canonical>","digest":"sha256:<64hex>"}]}`
    sorted strictly ascending by canonical reference; duplicates/unsorted/non-canonical
    refs/bad digests are corrupt.
  - `images/manifests/sha256/<hex>.json`:
    `{"format":1,"architecture":"linux/arm64","rootfs":"sha256:<64hex>","provenance":{...}}`;
    digest is SHA-256 of the exact manifest bytes and verified on every read.
  - `images/blobs/sha256/<hex>`: canonical `FilesystemImage::encode` v3 bytes; digest is
    SHA-256 of the blob bytes and verified on every `get`; decoded, validated with
    `Limits::default()`, and rejected unless re-encoding equals the stored bytes.
- Validation: use `dinoe_oci::model::sha256_hex` (no extra sha2 dep);
  `FilesystemImage::validate(&Limits::default())` before encoding; bounded reads via
  `fsutil::read_bounded` (`O_NOFOLLOW|O_NONBLOCK` + opened-descriptor checks on Unix);
  every directory component of `images`, `manifests`, `blobs` and their `sha256` children
  is validated/created component-wise as a real dir; missing dirs are empty cache for `ls`,
  not found for `get/info/rm`, created only by `put`. Provenance: registry source
  requires `reference == Some(canonical cache ref)`; rootfs forbids `reference`; layout
  allows a bounded logical OCI-style name/digest (`[A-Za-z0-9._:@+-]`, no leading `.`, `/`,
  `\`, URL scheme or drive prefix); license is 1..=256 bytes without control characters.
  `put` validates/prepares everything and checks pin conflicts before writing, writes
  content objects exclusively/idempotently with digest verification, atomically replaces
  `refs.json`, removes objects created by the call if the ref update fails, then
  best-effort prunes unreferenced regular-file objects (post-commit prune errors never
  roll back a committed ref). `rm` updates the index even for corrupt/missing content.
  The image cache is documented single-writer host state; concurrent image mutations need
  external serialization (no cross-process lock).

- [x] **Step 1: Write the failing image-cache contract tests** in
  `crates/dinoe-control/tests/image_cache_contract.rs`:
  - `image_cache_put_get_ls_rm_lifecycle_and_canonical_refs`: canonical refs
    (`alpine`, `alpine:3.22`, `alpine@sha256:<64hex>`), exact `ImageInfo` JSON/digest
    format, manifest/refs exact bytes, blob bytes == `image.encode()`, `ls` sorted,
    `get` returns identical image, idempotent re-put, `rm` returns removed info and
    empties `refs`/objects.
  - `image_cache_is_content_addressed_and_deduplicates_blobs`: two refs with the same
    image share one blob path; removing one keeps the blob/other ref usable; pin conflict
    for a digest-pinned ref mapping to different bytes with unchanged `refs.json` and no
    extra manifests/blobs.
  - `image_cache_rejects_tampering_symlinks_bad_json_and_oversize`: tampered blob and
    manifest bytes, truncated/missing blob, unknown manifest fields/bad architecture/bad
    digest/missing provenance, symlinked `images`/subdirs/refs/manifest/blob, malformed/
    unsorted/duplicate/non-canonical/oversized `refs.json`, oversized manifest → typed
    `CorruptImageStore`/`LimitExceeded` errors and no panics.
  - `image_cache_rejects_bad_refs_metadata_limits_and_preserves_no_partial_state`:
    path-like/invalid refs (`../x`, `a/b/../c`, whitespace, URL scheme, uppercase
    repository), digest-pinned local provenance, bad license (empty/control/overlong),
    invalid provenance reference, image over default limits, nonexistent ref errors;
    failed `put` leaves no blob/manifest/ref change.
  - Run `cargo test -p dinoe-control --test image_cache_contract` → expect compile/API
    failure (`ImageStore` missing).

- [x] **Step 2: Extract shared store helpers without behavior change.** Move
  `read_bounded`/`unique_temp_path`/`write_new_file`/`atomic_write_replace`/
  `exclusive_write`/`real_dir_state` into `fsutil.rs` as `pub(crate)`, keep error
  messages/order identical, add `ensure_real_dir`. Run existing
  `cargo test -p dinoe-control --test control_contract` → PASS.

- [x] **Step 3: Implement `image.rs` and exports/error variants** per Interfaces.
- [x] **Step 4: Run** `cargo test -p dinoe-control --test image_cache_contract`,
  `cargo test -p dinoe-control --test control_contract`, `cargo test -p dinoe-mcp`,
  `cargo fmt --all --check`, `cargo clippy -p dinoe-control --all-targets --locked -- -D warnings`
  → PASS, zero warnings.
- [x] **Step 5: Commit** (`feat: add content-addressed image cache store`).

### Task 2: CLI `pull`, `image ls|rm`, and cached-image `run`

**Files:**
- Create: `crates/dinoe-cli/src/images.rs`
- Modify: `crates/dinoe-cli/src/main.rs` (`mod images`, `Command::{Pull, Image}`,
  run target resolution, shared builder execution)
- Test: `crates/dinoe-cli/tests/images.rs` (new)
- Modify: `crates/dinoe-cli/tests/oci_registry.rs` (registry pull test using existing
  loopback `TestRegistry`)
- Modify: `crates/dinoe-cli/tests/control.rs` help test for `pull`/`image` (doctor added
  in Task 4)

**Interfaces:**
- Clap surface (in `images.rs`, re-exported into `main.rs`):
  - `dinoe pull <REFERENCE> [--oci <DIR> [--oci-ref <REF>] | --rootfs <DIR>] [--license <TEXT>] [--registry-allow <HOST[:PORT]>]... [--registry-allow-insecure-loopback-http] [--registry-loopback-http-endpoint] [--registry-require-digest] [--json]`
    where registry flags conflict with `--oci`/`--rootfs`, `--oci-ref` requires `--oci`,
    and `--oci` conflicts with `--rootfs`; with no local source flag the source is the
    registry. Mutating success is silent in human mode; `--json` emits `ImageInfo`.
  - `dinoe image ls [--json]`: human prints canonical references one per line sorted;
    `--json` emits `Vec<ImageInfo>`.
  - `dinoe image rm <REFERENCE> [--json]`: human silent; `--json` emits
    `{"reference":"<canonical>","removed":true}`; missing ref is an error.
- `images.rs` functions in this task return `Result<_, String>`; Task 4 converts them to
  `CliError` without changing their messages/hints:
  - `pub(crate) fn pull(args: PullArgs, store_root: &Path) -> Result<u8, String>`
  - `pub(crate) fn image_ls(args: ImageLsArgs, store_root: &Path) -> Result<u8, String>`
  - `pub(crate) fn image_rm(args: ImageRmArgs, store_root: &Path) -> Result<u8, String>`
  - `pub(crate) const DEFAULT_GUEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"`
  - `pub(crate) struct GuestCommand { pub path: String, pub args: Vec<String>, pub program: Vec<u8> }`
  - `pub(crate) fn resolve_guest_command(image: &FilesystemImage, reference: &str, command: &[String], env: &[(String, String)]) -> Result<GuestCommand, String>`
- Pull sources:
  - registry: same explicit `RegistryPolicy` construction/flags as `create --oci-image`
    with `UreqTransport`; `import_registry_empty` on the canonical ref then
    `apply_image_extras_with_devices` with empty extras (adds default `/dev` and validates);
    provenance `ImageSource::OciRegistry`, `reference: Some(canonical)`.
  - layout: `LayoutOptions { reference: args.oci_ref.clone() }` + `import_layout_empty` +
    empty extras; provenance `OciLayout`, `reference: args.oci_ref` (logical ref/digest,
    never the host path).
  - rootfs: `collect_rootfs` + `build_image_with_modes_and_devices(Some(&tree), empties,
    &limits)`; provenance `Rootfs`, `reference: None`.
  - `--license` is passed verbatim as provenance license; local sources with digest-pinned
    refs reject before reading the source with an error message that names the restriction.
- `run` resolution in `main.rs` (keep `RunArgs.program: PathBuf`, change help/value name to
  `TARGET`; document `/bin/sh` default):
  - Host program mode if `--rootfs` is present, OR target is non-UTF-8, absolute, starts
    with `.`, ends with `.elf`, OR any filesystem entry exists at the target. This
    preserves existing host ELF behavior/errors, including missing `/definitely/not/here.elf`.
  - Otherwise parse target via `ImageReference::parse`; if parsing fails treat as host
    program path (existing error). If parsing succeeds, canonicalize and load via
    `ImageStore::new(store_root).get(&canonical)`. Missing image error message names the
    canonical ref and says how to pull/list cache; other store errors surface their message.
  - Image mode: `resolve_guest_command` with `args.args`:
    - empty command list → `/bin/sh`, no args;
    - command containing `/` → that guest path (normalized/followed by `image.read_file`);
    - bare command → first regular file found by joining each absolute PATH directory
      from explicit `--env PATH=...` (last occurrence) or `DEFAULT_GUEST_PATH` with the
      command; skip empty/relative PATH entries; missing command returns an error naming
      the reference, PATH, and hint to pass an absolute path/`--env PATH=...`;
    - missing/non-regular program path returns an error with reference and path context.
    - Builder uses `.filesystem_image(cached.image)`, `.program(program)`,
      `.program_name(resolved path)`, args = command args after argv0, and injects
      `PATH=DEFAULT_GUEST_PATH` only when image mode has no explicit `PATH` env entry.
      Existing `--stdin*`, `--env`, `--file`, `--device`, identity, seed, limits,
      network-policy/timeout and JSON/human output handling remain common with host mode.
      The cache is read-only; no image or sandbox state is persisted.
  - Factor the common tail into `run_built_sandbox(builder: SandboxBuilder, ...) ->
    Result<RunResult, String>` so host and image modes share execution, pump and output
    paths.
- [x] **Step 1: Write failing CLI tests** in `tests/images.rs`:
  - `pull_rootfs_image_run_commands_and_rm_lifecycle`: rootfs with `/bin/sh` (copy of
    `argv_dump.elf`), `/bin/echo`, `/opt/tools/probe`; `pull testimg --rootfs ... --json`
    yields canonical `docker.io/library/testimg:latest`, digests, `linux/arm64`,
    provenance `rootfs` without reference; `image ls` human/JSON sorted; exact cache files
    present; `run testimg -- sh -c 'echo ok'` prints argc/argv with `argv0=/bin/sh`;
    `run testimg` default `/bin/sh`; `run testimg --stdin hi\n -- echo` runs `/bin/echo`;
    `--env PATH=/opt/tools` resolves `probe`; `--file` works on top of cached image; cache
    files equal before/after run; `image rm` JSON/human behavior; removed image run error
    mentions `dinoe pull`; host ELF run still works; bad/missing command errors; explicit
    image ref with `/` like `docker.io/library/testimg:latest` resolves from cache.
  - `pull_oci_layout_image_matches_create_byte_for_byte`: synthetic OCI layout with
    fixture `/bin/echo`; pull with `--oci/--oci-ref/--license`; run `/bin/echo`; compare
    cached blob bytes and rootfs digest with `create --oci` sandbox `fs.dinoefs` bytes
    (and same extras) and verify `--json` provenance `oci-layout` + logical ref + license;
    verify host layout path never appears in refs/manifest JSON.
  - `pull_local_digest_pin_rejected_and_failures_leave_no_state`: digest-pinned refs with
    `--rootfs`/`--oci` fail before creating cache; bad ref, missing rootfs/layout,
    malformed layout, invalid license, registry flags with local source (clap exit 2),
    `--oci-ref` without `--oci` (exit 2), oversized/unsupported layout leave no
    `images/refs.json` or partial objects.
  - In `tests/oci_registry.rs` add `pull_registry_image_runs_and_digest_pin_is_enforced`:
    serve existing fixture layout via `TestRegistry`; `pull <addr>/testimg:1 --registry-allow ... --registry-allow-insecure-loopback-http --registry-loopback-http-endpoint --json`
    caches/runs; missing allowlist yields policy error hint and no cache; digest-pinned
    pull `@<manifest digest>` verifies and caches; digest-pinned cache conflict behavior
    is covered in Task 1 and checked here as no partial state.
  - Update `help_lists_control_verbs_and_store_flag` to require `pull` and `image` (doctor
    in Task 4); `dinoe pull --help`, `dinoe image --help`, `dinoe image ls --help` succeed.
  - Run `cargo test -p dinoe-cli --test images` → expect failure (unknown command/types).

- [x] **Step 2: Implement `images.rs`, CLI command wiring and run resolution** per
  Interfaces. Reuse existing helpers (`resolve_store`, `read_regular_file_bounded`,
  `parse_env_entries`, `emit_json_line`) without breaking existing tests.
- [x] **Step 3: Run** all CLI test targets (`cargo test -p dinoe-cli`) and
  `cargo clippy -p dinoe-cli --all-targets --locked -- -D warnings` → PASS.
- [x] **Step 4: Commit** (`feat: add image pull/list/remove and cached-image run`).

### Task 3: Deterministic `flock`, `statfs`, `fstatfs` compatibility syscalls

**Files:**
- Create: `crates/dinoe-abi/src/flock.rs`, `crates/dinoe-abi/src/statfs.rs`
- Modify: `crates/dinoe-abi/src/{lib.rs,sysno.rs}`
- Modify: `crates/dinoe-kernel/src/sys.rs`
- Create: `guest/programs/flockfs.c`, `guest/fixtures/flockfs.elf` (zig-built, own source)
- Test: `crates/dinoe-abi/tests/abi_contract.rs`
- Test: `crates/dinoe-kernel/tests/kernel_contract.rs`
- Test: `crates/dinoe-core/tests/compat_syscalls_contract.rs` (snapshot round-trip/output)
- Test: `crates/dinoe-cli/tests/cli.rs` (new fixture run test)
- Modify: `fuzz/seeds/{sandbox,elf}/flockfs.elf`, `fuzz/seeds/README.md`

**Interfaces:**
- `dinoe_abi::flock`: `LOCK_SH: u32 = 1`, `LOCK_EX: u32 = 2`, `LOCK_NB: u32 = 4`,
  `LOCK_UN: u32 = 8` (Linux UAPI `flock(2)` values).
- `dinoe_abi::statfs`: `STATFS_SIZE: usize = 120`, `TMPFS_MAGIC: u64 = 0x0102_1994`,
  `STATFS_BSIZE: u64 = 4096`, `STATFS_NAMELEN: u64 = 255`.
- `Sysno` adds `Flock = 32`, `Statfs = 43`, `Fstatfs = 44` with docs (`flock(2)` advisory
  operations accepted without cross-process exclusion; `statfs(2)`/`fstatfs(2)`
  deterministic synthetic stats), `from_u64`/`name` arms, and
  `pub const SYSCALL_COUNT: usize = 131;`.
- Kernel handlers (no serialized state changes; snapshot v15 remains exact):
  - `sys_flock(args)`: `fd = u32::try_from(args[0])`, validate active process fd exists
    first (`EBADF`), `op = args[1] as u32`, base `op & !LOCK_NB` must be `LOCK_SH`,
    `LOCK_EX` or `LOCK_UN` else `EINVAL`; returns 0 immediately for all valid operations
    including `LOCK_NB` (deterministic advisory no-op: no blocking, no exclusion between
    guest processes, no lock table; compatible with single-process offline `apk`).
  - `sys_statfs(args, mem)`: read path via `read_path` (`EFAULT` on unmapped/bad pointer),
    empty → `ENOENT`, resolve via `resolve_at(AT_FDCWD, &raw, true)` (follows symlinks,
    `ENOTDIR`/`ELOOP`/`ENOENT` as resolver returns), require existing node via
    `path_node_info` (proc paths supported like `newfstatat`), then write stats.
  - `sys_fstatfs(args, mem)`: validate `fd = u32::try_from(args[0])` in active process
    (`EBADF`), then write stats.
  - `encode_statfs(&self) -> [u8; 120]` exact arm64 `struct statfs` layout:
    offsets 0 `f_type`, 8 `f_bsize`, 16 `f_blocks`, 24 `f_bfree`, 32 `f_bavail`,
    40 `f_files`, 48 `f_ffree`, 56 `f_fsid[2]` (i32 pair `[0x64696e6f, 1]`),
    64 `f_namelen`, 72 `f_frsize`, 80 `f_flags` (0), 88..120 `f_spare[4]` zeros.
    Deterministic values from current limits/state: `f_type = TMPFS_MAGIC`,
    `f_bsize = f_frsize = 4096`, `f_blocks = limits.max_fs_bytes.div_ceil(4096)`,
    `used = fs.total_bytes().div_ceil(4096).min(f_blocks)`, `f_bfree = f_bavail =
    f_blocks - used`, `f_files = limits.max_files.saturating_add(1)` (root counts as one
    inode), `f_ffree = f_files.saturating_sub(fs.entry_count().saturating_add(1))`,
    `f_namelen = 255`. Memory write failure → `EFAULT` with no state mutation.
- Guest fixture `guest/programs/flockfs.c` (built with same COMMON_FLAGS as
  `guest/build.sh`: `zig cc -target aarch64-linux-musl -nostdlib -static -O2 -g0
  -ffreestanding -fno-builtin -fno-stack-protector -fno-vectorize -fno-slp-vectorize
  -fno-asynchronous-unwind-tables -fno-unwind-tables -mgeneral-regs-only
  -mbranch-protection=none -mno-outline-atomics -Wl,-e,_start -Wl,--build-id=none
  -Wl,-z,noexecstack`): creates `/tmp/flock.lock`, calls the three syscalls and error
  cases, prints exact deterministic lines and exits 0 only if all predicates hold:
  ```
  flock_ex=0
  flock_sh=0
  flock_un=0
  flock_nb=0
  flock_bad_op=-22
  flock_bad_fd=-9
  fstatfs=0
  fstatfs_fields=1
  statfs_root=0
  statfs_fields=1
  statfs_file=0
  statfs_missing=-2
  statfs_fault=-14
  fstatfs_bad_fd=-9
  fstatfs_fault=-14
  ```
- Fuzz seeds: copy `flockfs.elf` into `fuzz/seeds/sandbox/` and `fuzz/seeds/elf/`
  (seed corpus covers arbitrary ELF/mutated fixture execution through the new syscall
  handlers); update `fuzz/seeds/README.md` provenance rows. No serialized format or
  snapshot seed changes.
- [x] **Step 1: Build the fixture and write failing tests first.**
  - Add `guest/programs/flockfs.c`, compile only the new fixture with zig, verify output
    under the still-unpatched engine fails with `ENOSYS`/nonzero (`dinoe run guest/fixtures/flockfs.elf`).
  - Add raw-number kernel tests (`h.sys_raw(32, ...)`, `43`, `44`) in
    `crates/dinoe-kernel/tests/kernel_contract.rs`:
    - `flock_is_a_bounded_advisory_compatibility_syscall`: valid ops return 0 (including
      `LOCK_NB`, stdin fd), bad op/`LOCK_NB` alone/unknown bits → `EINVAL`, bad fd → `EBADF`
      (and EBADF precedence when both invalid), no unsupported syscalls recorded.
    - `statfs_and_fstatfs_encode_deterministic_arm64_stats`: success on `/` and a regular
      file, exact 120-byte field decode and all offsets/zeros/fsid, blocks/files/free values
      derived from default limits + current `fs.total_bytes()`/`entry_count()`, file
      creation reduces `f_ffree` and growth reduces `f_bfree`, `ENOENT` (missing/empty
      path), `EFAULT` (bad path/buffer pointers), `EBADF` for `fstatfs`, `ENOTDIR` via
      bad parent path, proc path succeeds if existing, no unsupported syscalls recorded.
  - Add ABI tests: syscall numbers/names/count `SYSCALL_COUNT == 131`, constant values.
  - Add core integration test using `flockfs.elf`: run fixture, snapshot (assert header
    version 15), restore, run again, identical output and snapshot bytes; no new
    serialized fields.
  - Add CLI test in `tests/cli.rs` running `flockfs.elf` human and `--json` (exact stdout,
    status exited 0, `unsupportedSyscalls: []`).
  - Run the tests and confirm they fail because syscalls return `ENOSYS`/wrong output.
- [x] **Step 2: Implement ABI constants/variants and kernel handlers** per Interfaces.
- [x] **Step 3: Re-run** `cargo test -p dinoe-abi -p dinoe-kernel -p dinoe-core -p dinoe-cli`
  → PASS; run the compiled fixture via release CLI later.
- [x] **Step 4: Add fuzz seeds** and update seeds README; commit
  (`feat: add deterministic flock/statfs/fstatfs compatibility syscalls`).

### Task 4: Typed errors, JSON error contract, hints and `dinoe doctor`

**Files:**
- Create: `crates/dinoe-cli/src/error.rs`
- Create: `crates/dinoe-cli/src/doctor.rs`
- Modify: `crates/dinoe-cli/src/main.rs` (`mod error; mod doctor;`, handlers return
  `CliError`, JSON/human error emission, run report hints, doctor command)
- Modify: `crates/dinoe-cli/src/images.rs` (return `CliError`; mapping/hints)
- Modify: `crates/dinoe-cli/Cargo.toml` (add `dinoe-abi = { workspace = true }`)
- Modify: `crates/dinoe-cli/tests/control.rs` help test to include `doctor`
- Test: `crates/dinoe-cli/tests/diagnostics.rs` (new)

**Interfaces:**
- `error.rs`:
  - `pub(crate) struct CliError { pub(crate) kind: &'static str, pub(crate) message: String, pub(crate) hint: Option<String> }` with
    constructors `new(kind, message)`, `invalid_input`, `not_found`, `with_hint`, and
    conversions `from_control(ControlError)`, `from_oci(OciError)`,
    `from_core(dinoe_core::Error)`; `impl From<String> for CliError` maps to
    `("internal", message)` unless replaced by explicit mapping at call sites.
  - Stable kinds: `"invalid_input"`, `"not_found"`, `"conflict"`, `"corrupt_store"`,
    `"limit_exceeded"`, `"io"`, `"policy"`, `"invalid_image"`, `"execution"`, `"internal"`.
    Mapping: `ControlError::{InvalidName,InvalidIdentity,InvalidImageReference,InvalidImageMetadata}`
    → `invalid_input`; `NotFound/SnapshotNotFound/ImageNotFound/ProgramNotFound` →
    `not_found`; `AlreadyExists/SnapshotExists/ImagePinConflict` → `conflict`;
    `InvalidManifest/CorruptImage/CorruptStore/CorruptImageStore` → `corrupt_store`;
    `LimitExceeded` → `limit_exceeded`; `HostIo/StoreIo` → `io` (`HostIo` NotFound →
    `not_found`); `Core` → `from_core` (`LimitExceeded` → `limit_exceeded`, `Elf`/
    `Interpreter` → `execution`, other core errors → `invalid_input`); `OciError::Reference`
    → `invalid_input`, `Policy` → `policy` (hint to pass `--registry-allow ...` and
    loopback flags), `LimitExceeded` → `limit_exceeded`, other OCI import errors →
    `invalid_image`.
  - JSON error line:
    `{"status":"error","error":{"kind":"<kind>","message":"<message>","hint":"<hint>"}}`
    with `hint` omitted when absent; exactly one line on stdout, nothing on stderr, exit 1
    for runtime errors when the invoked command has `--json`. Human mode:
    `dinoe: <message>\n` and, if present, `dinoe: hint: <hint>\n` on stderr, exit 1.
    Clap parse/usage errors stay clap text on stderr with exit 2 (documented exception).
  - Context hints (set where errors arise):
    - missing cached image: pull with `dinoe pull <REF> --rootfs <DIR>` or `--oci <DIR>`,
      or an allowlisted registry; list cached images with `dinoe image ls`;
    - missing host program/rootfs: mention cached image workflow and checking the path;
    - missing sandbox/program/snapshot: `dinoe ls`, `dinoe create`, `dinoe snap <name> --list`;
    - corrupt store/image cache: run `dinoe doctor --json`; remove/recreate the affected entry;
    - library/registry policy: explicit allowlist/loopback flags;
    - limit exceeded: reduce preloaded input sizes/file counts.
- `main.rs`:
  - Dispatch returns `Result<u8, CliError>`; detect `json` requested for each command
    before consuming cli; on `Err` call shared reporter. All existing handler error paths
    preserve their message text (tests check substrings) while gaining typed kinds/hints.
    `resolve_store`, `open_store`, `read_regular_file_bounded`, `read_stdin`,
    `parse_env_entries`, `parse_device_spec`, `load_host_file`, builder `.build()`/
    `run_with_network`, network policy creation and `collect_rootfs` map to appropriate
    kinds/hints.
  - `JsonReport` gains `#[serde(skip_serializing_if = "Option::is_none")] hint: Option<&'static str>`;
    set for `StepLimit` (`"rerun with a larger --max-steps"`) and `NetworkWait`
    (`"ensure the host network pump is active (CLI run --net-allow ...)"`). Human
    `emit_human` prints the same `dinoe: hint: ...` line after step-limit/network-wait
    diagnostics.
- `doctor.rs`:
  - `dinoe doctor [--json]` (global `--store` applies), read-only (never creates dirs).
  - Report struct serialized camelCase:
    ```
    {
      "ok": bool,
      "version": env!("CARGO_PKG_VERSION"),
      "wasmAbi": 9,
      "snapshotVersion": 15,
      "syscalls": 131,
      "limits": {maxGuestPages,maxOutputBytes,maxFsBytes,maxFileBytes,maxFiles,
                 maxProcesses,maxPipes,maxThreads,maxEventfds,maxEpolls,maxTimerfds,
                 maxSockets,maxPosixTimers},
      "network": {"defaultPolicy":"deny","hostMediated":true,
                  "literalIpRules":["tcp","udp","tcp-inbound","udp-inbound"],
                  "guestDns":false,"ambientProxy":false},
      "pty": {"supported":false,"guestPty":false,"devPts":false,"termios":false,
              "persistentSessions":false,
              "reason":"PTY/devpts/termios and persistent sessions are planned for M4a2"},
      "store": {"root":"<resolved path>","sandboxes": N},
      "images": {"count": N, "hasShell": bool,
                 "references": [{"reference":"...","manifestDigest":"...",
                                 "rootfsDigest"/"architecture"/"provenance" (optional),
                                 "hasShell": bool, "ok": bool}]},
      "issues": [{"kind":"...","message":"...","hint":"..."(optional)}]
    }
    ```
    `syscalls` uses `dinoe_abi::sysno::SYSCALL_COUNT`; `snapshotVersion` uses
    `dinoe_core::SNAPSHOT_VERSION`; limits from `Limits::default()`.
    Implementation checks `SandboxStore::ls()` (sorted entry names) for valid
    sandboxes/count, then `ImageStore::references()` and `ImageStore::get()` per
    reference (deep digest/decode/canonical-v3 verification and `/bin/sh` check via
    `image.read_file("/bin/sh").is_some()`); a corrupt ref is reported in `issues` with
    `ok:false` instead of hiding healthy refs or blocking `dinoe image rm <ref>`. Errors
    are collected deterministically (sorted store, image index, sorted refs). `ok` is
    `issues.is_empty()`. Exit 0 when ok, 1 when issues (report still printed). Human mode
    prints version/syscalls/snapshot, store root, network/PTY lines, image refs + shell
    flag, and issues with hints.
- [x] **Step 1: Write failing `tests/diagnostics.rs`**:
  - `doctor_json_reports_honest_deterministic_capabilities`: fresh store `doctor --json`
    exit 0, stderr empty, exact key/value checks (ok true, version matches `dinoe --version`,
    wasmAbi 9, snapshotVersion 15, syscalls 131, all default limits, network/pty honest,
    store sandboxes 0, images count 0/hasShell false/references [], issues []); repeat run
    byte-identical. After rootfs pull with `/bin/sh`, images count 1, canonical ref,
    hasShell true, per-ref digest/shell fields; `doctor` human output contains summary;
    `doctor` never creates store dirs (fresh nonexistent store remains absent).
  - `doctor_detects_corrupt_cache_and_store_with_issues`: tamper cached image blob and
    sandbox manifest; `doctor --json` exits 1 with one JSON object on stdout, stderr
    empty, `ok:false`, deterministic issue entries with kinds/messages/hints (no
    timestamps); human `doctor` exits 1 and prints issue/hint lines.
  - `json_errors_are_single_objects_with_actionable_hints`: cases:
    `run --json /missing.elf` → `not_found` + hint; `run --json missing-image -- true` →
    `not_found` + hint mentions `dinoe pull`; `image rm --json missing` → `not_found` +
    `dinoe image ls` hint; `exec --json nosuch /bin/true` → `not_found` hint mentions
    `dinoe ls`/`dinoe create`; `snap --json` missing snapshot hint; `create --json Bad`
    → `invalid_input`; bad `--env`; corrupt store exec; `run --json fault.elf spin
    --max-steps 10` stays a `step_limit` report (not error object) with `hint` mentioning
    `--max-steps`; all error JSON cases exit 1 with one stdout JSON line and empty stderr.
    Human mode missing image/host path shows original `dinoe: ...` line plus `dinoe: hint:`
    line; step-limit human output includes hint; `doctor --help` succeeds.
  - Check existing CLI/control tests for exact stderr assertions; only additive hint
    lines may change output (message substrings preserved).
- [x] **Step 2: Implement `error.rs`, refactor handlers/images, add `doctor.rs`** per
  Interfaces.
- [x] **Step 3: Run** `cargo test -p dinoe-cli` (all targets), `cargo test -p dinoe-mcp`,
  fmt/clippy → PASS, zero warnings.
- [x] **Step 4: Commit** (`feat: add typed JSON errors, hints and dinoe doctor`).

### Task 5: Version bump, time-to-first-task benchmark, gap battery refresh and agent docs

**Files:**
- Modify: `Cargo.toml`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `Cargo.lock`,
  `sdk/typescript/package.json` (version `0.17.0` → `0.18.0`)
- Create: `bench/m4a1_dx_harness.py`, `bench/run_m4a1_dx.py`, `bench/test_m4a1_dx.py`
- Create: `bench/results/raw/m4a1_dx.json` (generated by harness)
- Modify: `bench/results/raw/gap_probes.json` (re-run), `bench/README.md`
- Create: `llms.txt`, `docs/agent-quickstart.md`, `skills/dinoe-sandbox/SKILL.md`
- Create: `docs/research/2026-12-25-m4a1-image-cache-compat.md`
- Modify: `docs/research/2026-12-25-m4a-comparative-gap-study.md` (post-M4a1 update note +
  matrix status), `docs/research/2026-12-25-phase0-comparison-and-roadmap.md` (M4a status
  pointer), `README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (add §29
  M4a1 addendum + top status line)

**Interfaces:**
- `bench/m4a1_dx_harness.py` pure helpers (stdlib only) with tests in
  `bench/test_m4a1_dx.py`: `decode_run_json(bytes)` validating the `RunResult` JSON shape
  and returning decoded stdout/stderr; `summarize_durations(values_ms)` requiring ≥1
  finite non-negative value and returning `{runs, minMs, medianMs, maxMs}`;
  `validate_payload(payload)` checking required metadata/checks, exact expected outputs
  (`hello from dinoe\n`, `ok\n`), deterministic repeats and matching digests (no host
  temp path leakage).
- `bench/run_m4a1_dx.py`:
  - Prerequisites: `target/release/dinoe`, pinned `target/phase1/alpine-rootfs` matching
    `run_agent_workloads.EXPECTED_ROOTFS`/has `bin/sh` + `bin/busybox`; temp store under
    `target/phase2/m4a1-dx-*` removed in `finally`.
  - Steps timed with `time.perf_counter_ns`: `dinoe pull alpine:3.22.8 --rootfs <ROOTFS> --json`
    (record cache reference/digests/blob bytes/pull ms), `dinoe doctor --json` (checks ok,
    image/shell), 10x noop `dinoe run guest/fixtures/hello.elf`, 10x cached
    `dinoe run alpine:3.22.8 -- sh -c 'echo ok'` (first-run separately), 10x manual
    `dinoe run --rootfs <ROOTFS> <ROOTFS>/bin/busybox -- sh -c 'echo ok'`; plus one
    `--json` run verifying `unsupportedSyscalls=[]` and exact stdout. Validate every run
    exit 0, stderr empty, exact output; require no host temp/store paths in payload
    (sanitize/display placeholders). Exit nonzero on any mismatch. Raw output
    `bench/results/raw/m4a1_dx.json` with timestamp/host/git/dinoe/rootfs digests like
    `run_gap_probes.py`, script sha256, commands, durations, hashes and checks.
  - Run `python3 -m unittest bench/test_m4a1_dx.py -v` and
    `python3 bench/run_m4a1_dx.py` after release build; inspect output and commit raw
    JSON only.
- Gap battery: build release `dinoe`; run `python3 bench/run_gap_probes.py` (Docker/msb
  prerequisites as before; clean up); verify `bench/results/raw/gap_probes.json` updated;
  inspect `dinoe_cli` `package_offline` (must no longer report unsupported `[32,44]`;
  record actual new `apk` output honestly, e.g. next error or missing apk file) and
  special probes; update gap-study note and `bench/README.md` with actual result; run
  `python3 -m unittest bench/test_gap_probes.py -v` and
  `python3 bench/aggregate.py` (sanity).
- Agent docs:
  - `llms.txt`: concise repo map, quickstart with build/pull/run/doctor, deterministic
    and security boundary summary, explicit current limitations (no guest DNS/ambient
    network; no PTY/persistent sessions/streaming; no live `.dinoesnap` CLI/MCP artifact;
    no x86-64; Docker/OCI config runtime fields ignored), links to README/quickstart/
    skill/spec/gap study; only claims implemented/tested behavior.
  - `docs/agent-quickstart.md`: host-side workflow (build release, `dinoe doctor --json`,
    `dinoe pull` local rootfs/OCI layout or allowlisted registry with loopback test
    flags, `dinoe image ls/rm`, `dinoe run <image> -- <cmd>`, `--json` error handling with
    kind/message/hint, limits/network defaults, cleanup/temp store, troubleshooting);
    explicit non-goals and security notes (don't expose host secrets, default deny, no
    PTY yet).
  - `skills/dinoe-sandbox/SKILL.md`: frontmatter (`name: dinoe-sandbox`, accurate
    description) + stepwise instructions/guardrails mirroring the verified CLI.
  - `docs/research/2026-12-25-m4a1-image-cache-compat.md`: scope, architecture and
    on-disk formats, threat-model delta, syscall ABI facts/semantics/deviations, measured
    DX results table, gap probe before/after, test/gate evidence (leave final gate
    numbers/CI links to Task 6 then fill with actual measured results).
  - `README.md`: current status/version 0.18.0/131 syscalls/WASM ABI 9/snapshot v15;
    quickstart with `pull`/`run`/`doctor`; new CLI command rows and error schema/hints;
    image cache layout/validation/provenance/digest pins; syscall additions and explicit
    `flock` no-exclusion/`statfs` synthetic-stat semantics; updated known gaps (network
    provisioning/PTY/live-snapshot/x86-64 remain); update verified-local and CI sections
    only with measured numbers/links.
  - Spec addendum §29 authoritative: all interfaces/formats/schemas/semantics/limits/
    threat model/version matrix; update top status line.
  - Update gap study matrix/§5.1 with a dated post-M4a1 note that 32/44 are implemented
    and gap battery changed accordingly, preserving historical pre-M4a1 measurements as
    historical.
- [x] **Step 1: Write harness tests first** (`bench/test_m4a1_dx.py`), run and watch fail
  (missing module).
- [x] **Step 2: Implement harness/runner**, bump versions, regenerate lockfiles
  (`cargo check --workspace` updates root lock; `cargo check --manifest-path fuzz/Cargo.toml`
  updates fuzz lock; verify Bun lock consistent), build release, run tests/harness.
- [x] **Step 3: Run gap battery** and inspect/record exact new package output.
- [x] **Step 4: Write docs/agent surfaces/research/spec/README** with measured numbers
  only; check no fabricated values.
- [x] **Step 5: Commit** (`feat: add M4a1 DX benchmarks, agent docs and 0.18.0 versioning`).

### Task 6: Full verification, fresh review, delivery and CI record

**Files:**
- Update: `docs/superpowers/plans/2026-12-25-m4a1-image-cache-run-doctor.md`
  (checkboxes + verification ledger)
- Update after CI: `docs/research/2026-12-25-m4a1-image-cache-compat.md`, `README.md`,
  `bench/README.md` (CI run links/dates only where appropriate)

- [x] **Step 1: Local gates (in clean temp logs, no warnings).**
  - `./scripts/check-unsafe-policy.sh`; `python3 scripts/check-fuzz-sha2-soft.py`; `python3 scripts/check-wasm-abi.py <release-wasm>`
  - `cargo fmt --all --check`; fuzz workspace fmt check
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`
  - `cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`
  - `cargo test --workspace --locked` (all prior tests + new tests, zero failed/ignored)
  - MSRV: `cargo +1.87.0 check --workspace --all-targets --locked`
  - cargo-deny root + fuzz (`target/tools/cargo-deny` local binary, `-D warnings`)
  - Release WASM build + exact 0 imports/73 exports script; release CLI build; CLI smoke
    (`run guest/fixtures/hello.elf` = `hello from dinoe`); Miri
    `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib`
  - Fuzz workspace fmt/clippy + `FUZZ_TOOLCHAIN=nightly-2026-07-02 FUZZ_RUNS=16 ./fuzz/run.sh smoke`
    (8 targets, new seeds included)
  - Python: `python3 -m py_compile bench/m4a1_dx_harness.py bench/run_m4a1_dx.py`,
    `python3 -m unittest bench/test_gap_probes.py bench/test_m4a1_dx.py -v`
  - Bun: build SDK WASM embed (`bun run scripts/build.ts --skip-cargo` after release WASM),
    `bun run typecheck`, `bun test`
  - Bench sanity: `python3 bench/aggregate.py`; verify `bench/results/raw/m4a1_dx.json`
    and `gap_probes.json` still validate against expected metadata/output checks.
  - Check clean tree of generated artifacts (`git status --short`), no new third-party
    binaries/rootfs, no warnings in logs.
- [x] **Step 2: Fresh read-only review** (fresh reviewer subagent or equivalent) against
  the spec/gap study/plan: verify cache security/atomicity, CLI compatibility/JSON/doctor
  contract, syscall layout/behavior and snapshot v15/ABI 9 invariants, docs evidence and
  tests. Fix findings with tests first, rerun affected/full gates.
- [x] **Step 3: Commit and push `main`**; watch GitHub Actions (`msrv`, `rust-and-sdk`,
  `dependency-policy`, `miri` x86_64+arm64, `fuzz-smoke`) until all green. Record run
  URLs/IDs and final test counts/hashes in the plan/research/README verification follow-up.
- [x] **Step 4: Docs verification follow-up commit** (CI links, measured final numbers,
  ledger); push; watch docs-only CI green; confirm `git status` clean.

## Verification ledger

- Implementation commits: `c91516d` image cache store, `65527df` CLI image commands/cached
  run, `793caf5` compatibility syscalls, `5430c54` typed JSON errors/hints + doctor,
  `63a6633` version 0.18.0/docs/bench scripts + review hardening, `45d26ed` clean-tree
  refreshed gap probes raw, plus this raw DX/docs verification commit.
- Local gates passed 2026-12-26 (logs `target/m4a1_gates_stage1.log`,
  `target/m4a1_gates_stage2.log`, `target/m4a1_gates_stage3.log`, ignored; all commands
  run with `set -e` or verified individually after a fuzz-lock refresh):
  - unsafe policy, sha2-soft fingerprint, root+fuzz fmt, native+WASM+fuzz clippy
    `-D warnings`: clean.
  - `cargo test --workspace --locked`: **583 passed, 0 failed, 0 ignored across 74
    test binaries/doc-test suites** (560 prior + 23 new/expanded M4a1 cache/CLI/doctor/
    syscall/hardening regression tests); MSRV `cargo +1.87.0 check --workspace
    --all-targets --locked`: clean.
  - `cargo-deny` root + fuzz (`-D warnings`): clean; release WASM **1,587,888 bytes**
    sha256 `854a6bf0114d38003e9a5167cb2706a9417ebc510b76dbac2ac96389108109ac`, ABI check
    **0 imports / 73 exports**; release CLI `dinoe 0.18.0` 6,004,640 bytes sha256
    `1473c86253e1d3c39d3681c9c513025e784f80685e85091c356c2500b18a37f7`, CLI smoke
    `hello from dinoe`.
  - Miri `dinoe-wasm --lib` **8/8** (63.34 s); fuzz smoke **8/8 targets**, **3,470**
    executed inputs including new `flockfs.elf` seeds; Bun frozen install/embed/typecheck
    clean and **101 tests / 5 files pass** (control JSON-error expectation aligned);
    Python `py_compile` + **36 tests pass**; `bench/aggregate.py` and raw JSON validation
    pass.
- Clean-tree evidence (raw metadata `git_dirty:false`):
  - `bench/results/raw/gap_probes.json` (0.18.0 CLI `1473c862…`, git head `63a6633`,
    timestamp `2026-12-25T19:59:12Z`): deterministic/special checks true; literal-IP HTTP
    ok; hostname blocked; Dinoe `package_offline` records unsupported `[39, 40]`
    (`umount2`/`mount`) and apk's non-repository package warning instead of the old
    `[32, 44]` lock/database failure.
  - `bench/results/raw/m4a1_dx.json` (0.18.0 CLI `1473c862…`, git head `45d26ed`,
    timestamp `2026-12-25T19:59:23Z`, validated): pull `67.1685 ms`, first cached run
    `53.7035 ms`, 10-run cached median `49.8246 ms` (min 48.6805 / max 51.7364), noop
    host median `3.2013 ms`, manual rootfs median `14.2537 ms`; manifest
    `sha256:d2d4bef1…`, rootfs `sha256:9b3ded59…`, 8,578,361-byte blob; doctor ok with
    1 image and `/bin/sh`; JSON run `unsupportedSyscalls: []`.
- Version tests updated for 0.18.0 (`cli.rs`, `mcp_contract.rs`); SDK control test aligned
  with typed JSON errors.
- Fresh read-only review round 1 findings (all fixed with regression tests): 1 high
  (intermediate symlinked cache directories bypassed no-follow validation), 5 medium
  (rm/doctor recovery on corrupt manifests, post-commit prune errors, undocumented
  concurrent image-cache mutation semantics, path-like layout provenance, leaf
  TOCTOU/FIFO race), and 4 low (digest-pinned hint, legacy v1/v2 cache blobs, doctor
  determinism with multiple corrupt sandboxes, stale docs/raw cleanliness/untracked
  files). Fixes: component-wise no-follow directory validation/creation;
  `O_NOFOLLOW|O_NONBLOCK` opened-descriptor reads; `rm` works on corrupt/missing refs;
  `references()` + per-ref doctor issues; best-effort post-commit pruning; logical
  OCI-style provenance grammar; canonical DINOEFS v3 re-encode check; digest-pin registry
  hint; sorted sandbox entry scanning; explicit single-writer concurrency docs; statfs
  symlink/relative/loop tests.
- Round 2 read-only verification at `HEAD 619a442` confirmed all prior findings resolved
  with no new blocker/high/medium issues; three low documentation mismatches (research
  binary byte count, research added-test counts, README doctor schema row) were fixed in
  `c647561` (plus tracked raw files present, `cargo fmt --check`/`cargo metadata --locked
  --offline` clean).
- Delivery commit `c647561` pushed to `main`; GitHub Actions CI run `51841067655`
  (https://github.com/mavec-ai/dinoe/actions/runs/51841067655) completed success at
  2026-12-25T20:11:42Z on `c647561ca00e0374063535d49d70d8db649ffeb1`: jobs `msrv`,
  `rust-and-sdk` (unsafe policy, fmt, native+wasm clippy, 583 workspace tests, release
  WASM/ABI 0/73, release CLI smoke, Bun typecheck + 101 tests), `dependency-policy`,
  `miri (ubuntu-latest)`, `miri (ubuntu-24.04-arm)` and `fuzz-smoke` all succeeded.
  This docs follow-up records the review/CI run; its docs-only CI is verified green
  before final delivery.
