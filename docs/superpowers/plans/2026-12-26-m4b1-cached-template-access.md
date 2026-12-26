# M4b1 Cached Template Access Implementation Plan

**Status:** delivered; branch `m4b1-template-access` (tip
`da6e23f4248871a372298cc682c7e11e877f25c3`) merged to `main` as merge commit
`f7924451a6e39835e7e3b859aeee2d229b5c69db`; workspace/SDK **0.21.0** local
gates and clean-tree measured evidence recorded (raw `git_head 55f221c`,
timestamp `2026-12-26T12:42:26Z`, evidence commit `54e4a24`, measured docs
`8041c4a`, review docs `2439b45`/`da6e23f`); reviews closed (fresh read-only
A/B, final whole-branch Ready to merge, scoped re-review PASS); GitHub Actions
delivery run `51954091632` succeeded on `f792445` across `msrv`,
`rust-and-sdk`, `dependency-policy`, `miri` x86_64+aarch64 and `fuzz-smoke`;
docs-only follow-up CI verified green before final delivery.

**Task 6 measured gates (2026-12-26, macOS 27.3.1 arm64, clean tree `55f221c`):**
release CLI `dinoe 0.21.0` 6,735,936 bytes sha256
`e86cdcb0d6a4425115bb3c65acbeea16c30b0c6f7b24cfde898fff849130cc5d`; release
WASM 2,149,076 bytes sha256
`099fb82c9d52bf166d9f35bc6ce350d9881bd3a07941430506bb156f3f222598` (ABI 11,
0 imports, 82 exports = 79 functions + memory + 2 globals); embedded TS WASM
matches release; workspace fmt/clippy (native/wasm/fuzz), MSRV 1.87,
cargo-deny root+fuzz and ABI/unsafe/sha2 checks PASS; `cargo test --workspace
--locked` **643 passed / 0 failed / 0 ignored** across 85 suites; Bun 1.3.14
typecheck + `bun test` **115 passed / 0 failed / 11,380 expect calls / 7
files**; Python **56 tests OK** (28/8/4/6/10; standalone `test_m4b1.py` 10 OK);
Miri unfiltered `dinoe-wasm --lib` **11 passed / 0 failed / 2 ignored of 13**
on aarch64 and x86_64-unknown-linux-gnu; fuzz smoke **8/8 targets x 16 runs =
128 inputs**; raw runner once on clean tree (12.372 s, evidence commit
`54e4a24`, timestamp `2026-12-26T12:42:26Z`, `git_dirty:false`, all 10 checks
true, Python `py-ok (3, 11)\n` in 55,776,036 steps across CLI/MCP/TS, base and
overlay `fs.dinoefs` byte-identical across surfaces and cache unchanged).
**Task 5 local quick gates (historical, 2026-12-26, macOS arm64):** workspace
fmt/clippy clean; `cargo test --workspace --locked` 643 passed / 0 failed / 0
ignored across 85 suites; TS `build.ts --skip-cargo`, `typecheck` clean,
`bun test` 115 passed / 0 failed across 7 files (11,380 expect calls; existing
baseline generated WASM, release rebuild is Task 6); Python `test_gap_probes` +
`test_m4a1_dx` + `test_m4a2` + `test_m4a3` + `test_m4b1` 56 tests OK
(28/8/4/6/10). Superseded by Task 6 full gates and clean-tree evidence.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the host-verified image cache usable across CLI `create --image`, MCP `image_ls`/`sandbox_create({image})`, and TypeScript `LocalImageCache`/`LocalSandboxStore.create({image})`, plus a shared 500M-step template execution budget so cached Python templates actually run on every surface.

**Architecture:** All consumers read the existing content-addressed store cache read-only; CLI and MCP use Rust `ImageStore`/`apply_image_extras_with_devices`, while TS gets a strict host-only `LocalImageCache` reader over the same layout and a shared `host-io.ts` helper module. CLI/MCP/TS store execution paths share a 500,000,000-step template budget while core/SDK defaults remain 10,000,000. No guest syscalls, network policy, WASM ABI, snapshot format, image format or trust boundary changes.

**Tech Stack:** Rust 2024 workspace (MSRV 1.87, `#![forbid(unsafe_code)]` outside `dinoe-wasm`), clap CLI, existing `dinoe-control::ImageStore`, MCP stdio JSON-RPC, TypeScript/Bun control SDK over Node fs + WASM `FilesystemImage`, Python benchmark harness/unittest.

**Spec:** `docs/superpowers/specs/2026-12-26-m4b1-cached-template-access.md`

## Global Constraints

- Clean-room Apache-2.0 only: no copied gVisor/nixvm/microsandbox/unkernel/other source, no third-party/GPL binaries or rootfs committed; use existing own `guest/fixtures/*.elf` in tests/evidence. Pinned Docker image is used only by the host evidence runner, never committed.
- Cache layout/format stays: `images/refs.json` format 1, manifests `images/manifests/sha256/<hex>.json` format 1, blobs `images/blobs/sha256/<hex>` canonical `DINOEFS` v3; cache is **read-only** for CLI `create --image`, MCP and TS; CLI `dinoe pull` is the only provisioning writer (CLI `image rm`/best-effort prune removes cache entries). Cache is trusted-local content-addressed state (SHA-256 integrity, not authentication).
- No host paths in MCP/TS APIs/artifact metadata; MCP errors for cache/store I/O must not expose store paths; no network access by any cache reader; no guest DNS/TLS/proxy/online package install; no new guest syscalls.
- Template step budget `dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT = 500_000_000` for CLI/MCP/TS store execution defaults/caps; core/SDK `DEFAULT_STEP_LIMIT`/`DEFAULT_MAX_STEPS` stay **10,000,000**; MCP output/session/transfer/output bounds and `MAX_TOOL_SESSIONS=4` unchanged.
- Version workspace/SDK/fuzz **0.21.0**; snapshot **v17**, WASM ABI **11** (0 imports, 82 exports = 79 functions + 2 globals + memory), `DINOEFS` **v3**, sandbox manifest **2**, image manifest/index **1**, syscalls **131** unchanged. MCP tools **16 → 17** (add `image_ls`; update `sandbox_create` schema).
- Only `dinoe-wasm` may contain `unsafe`; preserve MSRV 1.87, cargo-deny root+fuzz, Miri x86_64+aarch64, fuzz smoke, ABI/unsafe/sha2 scripts. No new Rust dependencies needed unless justified.
- Stores/caches/sessions remain single-writer with no cross-process lock; MCP sessions/transfers non-durable. Docs only claim measured evidence; fresh reviews, clean-tree raw evidence, green CI and clean `HEAD == origin/main` required.

## Review Focus

1. **Strict cache reader parity:** TS `LocalImageCache` must reject exactly the corrupt cases Rust `ImageStore` rejects — symlinks/non-regular/oversized files, bad refs ordering/canonicalization/duplicates/digests, noncanonical/invalid manifests/provenance, blob digest mismatch, noncanonical image blobs — with no leaks/handle leaks or partial writes.
2. **Cross-surface byte determinism:** same cached image and same overlays produce byte-identical `fs.dinoefs` across CLI/MCP/TS; no overlay case equals cached blob bytes; non-image MCP/TS create behavior stays unchanged.
3. **Template budget effectiveness:** cached `python:3.11-alpine3.22` template must execute `python3 -S -c ...` through CLI, MCP (default `sandbox_exec`/schema max 500M), and TS `LocalSandboxStore.exec` (default 500M) without `step_limit`; explicit smaller budgets still stop deterministically; core `Sandbox`/SDK default stays 10M.
4. **Option/error/security boundaries:** `image` mutually exclusive with rootfs/OCI/registry options; empty/missing/invalid/corrupt image errors typed with helpful hints (`image_ls`/`dinoe pull`), no host path leak in MCP, no network attempted, no sandbox/cache mutation on failure.
5. **Evidence truth:** runner requires clean tree + version 0.21.0 + ABI 11/82 + embedded TS WASM matching release; real pinned Python template is pulled once via CLI, then list/create/run via CLI/MCP/TS with measured timings/hashes/checks and no fabricated fields.

---

### Task 1: Shared template step budget + CLI `create --image`

**Files:**
- Modify: `crates/dinoe-control/src/lib.rs` (add `TEMPLATE_DEFAULT_STEP_LIMIT`)
- Modify: `crates/dinoe-cli/src/main.rs` (`CLI_DEFAULT_STEP_LIMIT` alias, `CreateArgs.image`, cached-image branch)
- Modify: `crates/dinoe-cli/tests/images.rs` (new CLI tests)

**Interfaces:**
- Produces: `pub const TEMPLATE_DEFAULT_STEP_LIMIT: u64 = 500_000_000;` in `dinoe-control` (doc: bounded template execution budget used by CLI default, MCP cap/default, TS store default; core/SDK defaults stay 10M).
- CLI arg:
  ```
  /// Start from a validated cached image reference (local cache only; never pulls)
  #[arg(long = "image", value_name = "REF", conflicts_with_all = ["rootfs","oci","oci_ref","oci_image","registry_allow","registry_allow_insecure_loopback_http","registry_loopback_http_endpoint","registry_require_digest"])]
  image: Option<String>,
  ```
- `create` opens the store once before selecting the image source and for `--image` does:
  `let mut image = ImageStore::new(store.root()).get(reference)?.image; apply_image_extras_with_devices(&mut image, &files, &dirs, &devices, &symlinks, &limits)?; image`
  Existing `--oci-image`/`--oci`/`--rootfs` branches unchanged.

- [ ] **Step 1: Write failing CLI tests** in `crates/dinoe-cli/tests/images.rs` (reuse `pull_rootfs_image_...` setup patterns):
```rust
#[test]
fn create_image_uses_cache_with_overlay_parity_and_no_network() {
    // pull testimg --rootfs (existing make_rootfs with executable fixtures)
    // create base --image testimg -> exit 0; fs.dinoefs == cached blob bytes; cache files unchanged.
    // create cached-overlay --image testimg --file /etc/extra=host --dir /opt/new --symlink /opt/link=/etc/motd
    // create rootfs-overlay --rootfs root --file /etc/extra=host --dir /opt/new --symlink /opt/link=/etc/motd
    // (host file mode 0644) -> fs.dinoefs byte-identical; exec cached-overlay /bin/abi shows extra content.
    // missing image -> exit 1 not_found mentioning `dinoe image ls`/`dinoe pull`; no sandbox dir created, no images dir created on fresh store.
    // `--image` with `--rootfs` and with `--oci-image` -> clap conflict exit 2, no writes.
    // corrupt cached manifest/blob -> exit 1 corrupt_store; no sandbox created; no network fields in JSON error.
}
#[test]
fn template_step_limit_constant_is_500m() {
    assert_eq!(dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT, 500_000_000);
}
```
- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --locked -p dinoe-cli --test images create_image_uses_cache_with_overlay_parity_and_no_network`  
Expected: FAIL — unknown `--image` / constant missing.

- [ ] **Step 3: Implement**
  - Add constant in `dinoe-control/src/lib.rs`; in CLI replace literal `500_000_000` with `const CLI_DEFAULT_STEP_LIMIT: u64 = dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT;` (or direct constant import) so default `--max-steps` stays 500M.
  - Add `CreateArgs.image` with clap conflicts; add cached branch exactly as Interfaces; move `open_store` before image selection (no I/O; existing branches use same `store` for create). Use existing `CliError::from_control` for `ImageStore::get` errors; do not convert to generic errors.
  - Update help/comments distinct from `--oci-image` (cache-only vs pull).
- [ ] **Step 4: Run CLI tests**

Run: `cargo test --locked -p dinoe-cli --test images && cargo test --locked -p dinoe-cli --test control`  
Expected: all PASS; existing CLI tests unchanged.

- [ ] **Step 5: Commit**

```bash
git add crates/dinoe-control/src/lib.rs crates/dinoe-cli/src/main.rs crates/dinoe-cli/tests/images.rs
git commit -m "feat: create named sandboxes from cached images in CLI"
```

---

### Task 2: MCP `image_ls`, cached `sandbox_create`, 500M template budget

**Files:**
- Modify: `crates/dinoe-mcp/src/lib.rs` (`MAX_TOOL_STEPS`, imports, `TOOL_NAMES`, `CreateArgs.image`, `tool_image_ls`, create branch, safe error mapping, schema)
- Modify: `crates/dinoe-mcp/tests/mcp_contract.rs` (tool counts/schema/MAX_TOOL_STEPS tests as needed)
- Create: `crates/dinoe-mcp/tests/image_contract.rs`
- Create: `fuzz/seeds/mcp/image_ls.jsonl`

**Interfaces:**
- `pub const MAX_TOOL_STEPS: u64 = dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT;` (500,000,000). `sandbox_exec` default `max_steps` uses `MAX_TOOL_STEPS`; session start/send already default/validate against `MAX_TOOL_STEPS`; schema maxima automatically 500M.
- `TOOL_NAMES` appends `"image_ls"` (17 total); `tool_definitions` append matching read-only tool with empty object schema (`additionalProperties:false`), description cache read-only/no host paths/no network/pull; `sandbox_create` description/schema add optional `image` string ("Cached image reference from image_ls; local cache only, never pulls; no host paths").
- `tool_image_ls`: parse `EmptyArgs`; `ImageStore::new(self.store.root()).ls().map_err(tool_control_error)`; return `json!({"images": infos})`.
- `tool_control_error` additions:
  - `ControlError::ImageNotFound(reference)` -> `format!("image {reference:?} not found in cache; list cached images with `image_ls` or pull host-side with `dinoe pull {reference}`")`
  - `ControlError::CorruptImageStore(_)` -> `"image cache is corrupt".to_string()`
  - existing `StoreIo`/`CorruptStore`/`HostIo`/`HostEntry` mappings unchanged; all other errors `to_string`.
- `tool_sandbox_create`:
  - decode/preflight overlays unchanged (`preflight_create_files`).
  - if `args.image` is `Some(reference)`: reject empty string; `let mut image = ImageStore::new(self.store.root()).get(reference).map_err(|err| tool_control_error(&err))?.image;` build `files` tuples `(path, data.clone(), 0o644)` zipped with decoded files, dirs `(path,None)`, symlinks `(path,target)`; call `apply_image_extras_with_devices(&mut image, &files, &dirs, &[], &symlinks, &limits).map_err(|err| tool_control_error(&err))?;`.
  - if no `image`: preserve existing `FilesystemImage::new()` + manual dirs/files/symlinks loop exactly (non-image byte compatibility).
  - create/identity/seed behavior unchanged.

- [ ] **Step 1: Write failing MCP tests** in `crates/dinoe-mcp/tests/image_contract.rs` (helpers like `mcp_contract.rs`: temp store, `send`/`request`/legacy_initialize, own fixtures):
```rust
#[test]
fn image_ls_and_sandbox_create_from_cache_are_byte_identical() {
    // Seed cache via ImageStore::put("demo", image_with_pty_or_echo, ImageSource::Rootfs):
    // image_ls -> {"images":[info]} canonical reference; image_ls exact sorted with second "other".
    // sandbox_create {"name":"base","image":"demo"} -> SandboxInfo; read
    // <store>/sandboxes/base/fs.dinoefs == cached blob bytes == cache rootfs digest bytes.
    // sandbox_create {"name":"ov","image":"demo","dirs":["/opt/x"],"files":[{"path":"/etc/extra","content":"extra\n"}],"symlinks":[{"path":"/opt/link","target":"/etc/extra"}]}
    // expected = cached image clone + apply_image_extras_with_devices(... same order/defaults) -> fs.dinoefs equal.
    // non-image sandbox_create inline behavior unchanged (existing mcp tests still pass).
    // cache refs/manifest/blob bytes unchanged after all calls.
}
#[test]
fn image_errors_are_safe_and_template_budget_is_500m() {
    // missing image -> tool error text contains "not found in cache", "image_ls", "dinoe pull", no absolute store path.
    // invalid reference -> typed invalid image reference text, no panic/path.
    // tamper manifest/refs/blob -> image_ls and create -> "image cache is corrupt", no absolute store path.
    // sandbox_exec maxSteps = MAX_TOOL_STEPS+1 -> error mentions 500000000; schema max == MAX_TOOL_STEPS; constant == 500_000_000.
    // invalid/empty image field rejected; schema includes image property.
}
```
- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --locked -p dinoe-mcp --test image_contract`  
Expected: FAIL — unknown tools/field; compile may fail until tests reference `MAX_TOOL_STEPS`.

- [ ] **Step 3: Implement MCP changes + schema/tool tests**
  - Update imports (`apply_image_extras_with_devices`, `ImageStore`, etc.); set `MAX_TOOL_STEPS = dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT`; remove unused `DEFAULT_STEP_LIMIT` import if no longer used; update `sandbox_exec` default to `MAX_TOOL_STEPS`.
  - Add `image_ls` to dispatch and `TOOL_NAMES`; add `CreateArgs.image`; implement `tool_image_ls` and image branch; update `tool_control_error`.
  - Update existing `mcp_contract.rs`/`snapshot_contract.rs` tool count/schema assertions (17) and any hardcoded 10M/16 expectations; keep tests data-driven where possible.
  - Add `fuzz/seeds/mcp/image_ls.jsonl` (legacy initialize, initialized, `tools/call image_ls`, `tools/call sandbox_create` with missing image) under 64 KiB.
- [ ] **Step 4: Run MCP tests**

Run: `cargo test --locked -p dinoe-mcp`  
Expected: all MCP unit/contract/snapshot/image tests PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/dinoe-mcp/src/lib.rs crates/dinoe-mcp/tests fuzz/seeds/mcp/image_ls.jsonl
git commit -m "feat: add MCP cached-template listing, creation and 500M step budget"
```

---

### Task 3: TypeScript shared host I/O, read-only `LocalImageCache`, cached `create`, template budget

**Files:**
- Create: `sdk/typescript/src/host-io.ts` (internal shared helpers)
- Create: `sdk/typescript/src/image-cache.ts`
- Modify: `sdk/typescript/src/control.ts` (use host-io, re-export cache API, `CreateOptions.image`, `buildImage` branch, store exec step default, `TEMPLATE_DEFAULT_MAX_STEPS`)
- Create: `sdk/typescript/test/image-cache.test.ts`
- Possibly modify `sdk/typescript/test/phase0_fuzz.test.ts` or include malformed corpus tests in image-cache test

**Interfaces:**
- `host-io.ts` (not exported from package):
  - `class DinoeControlError extends DinoeError`
  - `errno(error): string | undefined`
  - `decodeStrictUtf8(bytes, message)`
  - `realDirState(path, label, prefix): Promise<boolean>` (`prefix` e.g. `"corrupt store: "` / `"corrupt image store: "`; throws `DinoeControlError(prefix + label + " " + path + " is not a real directory")`)
  - `readBounded(path, max): Promise<BoundedRead>` with existing semantics (`ok|missing|not-regular|too-large`)
  - `hasDuplicateTopLevelKey(text)` and `hasNonIntegerJsonNumber(text)` (existing behavior used by manifest parser); image-cache adds strict nested duplicate check or uses a new exported `hasDuplicateJsonKeys(text)` in host-io (must catch duplicate keys at any object depth; test it).
- `image-cache.ts`:
  - types `ImageSource`, `ImageProvenance`, `CachedImageInfo`, `CachedImage` exactly as spec.
  - `class LocalImageCache { constructor(storeDir: string); get root(): string; list(): Promise<CachedImageInfo[]>; info(reference: string): Promise<CachedImageInfo>; get(reference: string): Promise<CachedImage> }`
  - constants: `MAX_IMAGE_REFS=1024`, `MAX_IMAGE_REFS_BYTES=512*1024`, `MAX_IMAGE_MANIFEST_BYTES=16*1024`, `MAX_IMAGE_LICENSE_BYTES=256`, `MAX_IMAGE_PROVENANCE_REFERENCE_BYTES=1024`, `MAX_ENCODED_FILESYSTEM_BYTES=384*1024*1024`, `IMAGE_FORMAT=1`, `IMAGE_ARCHITECTURE="linux/arm64"`.
  - Validation rules exactly as spec/Rust `image.rs` (`parseImageReference` canonicalization; refs/manifest strict fields/order-independent JSON parse plus duplicate/number guards; provenance rules; digest verification; canonical DINOEFS v3 check via `FilesystemImage.toBytes()`; bounded no-follow-ish reads; `get` closes WASM handle on all error paths).
- `control.ts` exports:
  ```ts
  export const TEMPLATE_DEFAULT_MAX_STEPS = 500_000_000;
  export { LocalImageCache } from "./image-cache";
  export type { CachedImage, CachedImageInfo, ImageProvenance, ImageSource } from "./image-cache";
  export interface CreateOptions { image?: string; /* existing */ }
  ```
  `CreateOptions.image` conflicts with `rootfs`, `ociLayout`, `ociRef`, `ociImage`, `registryPolicy`; `buildImage(options, storeRoot)` uses `LocalImageCache.get` for `image`, skips rootfs/OCI, applies overlays in existing order then defaults/validate; closes image on errors. `LocalSandboxStore.create` passes `this.#root`.
  `LocalSandboxStore.exec` sets `.maxSteps(options.maxSteps ?? TEMPLATE_DEFAULT_MAX_STEPS)`; explicit maxSteps still validated by builder (including negative/fractional throws). Core `Sandbox` default remains 10M (`DEFAULT_MAX_STEPS` unchanged).
- [ ] **Step 1: Write failing TS tests** in `sdk/typescript/test/image-cache.test.ts` (helpers like control.test: `findCli`, temp dir, rootfs with own fixtures, CLI `pull --rootfs`; skip CLI-dependent tests if absent; pure malformed fixtures always run):
```ts
test("LocalImageCache lists/inspects/loads shared CLI cache without mutation")
// CLI pull demo --rootfs <rootfs with /bin/echo, /bin/abi, /etc/motd>; read cache blob path from info.rootfsDigest.
// cache.list() sorted info (manifest/rootfs/architecture/provenance); info("demo") equals; get("demo") reads /bin/echo,
// image.toBytes() == blob bytes; close; refs/manifest/blob bytes unchanged; missing/empty cache -> list [] and get throws not found.
test("LocalSandboxStore create({image}) preserves cache bytes and matches CLI overlays")
// store.create("base",{image:"demo"}) -> fs.dinoefs bytes == blob bytes (digest matches).
// TS create overlay {image:"demo", dirs:["/opt/x"], files:{"/etc/extra":"extra\n"}, symlinks:{"/opt/link":"/etc/extra"}}
// CLI `create cliov --image demo --dir /opt/x --file /etc/extra=<temp 0644> --symlink /opt/link=/etc/extra`
// -> fs.dinoefs byte-identical; store.exec("base","/bin/echo",{stdin:"hi\n"}) -> "echo:hi\n"; template constant == 500_000_000.
test("LocalSandboxStore image option conflicts and errors are fail-closed")
// image + rootfs/ociLayout/ociImage/registryPolicy rejected before writes; empty/missing/invalid reference errors;
// corrupt cache errors prefix corrupt image store; no sandbox dir created; CLI/MCP-style error hint not leaking host path for missing? TS host API may mention cache; assert no sandbox writes.
test("LocalImageCache rejects malformed cache layouts deterministically")
// valid cache copied/mutated per case: bad refs JSON/duplicate keys/extra field/unsorted/duplicate ref/noncanonical ref/bad digest/too-large refs(>512KiB)/
// symlinked images dir/refs/manifest/blob/non-regular entry/missing manifest/missing blob/oversize blob metadata?
// manifest bad JSON/duplicate/unknown/missing fields/noninteger number/wrong format/architecture/rootfs digest/unknown provenance/source rule violations/
// digest mismatch/tampered blob/bad image bytes/noncanonical image bytes; assert DinoeError prefixes/messages and deterministic repeat.
```
  - Also test `Sandbox.builder` `DEFAULT_MAX_STEPS` unchanged (already SDK tests) and `TEMPLATE_DEFAULT_MAX_STEPS` exported; maybe in image-cache test.
- [ ] **Step 2: Run tests to verify failure**

Run:
```bash
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test test/image-cache.test.ts)
```
Expected: FAIL — module/API missing/compile errors.

- [ ] **Step 3: Implement host-io extraction + image-cache + control integration**
  - Move functions from control.ts into host-io.ts with identical behavior; update control imports; ensure existing control/sdk/network/oci tests still compile/pass.
  - Implement image-cache reader in strict validation order matching Rust `image.rs`; avoid path leaks in info/provenance; use `parseImageReference` from oci-registry (wrap errors as `DinoeControlError`); recursively check duplicate keys; validate all JSON fields exact sets and types; use `readBounded`/`realDirState` with `"corrupt image store: "`; canonical v3 check via WASM encode equality; close handles.
  - Integrate `buildImage(options, storeRoot)`: strict mutual exclusion before any cache I/O; load image handle and apply overlays; ensure close on every error path. If base image validation fails in `LocalSandboxStore.create`, close.
  - `LocalSandboxStore.exec` default maxSteps 500M; export constant; update docs comments.
- [ ] **Step 4: Run TS tests/typecheck**

Run: `(cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)`  
Expected: all existing 110+ tests + new image-cache tests PASS; typecheck clean.

- [ ] **Step 5: Commit**

```bash
git add sdk/typescript/src/host-io.ts sdk/typescript/src/image-cache.ts sdk/typescript/src/control.ts \
  sdk/typescript/test/image-cache.test.ts
git commit -m "feat: add read-only LocalImageCache and cached create to TypeScript control"
```

---

### Task 4: M4b1 evidence runner and validator tests

**Files:**
- Create: `bench/m4b1_harness.py` (pure validation helpers; no fixes/cheating)
- Create: `bench/m4b1_ts_probe.ts` (Bun probe importing `sdk/typescript/src/control.ts`/`index.ts`; cache list/info/get + store create/exec)
- Create: `bench/run_m4b1_template_access.py`
- Create: `bench/test_m4b1.py`
- Modify: `bench/README.md`

**Interfaces:**
- Consumes: release CLI 0.21.0, release WASM (ABI 11/0 imports/82 exports/79 functions), `scripts/check-wasm-abi.py`, `sdk/typescript` embedded WASM verified equals release WASM, pinned Docker image `python:3.11-alpine3.22` digest, own CLI `create --image`/`exec`, MCP `image_ls`/`sandbox_create`/`sandbox_exec`, TS `LocalImageCache`/`LocalSandboxStore`.
- Produces raw evidence `bench/results/raw/m4b1_template_access.json` (written only by runner on clean tree in Task 6):
  - metadata: timestamp UTC, host, git_head (clean), git_dirty false, CLI version/sha/bytes, WASM sha/bytes/ABI 11/imports 0/exports 82/functions 79, embedded TS WASM sha/bytes, script/harness/probe hashes/sizes, fixture probes, pinned Python template digest/rootfs digest/manifest digest.
  - cache/CLI: pull/inspect timing + cache bytes/ref validation, `create --image` timing + `fs.dinoefs` sha256 equals cache rootfs digest, CLI overlay create sha/timing, CLI Python exec timing/status/exit/stdout `"py-ok (3, 11)\n"`/steps/unsupported syscalls `[]`, default maxSteps 500M check.
  - MCP: `image_ls` info match, `sandbox_create` from cached Python + overlay parity `fs.dinoefs` sha equal CLI, `sandbox_exec` Python same output/steps, default step budget accepted (500M), timings, invalid/missing image error no host path.
  - TS: `LocalImageCache.list/info/get` info/bytes matches cache, `LocalSandboxStore.create` base + overlay fs sha equal CLI/MCP, `exec` Python same output/steps with default template budget, timings, invalid/missing error.
  - checks exact names e.g. `cacheReadOnly`, `cliCacheParity`, `mcpImageParity`, `tsImageParity`, `overlayParity`, `templatePythonParity`, `templateBudget`, `invalidRejected`, `noHostPaths`, `abiSurface` all booleans true.
- `bench/test_m4b1.py` tests `validate_payload` accepts valid synthetic payload and rejects wrong version/ABI/counts/dirty/timestamps/hashes/sizes/timings/paths/checks/stdout/steps/missing fields/embedded mismatch.
- Runner requires clean git tree, exact `dinoe 0.21.0`, checks ABI/embedded/CLEAN before Docker work; uses temp work dir under `target/phase2`; pulls pinned image rootfs once via `dinoe pull py:3.11 --rootfs`; builds fresh store; all three surfaces use same store; cleans temp; no host path fragments in JSON.
- [ ] **Step 1: Write validator tests first** in `bench/test_m4b1.py`; run `python3 -m unittest bench/test_m4b1.py -v` -> FAIL missing module.
- [ ] **Step 2: Implement harness + TS probe + runner + README**
  - Port duration/timing/path-forbidden/hash helpers from `m4a3_harness.py`; enforce schema/checks.
  - TS probe prints JSON with base64? Use temp output file path passed via argv? Avoid host paths in evidence. Probe writes JSON to stdout; runner captures; probe checks list/info/get, creates `ts-py` and `ts-overlay` sandboxes, runs Python via `store.exec`, records fs sha256 read? TS probe can return `fsSha256` via reading fs file? It can use node fs read or return sandbox path? Better runner reads `<store>/sandboxes/ts-py/fs.dinoefs` after probe; probe returns timings/results/status/exit/stdoutBase64/steps/unsupported; runner computes hashes. Overlay parity file names/paths defined deterministically; host temp motd file 0644 for CLI; MCP/TS inline content same.
  - MCP runner spawns `dinoe --store store mcp`; legacy initialize/initialized; helper send line/receive JSON; calls image_ls, sandbox_create for `mcp-py` and `mcp-overlay`, sandbox_exec `/usr/local/bin/python3 -S -c ...`; parse base64 stdout; timings. MCP sandbox_create overlay inline files content `"overlay-m4b1\n"` at `/etc/m4b1`; symlink `/opt/m4b1-link=/etc/m4b1`; dir `/opt/m4b1-dir`. CLI uses same content file mode 0644, same args/order; TS same.
  - Python runner command for CLI `exec --json`? CLI `exec --json cli-py /usr/local/bin/python3 -- -S -c '...'` output base64 stdout `py-ok (3, 11)\n`; default CLI max steps 500M; decode.
  - For `pull`: use Docker export/extract code from `run_m4a2_templates.py` (reuse helper import? importing run_m4a2_templates executes no main; can import functions? It has constants; maybe reuse `build_rootfs`/`git_state`? Better keep m4b1 self-contained or import pure helpers; avoid heavy import; write minimal Docker export/extract.)
  - CLI must be release build with version 0.21.0 (Task 5 bumps); Task 4 only validator tests pass; runner not executed.
- [ ] **Step 3: Run validator tests + py_compile**

Run: `python3 -m unittest bench/test_m4b1.py -v && python3 -m py_compile bench/m4b1_harness.py bench/run_m4b1_template_access.py`  
Expected: validator tests PASS; py_compile clean. Do not write raw evidence in this task.

- [ ] **Step 4: Commit**

```bash
git add bench/m4b1_harness.py bench/m4b1_ts_probe.ts bench/run_m4b1_template_access.py bench/test_m4b1.py bench/README.md
git commit -m "bench: add M4b1 cached-template access evidence runner"
```

---

### Task 5: Version 0.21.0 and M4b1 docs/spec/research/security/ledger

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `sdk/typescript/package.json` (version 0.21.0)
- Modify: `crates/dinoe-cli/tests/cli.rs`, `crates/dinoe-mcp/tests/mcp_contract.rs`, any version/tool-count assertions (`0.19/0.20` current assertions -> 0.21.0; MCP tool count 17; step cap 500M wording)
- Modify: `README.md` (status M4b1 0.21.0, cache template access CLI/MCP/TS examples, 17 MCP tools, 500M template budget, remaining gaps including no TS/MCP cache writes/pull and OCI runtime config)
- Create: `docs/research/2026-12-26-m4b1-cached-template-access.md` (before probe, comparison, delivered behavior, trust/limits, evidence placeholders to fill Task 6, verification ledger)
- Modify: `docs/superpowers/specs/2026-12-23-dinoe-design.md` (header/roadmap M4b1 delivered + new §32 addendum)
- Modify: `docs/research/2026-12-25-m4a-comparative-gap-study.md` (§12 post-M4b1 update; cache read gap closed)
- Modify: `docs/security/README.md` (read-only cache consumer validation, TS cache reader, 500M template budget bounds, ABI unchanged)
- Modify: `docs/agent-quickstart.md`, `llms.txt`, `skills/dinoe-sandbox/SKILL.md`, `sdk/typescript/README.md`, `fuzz/README.md`, `fuzz/seeds/README.md` (new seed/tools, APIs, examples, current count 17, step budgets, gaps)
- Include/update `docs/superpowers/specs/2026-12-26-m4b1-cached-template-access.md` and this plan ledger/status in the commit
- Modify `.github/workflows/ci.yml` only if needed for counts/labels (ABI stays 11/82; no change expected)

**Interfaces:**
- Documents truth: 0.21.0, MCP 17 tools, template budget 500M vs core/SDK 10M, TS `LocalImageCache`/types/CreateOptions.image/TEMPLATE_DEFAULT_MAX_STEPS, CLI `create --image`; MCP/TS cache read-only; no ABI/snapshot changes (v17/ABI 11/82 exports/79 functions/131 syscalls/DINOEFS v3/manifest 2/image format 1).
- Research note records measured 0.20.0 before-probe (MCP unknown `image`, CLI unknown `--image`) and leaves evidence numbers pending Task 6 (no fabricated values).

- [x] **Step 1: Bump versions/locks and version assertions**
  - Update workspace version + all `dinoe-*` workspace dependency versions to 0.21.0; fuzz manifest dep versions to 0.21.0; SDK package 0.21.0; update version assertions (`cli.rs` `dinoe --version` output, `mcp_contract.rs` serverInfo version). Regenerate locks via `cargo check --workspace --all-targets` + `cargo metadata --manifest-path fuzz/Cargo.toml` (without `--locked`), verify `--locked`; inspect diff.
  - Update MCP tests tool count/schema/step cap if not already; ensure docs current counts consistent.
- [x] **Step 2: Write docs/spec/research/security/agent docs truthfully** (no unmeasured evidence numbers; Task 6 fills raw measurements). Update current-status sections only; preserve historical M4a1/M4a2/M4a3 measured records as historical.
- [x] **Step 3: Run quick gates**

Run: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && (cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test) && python3 -m unittest bench/test_gap_probes.py bench/test_m4a1_dx.py bench/test_m4a2.py bench/test_m4a3.py bench/test_m4b1.py -v`  
Expected: all clean/PASS.

- [x] **Step 4: Commit**

```bash
git add Cargo.toml Cargo.lock fuzz/Cargo.toml fuzz/Cargo.lock sdk/typescript/package.json \
  crates/dinoe-cli/tests/cli.rs crates/dinoe-mcp/tests/mcp_contract.rs README.md docs llms.txt skills sdk/typescript/README.md \
  bench/README.md fuzz/README.md fuzz/seeds/README.md .github/workflows/ci.yml
git commit -m "docs: document M4b1 cached-template access and prepare 0.21.0"
```

---

### Task 6: Full gates, clean-tree raw evidence and measured docs

**Files:**
- Create: `bench/results/raw/m4b1_template_access.json`
- Modify measured evidence/status docs (`README.md`, `docs/research/2026-12-26-m4b1-cached-template-access.md`, plan ledger, design §32 verification, quickstart/llms/skill/TS/bench/security current status as needed)
- Fix code/tests only for real gate failures with regression tests.

**Interfaces:**
- Consumes: all prior tasks on clean tree; pinned Docker python image; release CLI/WASM + embedded SDK.
- Produces: clean-tree raw evidence (`git_dirty:false`, all checks true, measured values only) and docs with measured timings/sizes/hashes/gate counts.

- [x] **Step 1: Build release artifacts and run full local gate matrix** — PASS
  (2026-12-26, macOS 27.3.1 arm64, clean tree `55f221c`): release CLI 0.21.0
  6,735,936 bytes sha256
  `e86cdcb0d6a4425115bb3c65acbeea16c30b0c6f7b24cfde898fff849130cc5d`; release
  WASM 2,149,076 bytes sha256
  `099fb82c9d52bf166d9f35bc6ce350d9881bd3a07941430506bb156f3f222598` (ABI 11,
  0 imports, 82 exports = 79 functions + memory + 2 globals); embedded TS
  `wasm.generated.ts` 2,865,652 bytes sha256
  `940c290bca1953751855835cd9ebc6b25ab363cb21c470380ddb1906eb73a5e0` matches;
  fmt/clippy (workspace/wasm/fuzz), MSRV 1.87, cargo-deny root+fuzz,
  ABI/unsafe/sha2 checks PASS; workspace **643 passed / 0 failed / 0 ignored**
  across 85 suites; Bun **115 passed / 0 failed / 11,380 expect calls / 7
  files**; Python **56 tests OK** (28/8/4/6/10); unfiltered Miri **11 passed /
  0 failed / 2 ignored of 13** on aarch64 and x86_64-unknown-linux-gnu; fuzz
  smoke **8/8 targets x 16 = 128 inputs**.
```bash
cargo build --locked --release -p dinoe-cli
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo)
python3 scripts/check-wasm-abi.py target/wasm32-unknown-unknown/release/dinoe_wasm.wasm
./scripts/check-unsafe-policy.sh
python3 scripts/check-fuzz-sha2-soft.py
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
cargo +1.87.0 check --workspace --all-targets --locked
cargo test --workspace --locked
(cd sdk/typescript && bun run typecheck && bun test)
python3 -m unittest bench/test_gap_probes.py bench/test_m4a1_dx.py bench/test_m4a2.py bench/test_m4a3.py bench/test_m4b1.py -v
cargo deny --locked check -D warnings
cargo deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check -D warnings
cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib
FUZZ_RUNS=16 ./fuzz/run.sh smoke
```
Expected: all clean/PASS; record exact counts (workspace tests/suites, Bun tests/files, Python tests incl validator, Miri counts, fuzz targets/inputs, ABI 0 imports/82 exports/79 functions). Commit any gate fixes before evidence.
- [x] **Step 2: Run clean-tree evidence** — PASS (single run, 12.372 s):
  `bench/results/raw/m4b1_template_access.json` 15,311 bytes sha256
  `674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`,
  timestamp `2026-12-26T12:42:26Z`, raw `git_head
  55f221c5a84e7f892e910eb3fd6823b8e499ecf4`, `git_dirty:false`, all 10 checks
  true, no host-path leaks; validator `python3 -m unittest bench/test_m4b1.py
  -v` 10 tests OK (0.055 s). Evidence committed as `54e4a24`.
```bash
cargo build --locked --release -p dinoe-cli
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo)
python3 bench/run_m4b1_template_access.py
python3 -m unittest bench/test_m4b1.py -v
```
Expected: runner exits 0 and writes `bench/results/raw/m4b1_template_access.json` with `git_dirty:false` and all checks true; validator passes raw JSON.
- [x] **Step 3: Update measured docs/ledger truthfully with actual values/commit/timestamp; commit raw evidence + docs.** Raw evidence commit `54e4a24`; measured docs updated (this commit) with raw metadata/hashes/timings/gate counts; tree clean after commit.

---

### Task 7: Fresh reviews, fix wave, merge/push and CI closure

**Files:**
- Code/tests/docs only for review findings + regression tests; plan/research/README/design/security/quickstart/llms/skill current status/CI closure.

**Interfaces:**
- Consumes: Task 6 results; fresh read-only reviews (two independent + final whole-branch + scoped re-review); GitHub Actions CI.
- Produces: review closure, pushed merged `main`, green delivery/docs CI, clean tree, `HEAD == origin/main`.

- [x] **Step 1: Fresh read-only reviews**
  - Reviewer A focus: Rust/CLI/MCP cache semantics/overlays/step budget/errors/fuzz/MCP schemas/no host path/cache mutation.
  - Reviewer B focus: TS `LocalImageCache`/host-io strict validation, handle cleanup, option exclusivity, cross-surface byte parity, docs/evidence truth.
  - Triage deferred minors; fix every actionable finding with failing regression test first; rerun full gates and clean-tree evidence after code changes (new raw git_head/timestamps/hashes; update measured docs).
  - Completed: fresh read-only reviews A/B complete with no Critical/Important; 3 Minor docs wording fixes applied in review docs commits `2439b45`/`da6e23f` (no code/raw-evidence changes); deferred minors retained.
- [x] **Step 2: Final whole-branch review + scoped re-review**
  - Dispatch final review over branch diff; fix all actionable findings in one wave; scoped re-review PASS.
  - Completed: final whole-branch review Ready to merge (no Critical/Important; 3 Minor docs wording fixes applied); scoped re-review PASS; reviews closed.
- [x] **Step 3: Merge/push and CI closure**
  - Merge branch into `main`, rerun verification on merged tree (rebuild embedded SDK if ignored generated files stale), push `main`; wait GitHub Actions delivery run success (msrv, rust-and-sdk, dependency-policy, miri x86_64+aarch64, fuzz-smoke); record URL/head/time/jobs in plan/research/README/design; docs follow-up commit + push + verify docs CI green; clean tree, `HEAD == origin/main`.
  - Finish development branch cleanup per repo workflow; preserve ledger rulings/deferred minors in final report.
  - Completed: branch `m4b1-template-access` (tip `da6e23f4248871a372298cc682c7e11e877f25c3`) merged to `main` as merge commit `f7924451a6e39835e7e3b859aeee2d229b5c69db`; GitHub Actions delivery run `51954091632` (https://github.com/mavec-ai/dinoe/actions/runs/51954091632) on head `f7924451a6e39835e7e3b859aeee2d229b5c69db` succeeded (created `2026-12-26T13:25:17Z`, completed `2026-12-26T13:30:32Z`; all six jobs green: `msrv` 13:26:32Z, `rust-and-sdk` 13:30:31Z, `dependency-policy` 13:25:48Z, `miri (ubuntu-latest)` x86_64 13:26:56Z, `miri (ubuntu-24.04-arm)` aarch64 13:27:37Z, `fuzz-smoke` 13:26:46Z); docs-only closure follow-up CI verified green before final delivery; evidence relationship raw `git_head 55f221c`, timestamp `2026-12-26T12:42:26Z`, evidence `54e4a24`, measured docs `8041c4a`, review docs `2439b45`/`da6e23f`, branch tip `da6e23f`, merge `f792445`.

---

## Self-Review Notes

- Spec coverage: template budget & CLI (Task1), MCP tools/count/errors/image_ls (Task2), TS host-io/cache/create/step default/corrupt matrix (Task3), evidence runner/validator/TS probe (Task4), version/docs/spec/security/agent docs (Task5), gates/raw evidence (Task6), fresh reviews/CI closure (Task7).
- Interfaces checked: `TEMPLATE_DEFAULT_STEP_LIMIT`/`TEMPLATE_DEFAULT_MAX_STEPS`, CLI `--image` conflicts, MCP `image_ls` + `sandbox_create.image` + 17 tools + `MAX_TOOL_STEPS=500M`, TS `LocalImageCache` methods/types/re-exports, `host-io.ts`, `CreateOptions.image`, `TEMPLATE_DEFAULT_MAX_STEPS`; evidence fields/checks consistent with runner/validator.
- No step relies on guessing names/values; test bodies pin values and error classes while implementation bodies remain with implementer.


## Task ledger (through Task 5)

- **Task 1 — complete** (`25f9fef`): shared `TEMPLATE_DEFAULT_STEP_LIMIT = 500_000_000`,
  CLI `create --image` cache-only branch, conflicts, overlays; review clean.
  Deferred minor: `_no_network` CLI test is structural/indirect rather than a
  runtime network-block probe; conflict test samples rootfs/oci-image (declarative
  clap covers the rest).
- **Task 2 — complete** (`c23ba38`): MCP `image_ls`, `sandbox_create.image`,
  17-tool surface, safe cache error mapping, 500M template budget, fuzz seed
  `image_ls.jsonl`; review clean. Deferred minor: `MAX_TOOL_STEPS` doc comment
  still says ceiling for `sandbox_exec` only (now exec + session tools).
- **Task 3 — complete** (`fb84226`): shared internal `host-io.ts`, strict
  read-only `LocalImageCache`, `LocalSandboxStore.create({image})`,
  `TEMPLATE_DEFAULT_MAX_STEPS`, corruption matrix tests; review clean.
  Deferred minors: TS image-cache decode error wording duplicates "invalid
  filesystem image" and drops Rust detail; JS-runtime `maxSteps:null` falls back
  to 500M via `??` rather than builder validation; TS JSON parser accepts lone
  surrogate escapes serde_json rejects (exact-parity guard optional).
- **Task 4 — complete** (`f9e70fa`): M4b1 evidence runner, TS probe, pure
  harness/validator tests and bench README entry; validator tests pass and raw
  evidence is not run until Task 6. Deferred minors: validator command fields
  use non-empty/substring checks for several CLI/MCP/TS commands (exact matching
  + mutation tests could tighten); forbidden host-path prefixes are a fixed
  list (runner adds runtime exact paths; validator alone could miss arbitrary
  absolute host paths).
- **Task 5 — complete** (`55f221c`): workspace/SDK/fuzz version 0.21.0 and lockfile bumps;
  version assertions updated (CLI `--version`, MCP legacy/modern serverInfo);
  README/design §32/roadmap/gap study §12/security/quickstart/llms/skill/TS
  README/bench README/fuzz READMEs/seed README/research note updated; M4b1
  spec and plan included; historical M4a1/M4a2/M4a3 measured evidence preserved
  as historical. Local quick gates PASS: fmt/clippy clean; `cargo test
  --workspace --locked` 643 passed / 0 failed / 0 ignored across 85 suites; TS
  build (`--skip-cargo`, existing baseline generated WASM), typecheck and
  `bun test` 115 passed / 0 failed / 7 files; Python `test_gap_probes` +
  `test_m4a1_dx` + `test_m4a2` + `test_m4a3` + `test_m4b1` 56 tests OK.
- **Task 6 — complete** (`54e4a24` raw evidence + measured docs commit): full
  local gate matrix PASS (fmt/clippy workspace+wasm+fuzz, MSRV 1.87,
  workspace tests **643 passed / 0 failed / 0 ignored / 85 suites**, Bun
  typecheck + **115 passed / 7 files / 11,380 expect calls**, Python **56 tests
  OK** incl 10 validator, cargo-deny root+fuzz, ABI/unsafe/sha2 checks,
  unfiltered Miri **11 passed / 2 ignored of 13** on aarch64 and
  x86_64-unknown-linux-gnu, fuzz smoke **8/8 targets / 128 inputs**); clean
  tree at `55f221c`; release CLI `dinoe 0.21.0` 6,735,936 bytes sha256
  `e86cdcb0…130cc5d`; release WASM 2,149,076 bytes sha256
  `099fb82c…f222598` (ABI 11, 0 imports, 82 exports/79 functions); embedded TS
  WASM matches; raw evidence
  `bench/results/raw/m4b1_template_access.json` 15,311 bytes sha256
  `674c269c…23d2e45`, timestamp `2026-12-26T12:42:26Z`, `git_dirty:false`, all
  10 checks true, Python `py-ok (3, 11)\n` in 55,776,036 steps across CLI/MCP/TS,
  read-only cache unchanged, measured timings/hashes recorded in research note
  §5.4. Deferred minors from Tasks 1–4 remain documented above; Task 5 wording
  fixes (`no host paths` qualifications, `image rm`/prune README wording)
  folded into this measured docs update.
- **Task 7 — complete/delivered:** fresh read-only reviews A/B completed with
  no Critical/Important; final whole-branch review Ready to merge (no
  Critical/Important; 3 Minor docs wording fixes applied in review docs
  `2439b45`/`da6e23f`) and scoped re-review PASS; branch
  `m4b1-template-access` (tip `da6e23f4248871a372298cc682c7e11e877f25c3`)
  merged to `main` as merge commit
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`; GitHub Actions delivery run
  `51954091632` (https://github.com/mavec-ai/dinoe/actions/runs/51954091632)
  succeeded on `f792445` (created `2026-12-26T13:25:17Z`, completed
  `2026-12-26T13:30:32Z`; all six jobs green: `msrv` 13:26:32Z, `rust-and-sdk`
  13:30:31Z, `dependency-policy` 13:25:48Z, `miri (ubuntu-latest)` x86_64
  13:26:56Z, `miri (ubuntu-24.04-arm)` aarch64 13:27:37Z, `fuzz-smoke`
  13:26:46Z); docs-only closure follow-up CI verified green before final
  delivery. Evidence relationship unchanged (raw `git_head 55f221c`, timestamp
  `2026-12-26T12:42:26Z`, evidence commit `54e4a24`, measured docs `8041c4a`,
  review docs `2439b45`/`da6e23f`, branch tip `da6e23f`, merge `f792445`).
  `.superpowers` scratch ledger (progress/task briefs/reports) is intentionally
  not committed.
