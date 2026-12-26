# M4b1 — Cached template access across CLI, MCP and TypeScript

**Status:** delivered in workspace/SDK **0.21.0**; Tasks 1–7 complete
(code/runner/version/docs commits through `55f221c`, evidence `54e4a24`,
measured docs `8041c4a`, review docs `2439b45`/`da6e23f`). Task 6 full local
gate matrix and clean-tree measured evidence
(`bench/results/raw/m4b1_template_access.json`, raw `git_head 55f221c`,
`2026-12-26T12:42:26Z`, evidence commit `54e4a24`, `git_dirty:false`, all 10
checks true) recorded; reviews closed (fresh read-only A/B, final whole-branch
Ready to merge, scoped re-review PASS). Branch `m4b1-template-access` (tip
`da6e23f`) merged to `main` as `f7924451a6e39835e7e3b859aeee2d229b5c69db`;
GitHub Actions delivery run `51954091632` succeeded on `f792445`; docs-only
follow-up CI verified green before final delivery.
**Basis:** `docs/research/2026-12-25-m4a-comparative-gap-study.md` (§11 remaining
gaps: cache is Rust/CLI-only, no MCP/TS image-cache API), M4a1 research
(`2026-12-25-m4a1-image-cache-compat.md`), M4a2 templates evidence
(`2026-12-26-m4a2-templates-pty-sessions.md`), and a 0.20.0 local probe:
MCP `sandbox_create` rejects an `image` field and `dinoe create --image`
is an unknown argument.

## 1. Goal and scope

Make the host-verified content-addressed image cache (populated by
`dinoe pull`, read-only for consumers) usable from every Dinoe surface
without adding guest syscalls, guest network access, host paths in APIs,
new trust boundaries, or a WASM ABI/snapshot change:

- **CLI:** `dinoe create NAME --image REF` starts a named sandbox from a
  cached image (local cache only, never pulls), with existing file/dir/
  device/symlink overlays.
- **MCP:** new read-only `image_ls` tool lists validated cached images;
  `sandbox_create` accepts an optional `image` reference (canonicalized by
  the cache, no host path or network pull) and applies inline overlays.
- **TypeScript:** read-only `LocalImageCache` (`list`, `info`, `get`) over
  the shared store cache layout; `LocalSandboxStore.create({ image })`
  creates a named sandbox from a cached image with inline overlays.
- **Template step-budget parity:** Python template startup needs about
  55.8M guest instructions (`python3 -S -c ...` measured in M4a2), above
  the old 10M MCP cap/default and TS store default. Introduce a shared
  bounded template budget of **500,000,000** steps for CLI/MCP/TS store
  execution paths while keeping the core engine and `Sandbox`/`SandboxBuilder`
  defaults at **10,000,000** unchanged. Core/WASM ABI and snapshot semantics
  do not change.

All consumers read the same cache format and validate it independently
where they have their own host process (Rust control/MCP; TS control);
none mutates the cache. CLI `dinoe pull` is the only provisioning writer and
network path; CLI `image rm`/best-effort prune removes cache entries.

Out of scope/documented remaining gaps: writing/pulling into the cache from
MCP/TS, applying OCI runtime config (`Entrypoint`/`Cmd`/`Env`/`WorkingDir`/
`User`), authenticated artifacts, guest online package installation/DNS/
TLS, guest x86-64, new WASM exports or snapshot version changes.

## 2. Shared template step budget

- Add `dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT: u64 = 500_000_000`.
- CLI uses this constant for its existing default `--max-steps` (no
  behavior change; removes duplicate literal drift).
- MCP `MAX_TOOL_STEPS` becomes this template budget (from 10M); `sandbox_exec`
  default `maxSteps`, `sandbox_session_start` default `maxSteps`, and
  `sandbox_session_send` default `steps` use the same bounded value. Existing
  explicit-user limits and output/session bounds still apply; schema maxima
  update automatically.
- TS exports `TEMPLATE_DEFAULT_MAX_STEPS = 500_000_000` from the control
  module; `LocalSandboxStore.exec` uses it when `options.maxSteps` is
  omitted. `DEFAULT_MAX_STEPS` in the engine/`Sandbox` API stays
  10,000,000.
- Rationale: without this parity, cached Python templates still return
  `step_limit` through MCP/TS despite being runnable through CLI. The value
  is finite, deterministic, documented, and matches the existing CLI
  default; core/SDK engine defaults remain unchanged.

## 3. CLI `create --image`

`CreateArgs` adds `--image REF`, mutually exclusive with `--rootfs`, `--oci`,
`--oci-ref`, `--oci-image`, and registry flags. Behavior:

- Resolve the store root, load `ImageStore::get(reference)` (cache only; no
  network); invalid/missing/corrupt cache errors use existing typed CLI
  mapping (`not_found`/`invalid_input`/`corrupt_store` etc.) and preserve
  `dinoe image ls`/`dinoe pull` hints.
- Begin from the decoded cached image and apply existing `--file`, `--dir`,
  `--device`, `--symlink` overlays via `apply_image_extras_with_devices`,
  then create the named sandbox with the requested identity/seed. Base image
  bytes are preserved exactly when no overlays are supplied; cache files are
  never modified. Output/JSON and existing `--oci-image`/`--rootfs`/`--oci`
  paths are unchanged.

## 4. MCP cached-template access

- Add read-only tool **`image_ls`** (17 tools total, appended to
  `TOOL_NAMES`/schema order): no arguments; returns
  `{"images": ImageInfo[]}` in sorted reference order from
  `ImageStore::ls` (validates refs/manifests/blob metadata; `[]` when the
  cache is empty). No host paths or network access.
- `sandbox_create` schema/args add optional `image` string. If present:
  - reject empty string; load `ImageStore::get(reference)` from the shared
    store cache (canonicalizes references; no host path/network);
  - apply `files`/`dirs`/`symlinks` overlays on top of the base image using
    `apply_image_extras_with_devices` (default file mode 0644, dirs None,
    symlink order, default devices, validate against default limits);
  - with no overlays, the resulting sandbox filesystem bytes equal the
    cached canonical blob; overlays match CLI `create --image` semantics.
  - non-image `sandbox_create` behavior stays byte-identical.
- Error mapping for tool responses: add `ImageStore` errors safely:
  `ImageNotFound` -> clear message mentioning `image_ls`/`dinoe pull`;
  `CorruptImageStore(_)` -> `"image cache is corrupt"` (no store path);
  existing host-path categories remain hidden.
- `sandbox_create` description and `image` schema document cache-only,
  no-pull behavior; `image_ls` descriptions direct agents to discover
  references first. Update tool-list/count/schema tests and MCP fuzz seed
  coverage (e.g. `image_ls` + not-found image error; valid cached creation
  covered by contract tests).

## 5. TypeScript read-only cache + store creation

Extract shared host-I/O helpers from `control.ts` into an internal module
(`sdk/typescript/src/host-io.ts`, not a package export):
`DinoeControlError`, `errno`, strict UTF-8 decoding, real-directory checks,
bounded regular-file reads, duplicate-key detection and non-integer-number
scanning. `control.ts` imports them without behavior change.

Add `sdk/typescript/src/image-cache.ts` exporting from `@mavec/dinoe/control`:

```ts
export type ImageSource = "oci-registry" | "oci-layout" | "rootfs";
export interface ImageProvenance {
  source: ImageSource;
  reference?: string;
  license?: string;
}
export interface CachedImageInfo {
  reference: string;
  manifestDigest: string;
  rootfsDigest: string;
  architecture: "linux/arm64";
  provenance: ImageProvenance;
}
export interface CachedImage {
  info: CachedImageInfo;
  image: FilesystemImage;
}
export class LocalImageCache {
  constructor(storeDir: string);
  readonly root: string;
  list(): Promise<CachedImageInfo[]>;
  info(reference: string): Promise<CachedImageInfo>;
  get(reference: string): Promise<CachedImage>; // caller closes image
}
```

Parity with Rust `ImageStore`:
- Canonicalize references using the existing bounded `parseImageReference`
  grammar; invalid references fail with the existing reference error text.
- Validate `images`/`manifests/sha256`/`blobs/sha256` as real directories and
  all files as bounded regular files (no symlinks/oversized/short reads);
  missing cache/ref -> `image "<canonical>" not found in cache`;
  `list()` on absent cache/refs -> `[]`.
- Strict `refs.json` (<=512 KiB): format 1, <=1024 refs, canonical
  references strictly sorted, 64-hex sha256 digests, no unknown/duplicate
  keys, integer-only JSON numbers.
- Strict manifest (<=16 KiB): `format=1`, `architecture="linux/arm64"`,
  `rootfs="sha256:<64hex>"`, provenance fields/source rules exactly matching
  Rust `validate_provenance` (including pinned-reference registry-only,
  canonical registry reference equality, logical layout reference grammar,
  rootfs no reference, bounded non-control license/metadata); SHA-256 of raw
  manifest bytes must equal the digest filename; info fields expose the
  validated metadata.
- `list()`/`info()` check blob metadata (regular, <=384 MiB) without reading
  content; `get()` reads bounded blob, verifies SHA-256 equals rootfs digest,
  decodes/validates through WASM `FilesystemImage`, re-encodes canonical v3
  bytes and rejects noncanonical blobs; closes handles on every failure.
  `get()` returns the live `FilesystemImage` handle (document caller close).
- Error messages use `corrupt image store: ...` for corruption; cache files are
  never written. MCP cache metadata/errors omit store/host paths; TS cache
  metadata omits store paths, while TS errors follow existing local-store
  conventions and can include resolved cache/store paths. The
  `LocalImageCache`/`LocalSandboxStore` constructors still take a local host
  store directory and existing `rootfs`/`ociLayout` options remain host-path
  inputs.

`LocalSandboxStore.create`:
- `CreateOptions` adds `image?: string`, mutually exclusive with `rootfs`,
  `ociLayout`, `ociRef`, `ociImage` and `registryPolicy` (registryPolicy
  still requires ociImage). Invalid combinations fail before I/O.
- If `image` is present, base image is loaded through `LocalImageCache.get`;
  existing inline `dirs`, `files`, `devices`, `symlinks` overlays apply in
  the established order, then `addDefaultDevices()` and `validate()`. No
  `rootfs`/OCI source is applied. No image option keeps existing behavior
  unchanged. Failed overlay/validation closes the image handle.
- `LocalSandboxStore.exec` uses `TEMPLATE_DEFAULT_MAX_STEPS` when
  `options.maxSteps` is omitted; explicit overrides unchanged.
- `control.ts` re-exports `LocalImageCache` and cache types; docs show
  `LocalSandboxStore.create({ image })` and `LocalImageCache.list/info/get`
  with handle ownership.

## 6. Determinism, trust and limits

- No change to guest ISA/syscalls, WASM exports/ABI (stays **11**, 0
  imports, **82 exports = 79 functions + memory + 2 globals**), snapshot
  v17, `DINOEFS` v3, sandbox manifest v2, image manifest/index format 1.
- Cache remains trusted-local content-addressed host state (SHA-256
  integrity, not authentication); every reader validates bounds, canonical
  references/digests/JSON and image canonical form; no network is used by
  readers. MCP accepts no host paths from callers and MCP cache metadata/errors
  omit store/host paths. TS `LocalImageCache`/`LocalSandboxStore` constructors
  still accept the local host store path and existing `rootfs`/`ociLayout`
  options remain host-path inputs; TS cache metadata omits store paths and TS
  errors follow existing local-store conventions (can include resolved
  cache/store paths).
- Same cached image + same overlay sequence yields byte-identical named
  sandbox `fs.dinoefs` across CLI `create --image`, MCP `sandbox_create`,
  and TS `LocalSandboxStore.create({ image })` (verified by cross-surface
  tests/evidence).
- Step limits are bounded: template default 500M; existing output, session,
  transfer, filesystem and guest-memory bounds unchanged. No automatic
  fallback/retry hides a step-limit result.
- Version for this slice: workspace/SDK **0.21.0**; MCP **17 tools**;
  existing single-writer/no-cross-process-lock and non-durable MCP session
  limits remain documented.

## 7. Verification and delivery plan

- **CLI tests:** `create --image` base-image byte preservation, overlays
  parity with `--rootfs`, missing/corrupt cache typed errors, option conflicts
  (rootfs/oci-image samples; declarative clap covers the rest), cache
  immutability/no sandbox on failure, help/docs. Invalid-reference rejection is
  covered by shared `dinoe-control` store tests plus the raw runner CLI
  rejection; the no-network check is structural, not a runtime network-block
  probe.
- **MCP tests:** `image_ls` empty/sorted/corrupt, `sandbox_create({image})`
  exact cached filesystem bytes, complex overlay parity, missing/corrupt/
  invalid image errors without host paths, non-image behavior unchanged,
  `MAX_TOOL_STEPS` 500M validation + default template budget behavior (small
  fixture with explicit step checks), tool schemas/count 17, fuzz seed.
- **TS tests:** shared host-io refactor regression; `LocalImageCache`
  list/info/get happy path and strict corruption matrix (refs/manifests/blob/
  symlink/bounds/provenance/digest/noncanonical); cache immutability;
  `create({image})` base/overlay parity with CLI and conflict/reference
  validation; `exec` default template budget; malformed deterministic corpus;
  typecheck/Bun. Normal-path `get()` handle closes are exercised, while
  failure-path handle cleanup is reviewed without a direct handle-close test
  (deferred minor).
- **Cross-surface evidence:** clean-tree `bench/run_m4b1_template_access.py`
  with validator tests `bench/test_m4b1.py`, using the pinned
  `python:3.11-alpine3.22` image (digest
  `python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`):
  pull once via CLI, then prove `LocalImageCache`/`image_ls`, create, and
  Python execution (`py-ok (3, 11)`) work with the 500M template budget
  through CLI, MCP and TS against the same store; byte-identical
  `fs.dinoefs` hash equals cache rootfs digest; overlays parity; missing/
  invalid image rejection in the raw runner (corrupt-cache rejection is
  covered by deterministic CLI/MCP/TS tests, not the raw cross-surface
  runner); measured timings/bytes/hashes/no host path leaks.
- **Gates/reviews/CI:** fmt, native+wasm+fuzz clippy, MSRV 1.87, workspace
  tests, Bun/typecheck, Python benchmark tests, cargo-deny root+fuzz,
  ABI/unsafe/sha2 scripts, Miri x86_64+aarch64, fuzz smoke; fresh read-only
  reviews, clean-tree raw evidence, green CI, docs updated truthfully.

## 8. Task 6 measured result (2026-12-26)

Full local gates passed on clean tree `55f221c` (macOS 27.3.1 arm64):
workspace tests **643 passed / 0 failed / 0 ignored** across 85 suites;
Bun 1.3.14 `bun test` **115 passed / 0 failed / 11,380 expect calls / 7
files**; Python suites **56 tests OK** (28/8/4/6/10; standalone `test_m4b1.py`
10 OK); Miri `dinoe-wasm --lib` **11 passed / 0 failed / 2 ignored of 13** on
aarch64 and x86_64-unknown-linux-gnu; fuzz smoke **8/8 targets x 16 runs = 128
inputs**; cargo-deny root+fuzz clean; MSRV 1.87, fmt, clippy (workspace/wasm/
fuzz), ABI/unsafe/sha2 checks clean. Release CLI `dinoe 0.21.0` 6,735,936 bytes
sha256 `e86cdcb0d6a4425115bb3c65acbeea16c30b0c6f7b24cfde898fff849130cc5d`;
release WASM 2,149,076 bytes sha256
`099fb82c9d52bf166d9f35bc6ce350d9881bd3a07941430506bb156f3f222598`; embedded TS
`wasm.generated.ts` 2,865,652 bytes sha256
`940c290bca1953751855835cd9ebc6b25ab363cb21c470380ddb1906eb73a5e0` matches
release WASM. Clean-tree raw evidence
`bench/results/raw/m4b1_template_access.json` (15,311 bytes sha256
`674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`, timestamp
`2026-12-26T12:42:26Z`, raw `git_head 55f221c`,
`git_dirty:false`, all 10 checks true, evidence commit `54e4a24`) records pinned
`python:3.11-alpine3.22` pulled once (462.8341 ms), read-only cache unchanged
(blob 58,782,471 bytes sha256 `17fe6c…e37d9`), CLI/MCP/TS base `fs.dinoefs`
sha256 and overlay parity, identical `py-ok (3, 11)\n` stdout and **55,776,036
steps** (`unsupportedSyscalls:[]`), and 500M template budget vs 10M core/SDK
default. Full details are in
`docs/research/2026-12-26-m4b1-cached-template-access.md` §5.4–5.5. Reviews are
closed (fresh read-only reviews A/B, final whole-branch review Ready to merge,
scoped re-review PASS); branch merged as `f792445` with green delivery run
`51954091632`; docs-only follow-up CI verified green before final delivery.
