# M4b1 research record — cached template access across CLI, MCP and TypeScript

**Status:** implemented in workspace/SDK **0.21.0** (M4b1). Task 1–4 code/runner
commits are on branch `m4b1-template-access`; Task 5 bumps versions and updates
docs/spec/security/ledger. Clean-tree raw evidence (`bench/results/raw/m4b1_template_access.json`),
the full local gate matrix, fresh reviews and CI closure are **pending Tasks
6–7**; all measured M4b1 fields below are explicit placeholders and are not
claims. Historical M4a1/M4a2/M4a3 measured evidence remains preserved in its own
records.
**Plan/ledger:** `docs/superpowers/plans/2026-12-26-m4b1-cached-template-access.md`.
**Spec:** `docs/superpowers/specs/2026-12-26-m4b1-cached-template-access.md` and
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §32.
**Basis:** `docs/research/2026-12-25-m4a-comparative-gap-study.md` §11,
`docs/research/2026-12-25-m4a1-image-cache-compat.md`,
`docs/research/2026-12-26-m4a2-templates-pty-sessions.md` and the 0.20.0 local
before-probe in §1.

## 1. Before-probe (0.20.0, measured locally)

On the 0.20.0 branch baseline, the shared host-verified image cache was usable
only through the host CLI (`dinoe run <ref>`, `dinoe pull`, `dinoe image ls`):

- MCP `sandbox_create` with an `image` field returned a tool error
  `invalid arguments: unknown field image...`; there was no `image_ls` tool
  (0.20.0 exposed **16 tools**).
- CLI `dinoe create py --image ...` exited with clap's
  `unexpected argument '--image' found`.
- TypeScript `@mavec/dinoe/control` had no read-only image-cache API and
  `LocalSandboxStore.create` accepted only `rootfs`/OCI sources.
- MCP `sandbox_exec` and TypeScript `LocalSandboxStore.exec` defaulted/capped
  execution at **10,000,000** steps while the CLI default was already
  **500,000,000**. The M4a2 measured Python Alpine template
  (`python:3.11-alpine3.22`) needed **55,781,537** guest steps for
  `python3 -S -c ...`, so cached Python templates could not run through MCP or
  the TypeScript store even if the cache were readable. (This 55,781,537-step
  figure is historical M4a2 measured evidence, not an M4b1 measurement.)

No M4b1 timings were measured in Task 5; the clean-tree before/after evidence
run is Task 6.

## 2. Comparison of options

| Option | Verdict |
|---|---|
| Keep cache CLI-only and add separate MCP/TS pull importers | Rejected: duplicates network/policy surface and breaks the rule that only `dinoe pull` provisions/caches images. |
| Let MCP/TS read the shared cache without strict independent validation | Rejected: malformed `refs.json`/manifests/blobs, symlinks, oversized files, digest mismatches and noncanonical `DINOEFS` must fail closed on every host surface; MCP must not leak store paths. |
| Read-only Rust consumers (CLI/MCP) + independent strict TS reader over the same layout | Chosen: reuses existing Rust `ImageStore` and overlay helpers; TS mirrors the validation/canonicalization rules over host `node:fs` and the WASM `FilesystemImage` codec; cache format stays image manifest/index format 1 with canonical `DINOEFS` v3 blobs. |
| Keep 10M step defaults for MCP/TS while adding cache access | Rejected: measured Python template startup needs ~55.8M steps, so MCP/TS cached templates would still fail with `step_limit`; a shared bounded 500M template budget matches the existing CLI default while core/SDK defaults stay 10M. |
| Add guest syscalls, network policy, or cache-write/pull APIs | Out of scope: no new guest syscalls, no reader network access, no cache writes from MCP/TS; `dinoe pull` remains the only writer/provisioning path. |

## 3. Delivered behavior (0.21.0)

### 3.1 Shared template step budget

- `dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT = 500_000_000` is used by the CLI
  default `--max-steps`, MCP `MAX_TOOL_STEPS` (exec default/schema maximum and
  session start/send default/cap), and TypeScript
  `TEMPLATE_DEFAULT_MAX_STEPS` (exported from `@mavec/dinoe/control`;
  `LocalSandboxStore.exec` default when `options.maxSteps` is omitted).
- Core `DEFAULT_STEP_LIMIT` and SDK `DEFAULT_MAX_STEPS` remain **10,000,000**.
  Explicit smaller budgets still stop deterministically; there is no
  fallback/retry hiding `step_limit`. MCP output/session/transfer bounds and
  `MAX_TOOL_SESSIONS = 4` are unchanged.

### 3.2 CLI `create --image`

- `dinoe create NAME --image REF` loads the canonicalized cached image from the
  shared store cache read-only (never pulls), applies existing `--file`/`--dir`/
  `--device`/`--symlink` overlays in the established order, and creates the
  named sandbox. With no overlays the stored `fs.dinoefs` equals the cached
  canonical blob bytes; cache files are unchanged.
- `--image` conflicts with `--rootfs`, `--oci`, `--oci-ref`, `--oci-image` and
  registry flags (clap exit 2). Missing/invalid/corrupt cache states map to
  existing typed CLI errors (`not_found`/`invalid_input`/`corrupt_store`) with
  `dinoe image ls`/`dinoe pull` hints and no sandbox created on failure.

### 3.3 MCP `image_ls` and cached `sandbox_create`

- MCP surface grows **16 → 17 tools** with read-only `image_ls` (no
  arguments; returns `{"images": ImageInfo[]}` sorted by canonical reference,
  `[]` on an empty/absent cache) and optional `image` on `sandbox_create`
  (cache-only reference, no host path/network/pull, inline `files`/`dirs`/
  `symlinks` overlays applied over the cached base via shared Rust helpers;
  non-image creation behavior unchanged).
- `image_ls`/cached create validate through `ImageStore`; error mapping hides
  store paths: missing image text mentions `image_ls`/`dinoe pull`,
  `CorruptImageStore` maps to `"image cache is corrupt"`, other store I/O
  errors stay generic categories. Invalid/empty `image` is rejected.

### 3.4 TypeScript `LocalImageCache` and cached create

- `@mavec/dinoe/control` exports read-only `LocalImageCache` (`list()`,
  `info(reference)`, `get(reference)`) plus types `ImageSource`,
  `ImageProvenance`, `CachedImageInfo`, `CachedImage`; `get()` returns a live
  WASM `FilesystemImage` handle owned by the caller (close it; failed
  validation closes handles).
- Validation mirrors Rust `ImageStore`: canonical reference parsing; real
  cache directories; bounded regular files/no symlinks/oversize/short reads;
  strict `refs.json` (format 1, ≤1024 refs, ≤512 KiB, canonical sorted refs,
  64-hex digests, no unknown/duplicate keys or non-integer numbers); strict
  manifests (≤16 KiB, format 1, `linux/arm64`, `sha256:` rootfs, provenance
  source/reference/license rules, manifest SHA-256 equals filename); blob
  metadata ≤384 MiB; `get()` verifies blob SHA-256, decodes via WASM
  `FilesystemImage`, re-encodes and rejects noncanonical blobs. Errors use
  `corrupt image store: ...` for corruption; cache files are never written.
- Shared host-I/O helpers were extracted to internal `sdk/typescript/src/host-io.ts`
  (not a package export), preserving existing `control.ts` behavior.
- `LocalSandboxStore.create` accepts `image` (mutually exclusive with `rootfs`,
  `ociLayout`, `ociRef`, `ociImage`, `registryPolicy`, validated before I/O);
  applies existing inline `dirs`/`files`/`devices`/`symlinks` overlays over the
  cached base, then default `/dev` nodes and validation. The TS store also adds
  shared host-I/O helpers and template budget default above.

### 3.5 Unchanged compatibility surface

Workspace/SDK/fuzz version **0.21.0**; snapshot **v17**, WASM ABI **11**
(**0 imports, 82 exports = 79 functions + memory + 2 globals**), `DINOEFS`
**v3**, sandbox manifest **2**, image manifest/index **1**, **131** AArch64
syscalls, **17** MCP tools. No guest syscalls, guest network path, WASM ABI,
snapshot format, image format or trust boundary changed. Cache layout stays
`images/refs.json` + `images/manifests/sha256/<hex>.json` +
`images/blobs/sha256/<hex>`.

## 4. Trust, determinism and limits

- **Read-only consumers:** CLI `create --image`, MCP `image_ls`/
  `sandbox_create({image})` and TS `LocalImageCache`/`LocalSandboxStore.create({image})`
  never write/pull/mutate the cache and perform no network I/O. Only CLI
  `dinoe pull` (and `image rm`/prune) mutates the cache.
- **Trusted-local content-addressed state:** SHA-256 integrity is not
  authentication; provenance (`oci-registry`/`oci-layout`/`rootfs`, optional
  logical reference/license) is bounded metadata, no host paths stored.
- **Determinism/parity:** the same validated cached image plus the same overlay
  sequence must yield byte-identical `fs.dinoefs` across CLI, MCP and TS; with
  no overlays it equals the cached canonical blob bytes. Errors on missing,
  empty, invalid or corrupt images are fail-closed and leave no sandbox/cache
  mutation; MCP errors contain no host paths.
- **Bounds:** template budget 500M finite steps; cache limits above mirror
  Rust (refs ≤1024/≤512 KiB, manifest ≤16 KiB, license ≤256 B, provenance
  reference ≤1024 B, encoded image ≤384 MiB, plus default filesystem limits).
- **Remaining gaps:** MCP/TS cannot write/pull into the cache (host-side
  `dinoe pull` required); OCI runtime config (`Entrypoint`/`Cmd`/`Env`/
  `WorkingDir`/`User`) remains unapplied; cache remains single-writer with no
  cross-process lock; MCP sessions/transfers stay non-durable; authenticated
  artifacts, guest online package/DNS/TLS, x86-64 remain future work.

## 5. Verification ledger

### 5.1 Implementation commits (Tasks 1–4) and Task 5

- Task 1 `25f9fef` — feat: create named sandboxes from cached images in CLI
  (shared `TEMPLATE_DEFAULT_STEP_LIMIT`, `create --image`).
- Task 2 `c23ba38` — feat: add MCP cached-template listing, creation and 500M
  step budget (`image_ls`, `sandbox_create.image`, error mapping, fuzz seed).
- Task 3 `fb84226` — feat: add read-only `LocalImageCache` and cached create
  to TypeScript control (`host-io.ts`, `image-cache.ts`, budget default).
- Task 4 `f9e70fa` — bench: add M4b1 cached-template access evidence runner
  (`bench/m4b1_harness.py`, `m4b1_ts_probe.ts`,
  `run_m4b1_template_access.py`, `test_m4b1.py`, README).
- Task 5 — docs/version commit `docs: document M4b1 cached-template access and
  prepare 0.21.0` (workspace/SDK/fuzz/Cargo locks 0.21.0, version assertions,
  README/docs/spec/security/agent/TS/fuzz/bench research note and plan ledger).

### 5.2 Deterministic coverage implemented

- CLI tests (`crates/dinoe-cli/tests/images.rs`): cached base byte equality,
  overlay parity with `--rootfs`, missing/invalid/corrupt errors, option
  conflicts/no mutation/no network, 500M constant.
- MCP tests (`crates/dinoe-mcp/tests/image_contract.rs`, `mcp_contract.rs`):
  17 tools/schema, `image_ls` empty/sorted/corrupt, cached create base/overlay
  parity, safe error texts without host paths, non-image behavior, 500M cap and
  template budget default; fuzz seed `fuzz/seeds/mcp/image_ls.jsonl`.
- TS tests (`sdk/typescript/test/image-cache.test.ts`): `LocalImageCache`
  list/info/get happy path and malformed/corrupt matrix, handle closure,
  cache immutability, `create({image})` base/overlay parity with CLI, conflict
  validation, `LocalSandboxStore.exec` 500M default vs 10M core default;
  `host-io.ts` regression coverage.
- Runner/validator (`bench/test_m4b1.py`): synthetic payload schema/check/
  leak/version/ABI validations only; it does not write raw evidence in Task 5.

### 5.3 Task 5 quick gates (local, 2026-12-26, macOS arm64)

Run after version/docs edits; these are quick gates only and are superseded by
the Task 6 full gate matrix (Miri, fuzz smoke, cargo-deny, ABI/unsafe/sha2
scripts, MSRV, clippy wasm/fuzz, release builds and clean-tree evidence):

- `cargo fmt --all -- --check` — PASS.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — PASS.
- `cargo test --workspace --locked` — PASS: **643 passed, 0 failed, 0 ignored**
  across 85 test-result suites.
- TS build (`bun run scripts/build.ts --skip-cargo`, embedded existing release
  WASM 2,149,076 bytes sha256 `c8a6f04e82a84bd8…`), `bun run typecheck` — PASS;
  `bun test` — **115 passed, 0 failed, 11,380 `expect()` calls across 7 files**
  (Bun 1.3.14, 5.29 s). Note: these were run against the existing generated
  baseline WASM copy; Task 6 rebuilds release CLI/WASM and embedded module at
  0.21.0 before clean-tree evidence.
- Python `test_gap_probes.py`, `test_m4a1_dx.py`, `test_m4a2.py`,
  `test_m4a3.py`, `test_m4b1.py -v` — PASS: **56 tests OK** (28 gap probes, 8
  M4a1 DX, 4 M4a2, 6 M4a3 validator, 10 M4b1 validator; 0.171 s).
- `cargo check --workspace --all-targets` regenerated `Cargo.lock` only for
  0.20.0 → 0.21.0 package versions; `cargo metadata --manifest-path
  fuzz/Cargo.toml` regenerated `fuzz/Cargo.lock` only for the same version
  bumps; both `--locked` workspace test/clippy commands succeeded.

### 5.4 Clean-tree measured evidence (Task 6 — pending)

- Raw JSON: `bench/results/raw/m4b1_template_access.json` — placeholder:
  **not yet generated** (requires clean tree, release CLI `dinoe 0.21.0`,
  release WASM ABI 11/0 imports/82 exports/79 functions, embedded TS WASM match,
  pinned `python:3.11-alpine3.22` digest
  `python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`).
- Clean-tree git head / timestamp / CLI and WASM byte sizes/hashes / embedded
  WASM hash — placeholder: pending Task 6.
- Pull once via `dinoe pull py:3.11 --rootfs`; cache manifest/rootfs digests
  and read-only invariant — placeholder: pending Task 6.
- CLI `create --image` timing, cached blob `fs.dinoefs` sha256 equality,
  overlay hash equality, cached Python `python3 -S -c` output `py-ok (3, 11)`,
  steps, unsupported syscalls, default 500M budget — placeholder: pending Task 6.
- MCP `image_ls`/`sandbox_create`/`sandbox_exec` parity, timings, tool count
  17, 500M schema max/default, rejection messages/no host path leaks —
  placeholder: pending Task 6.
- TS `LocalImageCache` list/info/get parity, `LocalSandboxStore.create({image})`
  base/overlay hashes, `exec` Python parity/steps under default 500M budget,
  timings, rejection messages — placeholder: pending Task 6.
- All 10 checks true (`cacheReadOnly`, `cliCacheParity`, `mcpImageParity`,
  `tsImageParity`, `overlayParity`, `templatePythonParity`, `templateBudget`,
  `invalidRejected`, `noHostPaths`, `abiSurface`) and validator
  `test_m4b1.py` pass counts — placeholder: pending Task 6.

### 5.5 Full gates, reviews and delivery (Tasks 6–7 — pending)

- Full local gate matrix (fmt workspace+fuzz, clippy workspace/wasm/fuzz,
  MSRV 1.87, workspace tests, Bun typecheck+test, Python tests, cargo-deny
  root+fuzz, ABI/unsafe/sha2 checks, Miri x86_64+aarch64, fuzz smoke) —
  placeholder: pending Task 6.
- Fresh read-only reviews A/B, final whole-branch review, scoped re-review,
  merge/push, green GitHub Actions delivery run, clean `HEAD == origin/main` —
  placeholder: pending Task 7.
