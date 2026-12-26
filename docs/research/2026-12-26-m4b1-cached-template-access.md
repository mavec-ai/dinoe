# M4b1 research record — cached template access across CLI, MCP and TypeScript

**Status:** delivered in workspace/SDK **0.21.0** (M4b1); branch
`m4b1-template-access` (tip `da6e23f4248871a372298cc682c7e11e877f25c3`)
merged to `main` as merge commit `f7924451a6e39835e7e3b859aeee2d229b5c69db`.
Tasks 1–6 commits through `55f221c`/`54e4a24`/`8041c4a`; review docs
`2439b45`/`da6e23f`; clean-tree raw evidence
(`bench/results/raw/m4b1_template_access.json`, raw `git_head 55f221c`,
`2026-12-26T12:42:26Z`, evidence commit `54e4a24`) and the full local gate
matrix are recorded below. Reviews closed: fresh read-only reviews A/B, final
whole-branch review (Ready to merge, no Critical/Important; 3 Minor docs
wording fixes applied) and scoped re-review PASS. GitHub Actions delivery run
`51954091632`
(https://github.com/mavec-ai/dinoe/actions/runs/51954091632) succeeded on
`f792445`; docs-only follow-up CI verified green before final delivery.
Measured 0.21.0 values below come from the clean-tree run recorded in the raw
JSON; historical M4a1/M4a2/M4a3 measured evidence remains preserved in its own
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

No M4b1 timings were measured in Task 5; the Task 6 clean-tree measured run is
recorded in §5.4 (its Python run took 55,776,036 steps, close to the historical
M4a2 55,781,537-step figure, and ran under the shared 500M template budget).

## 2. Comparison of options

| Option | Verdict |
|---|---|
| Keep cache CLI-only and add separate MCP/TS pull importers | Rejected: duplicates network/policy surface and breaks the rule that only `dinoe pull` provisions/caches images. |
| Let MCP/TS read the shared cache without strict independent validation | Rejected: malformed `refs.json`/manifests/blobs, symlinks, oversized files, digest mismatches and noncanonical `DINOEFS` must fail closed on every host surface; MCP must not leak store paths. |
| Read-only Rust consumers (CLI/MCP) + independent strict TS reader over the same layout | Chosen: reuses existing Rust `ImageStore` and overlay helpers; TS mirrors the validation/canonicalization rules over host `node:fs` and the WASM `FilesystemImage` codec; cache format stays image manifest/index format 1 with canonical `DINOEFS` v3 blobs. |
| Keep 10M step defaults for MCP/TS while adding cache access | Rejected: measured Python template startup needs ~55.8M steps, so MCP/TS cached templates would still fail with `step_limit`; a shared bounded 500M template budget matches the existing CLI default while core/SDK defaults stay 10M. |
| Add guest syscalls, network policy, or cache-write/pull APIs | Out of scope: no new guest syscalls, no reader network access, no cache writes from MCP/TS; CLI `dinoe pull` is the only provisioning writer; CLI `image rm`/best-effort prune removes cache entries. |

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
  TS cache metadata omits store paths, while TS errors follow existing
  local-store conventions and can include resolved cache/store paths.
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
- Task 5 — docs/version commit `55f221c` (`docs: document M4b1 cached-template
  access and prepare 0.21.0`): workspace/SDK/fuzz/Cargo locks 0.21.0, version
  assertions, README/docs/spec/security/agent/TS/fuzz/bench research note and
  plan ledger.
- Task 6 — bench evidence commit `54e4a24` (`bench: record clean-tree M4b1
  cached-template access evidence`) plus the Task 6 measured docs update
  `8041c4a`: full local gate matrix, clean-tree raw evidence and measured
  values recorded in §5.4/§5.5.
- Task 7 — review docs commits `2439b45` and `da6e23f`; final whole-branch
  review Ready to merge (no Critical/Important; 3 Minor docs wording fixes)
  and scoped re-review PASS; branch merged as `f792445`, delivery run
  `51954091632` succeeded, docs-only follow-up CI verified green before final
  delivery.

### 5.2 Deterministic coverage implemented

- CLI tests (`crates/dinoe-cli/tests/images.rs`): cached base byte equality,
  overlay parity with `--rootfs`, missing/corrupt errors, option conflicts
  (rootfs/oci-image samples; declarative clap covers the rest), cache
  immutability/no sandbox on failure, 500M constant. Invalid-reference
  rejection is covered by shared `dinoe-control` store tests
  (`image_cache_contract`) plus the raw runner CLI rejection; the no-network
  check is structural (no network flags/branch), not a runtime network-block
  probe.
- MCP tests (`crates/dinoe-mcp/tests/image_contract.rs`, `mcp_contract.rs`):
  17 tools/schema, `image_ls` empty/sorted/corrupt, cached create base/overlay
  parity, safe error texts without host paths, non-image behavior, 500M cap and
  template budget default; fuzz seed `fuzz/seeds/mcp/image_ls.jsonl`.
- TS tests (`sdk/typescript/test/image-cache.test.ts`): `LocalImageCache`
  list/info/get happy path and malformed/corrupt matrix, cache immutability,
  `create({image})` base/overlay parity with CLI, conflict/reference
  validation, `LocalSandboxStore.exec` 500M default vs 10M core default,
  `host-io.ts` regression coverage. Normal-path `get()` handle closes are
  exercised; failure-path handle cleanup is reviewed but has no direct
  failure-path handle-close test yet (deferred minor).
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

### 5.4 Clean-tree measured evidence (Task 6, 2026-12-26)

Run once on a clean tree at `55f221c5a84e7f892e910eb3fd6823b8e499ecf4`
(workspace/SDK/fuzz 0.21.0), then committed as raw evidence `54e4a24`; no
code/docs fixes were needed after the gates. Host: macOS-27.3.1-arm64
(`arm64`, Apple M3). Raw file:
`bench/results/raw/m4b1_template_access.json` (**15,311 bytes**, sha256
`674c269c83971b774bd90ed6e2a01c6cf7d6f28f4e3d862a23e62393823d2e45`),
timestamp `2026-12-26T12:42:26Z`, `git_dirty:false`, no host-path leaks.

- **Release artifacts / ABI:** CLI `dinoe 0.21.0` **6,735,936 bytes**, sha256
  `e86cdcb0d6a4425115bb3c65acbeea16c30b0c6f7b24cfde898fff849130cc5d`;
  release WASM **2,149,076 bytes**, sha256
  `099fb82c9d52bf166d9f35bc6ce350d9881bd3a07941430506bb156f3f222598`,
  ABI **11**, **0 imports, 82 exports** (79 functions + memory + 2 globals).
  Embedded TS `sdk/typescript/src/wasm.generated.ts` **2,865,652 bytes**,
  sha256 `940c290bca1953751855835cd9ebc6b25ab363cb21c470380ddb1906eb73a5e0`;
  its base64 module, constants and `sdk/typescript/dinoe_wasm.wasm` copy are
  byte-identical to the release WASM (same 2,149,076 bytes/sha256).
- **Pinned template:** `python:3.11-alpine3.22` repo digest
  `python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489`;
  pulled once via CLI as reference `docker.io/library/py:3.11`, manifest
  `sha256:719a9c02c7cfad84cbf286407b205643bb565ec1e4dd32d2bcd5fd85bfb35747`,
  rootfs `sha256:17fe6c00c742eae59ee4b4352ba464ea59be6365d7ad37d547ab01d5358e37d9`,
  architecture `linux/arm64`, provenance `{"source":"rootfs"}`.
- **Cache (read-only invariant):** `images/refs.json` 146 bytes sha256
  `499cc3323340f0b5814b523097e7cfd42986f1fa8f226964b87b2db866933851`;
  manifest 157 bytes sha256 `719a9c…b35747`; canonical `DINOEFS` v3 blob
  **58,782,471 bytes** sha256 `17fe6c…e37d9`; total cache 58,782,774 bytes,
  1 ref, refs/digests validated, `blobVersion:3`, byte-identical before/after
  all CLI/MCP/TS consumers (`unchanged:true`).
- **CLI:** `pull` median 462.8341 ms (1 run, exit 0); `create --image` base
  median 484.5871 ms with stored `fs.dinoefs` 58,782,471 bytes sha256
  `17fe6c…e37d9` (equals cached blob); overlay create median 516.4089 ms with
  `fs.dinoefs` 58,782,701 bytes sha256
  `56e820fecc4f5000b6e0b640bae7314dccac580d932e2ba705de3f1651274f66`;
  cached `python3 -S -c ...` exec median 1323.8389 ms, `status:"exited"`,
  `guestExitCode:0`, stdout `py-ok (3, 11)\n`, `stderrOutput:""`,
  **55,776,036 steps**, `unsupportedSyscalls:[]`, default `maxSteps`
  500,000,000. Missing/invalid image rejections: `not_found` /
  `invalid_input` with exact `image_ls`/`dinoe pull` and reference hints,
  `sandboxCreated:false`.
- **MCP:** 17 tools; `image_ls` 3-run median 0.112 ms (runs 0.1754/0.112/0.0942
  ms) returning the same validated `ImageInfo`; cached base create 507.15 ms
  (fs 58,782,471 bytes sha256 `17fe6c…e37d9`), overlay create 431.6421 ms (fs
  58,782,701 bytes sha256 `56e8…4f66`); cached Python `sandbox_exec` median
  1323.3244 ms, `exitCode:0`, identical `py-ok (3, 11)\n` stdout and
  **55,776,036 steps**, `unsupportedSyscalls:[]`, schema max 500,000,000.
  Missing image returns `image "docker.io/library/m4b1-missing:latest" not
  found in cache; list cached images with \`image_ls\` or pull host-side with
  \`dinoe pull docker.io/library/m4b1-missing:latest\``; both rejections
  `isError:true`, `sandboxCreated:false`, no store/host paths.
- **TypeScript:** probe exit 0, stderr `""`; `LocalImageCache.list()` median
  1.2305 ms (3 runs), `info()` median 1.055 ms, `get()` median 493.1577 ms
  with 58,782,471-byte sha256 `17fe6c…e37d9`; `LocalSandboxStore.create`
  cached base median 547.8791 ms (fs 58,782,471 bytes sha256 `17fe6c…e37d9`),
  overlay median 569.0733 ms (fs 58,782,701 bytes sha256 `56e8…4f66`);
  `LocalSandboxStore.exec` cached Python median 1974.2762 ms,
  `exitCode:0`, identical stdout/`stderrOutput:""`, **55,776,036 steps**,
  `unsupportedSyscalls:[]`, `templateDefaultMaxSteps:500000000` and
  `coreDefaultMaxSteps:10000000`. Missing/invalid rejections exact TS messages
  (`image "docker.io/library/m4b1-missing:latest" not found in cache`;
  `invalid OCI image reference: reference must not include a URL scheme; pass
  host/repository[:tag][@digest]`), `sandboxCreated:false`.
- **Parity/checks:** base `fs.dinoefs` sha256 equals the cache blob digest
  across CLI/MCP/TS; overlay `fs.dinoefs` bytes/sha256 (58,782,701 bytes,
  `56e8…4f66`) are identical across CLI/MCP/TS and differ from the cached
  blob; stdout and step count (55,776,036) are identical across all three
  surfaces. All 10 checks are `true`: `cacheReadOnly`, `cliCacheParity`,
  `mcpImageParity`, `tsImageParity`, `overlayParity`, `templatePythonParity`,
  `templateBudget`, `invalidRejected`, `noHostPaths`, `abiSurface`.
  Validator `python3 -m unittest bench/test_m4b1.py -v` — **10 tests OK**
  (0.055 s; full Python suite **56 OK**, §5.5). Runner wall time 12.372 s
  (single run; no reruns). The raw runner records missing and invalid image
  rejections only; corrupt-cache rejection is covered by the deterministic
  CLI/MCP/TS test suites (§5.2), not this raw cross-surface runner.

### 5.5 Full gates, reviews and delivery (Tasks 6–7)

- **Task 6 full local gate matrix (2026-12-26, macOS 27.3.1 arm64, clean tree
  `55f221c`) — PASS:**
  - Release CLI 0.21.0 built in 23.795 s (6,735,936 bytes, sha256
    `e86cdcb0…130cc5d`); release WASM built in 18.079 s (2,149,076 bytes,
    sha256 `099fb82c…f222598`); TS embed (`build.ts --skip-cargo`) matches;
    `scripts/check-wasm-abi.py` 0 imports / 82 exports / 79 functions / ABI 11;
    `scripts/check-unsafe-policy.sh` PASS;
    `scripts/check-fuzz-sha2-soft.py` PASS (1 soft-backend fingerprint after
    fuzz build).
  - `cargo fmt --all -- --check` and fuzz-workspace fmt PASS; native workspace
    clippy, wasm32 `dinoe-wasm` clippy and fuzz clippy all `-D warnings` PASS.
  - `cargo +1.87.0 check --workspace --all-targets --locked` (MSRV 1.87) PASS.
  - `cargo test --workspace --locked` — **643 passed, 0 failed, 0 ignored**
    across 85 test-result suites (1:01.62 wall).
  - Bun 1.3.14 `bun run typecheck` PASS; `bun test` — **115 passed, 0 failed,
    11,380 `expect()` calls across 7 files** (2.54 s; 2.551 s wall) over the
    rebuilt embedded release WASM.
  - Python `test_gap_probes.py` + `test_m4a1_dx.py` + `test_m4a2.py` +
    `test_m4a3.py` + `test_m4b1.py -v` — **56 tests OK** (28/8/4/6/10) in
    0.125 s (0.215 s wall); standalone `test_m4b1.py` **10 tests OK** (0.055 s).
  - `cargo deny --locked check -D warnings` and fuzz-workspace
    `--config fuzz/deny.toml` — **advisories/bans/licenses/sources ok**
    (cargo-deny 0.22.3).
  - Miri `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib`
    (unfiltered): **11 passed, 0 failed, 2 ignored of 13** on host aarch64
    (95.97 s test time; 46.269 s wall) and, after `miri setup --target
    x86_64-unknown-linux-gnu`, **11 passed, 0 failed, 2 ignored of 13** on
    x86_64 Linux target (95.77 s; 47.331 s wall). Ignored tests are the 1 MiB
    artifact encode/restore budget tests; phase/pointer coverage runs.
  - Fuzz smoke `FUZZ_RUNS=16 ./fuzz/run.sh smoke` — **8/8 targets** (elf, cpu,
    network, snapshot, fsimage, oci_layer, mcp, sandbox), 16 executed units
    each = **128 inputs**, no crashes/artifacts (46.489 s wall).
- **Task 6 status:** full local gates PASS, clean-tree evidence recorded and
  validated (`git_dirty:false`, all 10 checks true). No gate fixes were
  needed; no reruns were needed except the expected `sha2` check after fuzz
  build (initially no fuzz fingerprints existed).
- **Task 7 status — closed/delivered:** fresh read-only reviews A/B and the
  final whole-branch review are complete (Ready to merge, no Critical/Important;
  3 Minor docs wording fixes applied), with scoped re-review PASS. Branch
  `m4b1-template-access` (tip `da6e23f4248871a372298cc682c7e11e877f25c3`)
  merged to `main` as merge commit
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`; GitHub Actions delivery run
  `51954091632`
  (https://github.com/mavec-ai/dinoe/actions/runs/51954091632) on head
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`: created
  `2026-12-26T13:25:17Z`, completed **success** `2026-12-26T13:30:32Z`; all
  six jobs succeeded — `msrv` (`13:26:32Z`), `rust-and-sdk` (`13:30:31Z`),
  `dependency-policy` (`13:25:48Z`), `miri (ubuntu-latest)` x86_64
  (`13:26:56Z`), `miri (ubuntu-24.04-arm)` aarch64 (`13:27:37Z`), `fuzz-smoke`
  (`13:26:46Z`). Evidence relationship unchanged: raw `git_head 55f221c`,
  timestamp `2026-12-26T12:42:26Z`, evidence commit `54e4a24`, measured docs
  `8041c4a`, review docs `2439b45`/`da6e23f`, branch tip `da6e23f`, merge
  `f792445`. This docs-only closure follow-up is verified green by its
  docs-only CI and final `HEAD == origin/main`/clean-tree state after that push
  before final delivery.
