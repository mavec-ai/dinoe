# M3g: Host-Mediated Registry OCI Pull and Network Policy — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add host-side, policy-gated OCI registry pulling (pull-only OCI Distribution subset) to the native CLI and TypeScript `LocalSandboxStore`, reusing M3b layer verification/apply without changing the WASM engine or guest ABI.

**Architecture:** `dinoe-oci` gets a bounded reference parser, an immutable `RegistryPolicy`, a transport-agnostic `RegistryClient` protocol implementation (manual redirects, Bearer challenge/token exchange, digest/size/content-type verification, limited bodies) over a `RegistryTransport` trait, an optional `ureq` rustls transport feature, and a shared manifest/config/layer importer reused with local layout import. `LocalSandboxStore` gets a host `fetch` implementation in `oci-registry.ts` plus the same shared apply helper. CLI flags wire policy/transport; MCP and guest syscalls are unchanged.

**Tech Stack:** Rust workspace (edition 2024, MSRV 1.87), `dinoe-oci` (serde/serde_json/sha2/thiserror), optional `ureq 3.6` (`default-features = false`, feature `rustls`), TypeScript/Bun `fetch`, existing `FilesystemImage.applyOciLayer`.

**Spec:** `docs/research/2026-12-24-m3g-registry-oci-pull.md` (authoritative research/probes/design/deviations); design spec addendum §19 to be added in Task 7.

## Global Constraints

- Apache-2.0 clean-room; no upstream code copied; `#![forbid(unsafe_code)]` on all crates including `dinoe-oci`; no new WASM imports/exports.
- Version matrix target: workspace/SDK **0.12.0**; snapshot **v10**, WASM ABI **5**, syscalls **114**, `DINOEFS` **v3**, manifest format **2** unchanged.
- Reuse M3b limits: JSON 4 MiB, blob 64 MiB, decompressed tar 64 MiB, 65,536 tar entries, index depth 8, descriptors 4,096, cumulative metadata 64 MiB, zstd window 32 MiB.
- New hard bounds: reference ≤ 1024 bytes, repository ≤ 255, tag ≤ 128, host ≤ 253 / label ≤ 63, allowed hosts ≤ 64, URL ≤ 2048 bytes, redirects ≤ 5, auth acquisitions ≤ 2, token response ≤ 64 KiB, token ≤ 16 KiB, challenge ≤ 8 KiB, one 60 s HTTP request timeout, sanitized error text.
- No network access by default: every registry, token realm and redirect target `host[:port]` must be in `allowed_hosts`; HTTPS only except opt-in HTTP to loopback literals (`localhost`, `127.0.0.0/8`, `[::1]`); no env proxy; no automatic redirects; no retries; no custom CA/insecure TLS.
- Anonymous Bearer challenge exchange and unauthenticated registries only; no Basic/private credentials, no secret persistence/logging, no push/HEAD/Range/tags/referrers/descriptor `urls`, no Docker schema 2 media types.
- MCP tools stay host-path/network-free; guest syscalls/network unchanged; `--oci-image`/`ociImage` is a host create action only.
- Zero fmt/clippy warnings native and wasm32; all Rust/TS/SDK/Alpine gates green; independent review fixes verified.

## Review Focus

- Reference edge cases: IPv6 `[::1]:5000`, hostname/port validation, uppercase repository rejection, `tag@digest`, default `latest`, Docker Hub `library/` and `index.docker.io` alias, length caps, percent/control/query/fragment rejection.
- Policy bypass paths: token realm on unlisted host, redirect to unlisted/HTTP non-loopback host, redirect loop/over-limit, Authorization leaking cross-origin, env proxy bypass, tag-only reference under `require_digest`.
- Response bounds/verification: chunked or lying `Content-Length` exceeding max body, token >16 KiB, malformed/oversized challenge, digest header mismatch, root digest pin mismatch, nested descriptor size/digest mismatch, wrong Content-Type/missing header, error body sanitization.
- Auth lifecycle: 401→token→retry, token cache across manifest/config/layer requests, one refresh on expiry, two-acquisition cap, malformed non-Bearer challenge, token endpoint 4xx/redirect/policy denial, no auth header on token or cross-origin redirect requests.
- Transaction/parity: failed create leaves no store sandbox/partial state; pulled image bytes identical to equivalent `--oci`/`ociLayout`; extras/devices order preserved; TS error prefixes and policy behavior match Rust.

---

### Task 1: Rust OCI image reference parser

**Files:**
- Create: `crates/dinoe-oci/src/reference.rs`
- Modify: `crates/dinoe-oci/src/lib.rs` (module/export, `OciError` variants)
- Test: `crates/dinoe-oci/tests/registry_reference_contract.rs` (new; can use `dinoe_oci::ImageReference`)

**Interfaces:**
- Consumes: `crate::model::parse_sha256_digest`, `OciError`.
- Produces:
  - `pub mod reference;` and `pub use reference::ImageReference;` in `lib.rs`.
  - `pub enum OciError` adds `Reference(String)` (`invalid OCI image reference: {0}`), `Policy(String)` (`OCI registry policy: {0}`), `Registry(String)` (`OCI registry pull failed: {0}`).
  - `ImageReference::parse(input: &str) -> Result<Self, OciError>`; methods `canonical(&self) -> String`, `registry(&self) -> &str` (canonical user registry e.g. `docker.io` or `host[:port]`), `endpoint_host(&self) -> &str`, `endpoint_port(&self) -> Option<u16>`, `repository(&self) -> &str`, `tag(&self) -> Option<&str>`, `digest(&self) -> Option<&str>`, `manifest_target(&self) -> &str`, `is_loopback(&self) -> bool`; `impl Display` delegates `canonical()`.
  - `pub(crate) struct HostPort` (host lowercase, `port: Option<u16>`, `loopback: bool`); `pub(crate) fn parse_host_port(raw: &str) -> Result<HostPort, String>`; `HostPort::matches_url(&self, host: &str, port: Option<u16>, scheme_default_port: Option<u16>) -> bool`.

**Steps:**
- [x] **Step 1: Write failing reference tests** covering:
  - `alpine` → canonical `docker.io/library/alpine:latest`, registry `docker.io`, endpoint host `registry-1.docker.io`, repository `library/alpine`, tag `Some("latest")`, digest `None`, target `latest`.
  - `library/alpine:3.22` → `docker.io/library/alpine:3.22`; `myorg/app` → `docker.io/myorg/app:latest`.
  - `docker.io/alpine` → `docker.io/library/alpine:latest`; `index.docker.io/ns/app:tag` → `docker.io/ns/app:tag`; `registry-1.docker.io/library/alpine` stays `registry-1.docker.io/library/alpine:latest`.
  - `registry.example:5000/ns/app:Tag-1.0@sha256:<64 hex>` → canonical keeps tag+digest, digest `Some`, manifest target digest.
  - `ghcr.io/OWNER/Repo` rejected (uppercase repository); `GHCR.io/owner/repo` accepted with host `ghcr.io`.
  - `localhost:5001/repo`, `127.0.0.1:5001/repo`, `[::1]:5001/repo` accepted with `is_loopback() == true`, ports preserved.
  - Reject: empty, over 1024 bytes, control/whitespace/backslash/`?`/`#`, `user@host/repo`, `http://x/repo`, empty/double/leading/trailing path components, repository >255, tag >128 or `-bad`/empty tag, non-sha256/invalid/uppercase digest, host label invalid/port 0/65536/leading `+`, unbracketed IPv6.
- [x] **Step 2: Run test to verify it fails** (`cargo test -p dinoe-oci --test registry_reference_contract` fails to compile/assert).
- [x] **Step 3: Implement `reference.rs` and `OciError` variants** per research §4.1/§4.2 (Docker domain split `localhost`/`.`/`:`/`[`, `docker.io`/`index.docker.io` aliases, default `library/`, default tag only when no tag/digest, host validation/IPv4/IPv6 bracket, canonical lowercasing; `HostPort` for policy reuse).
- [x] **Step 4: Run reference tests + existing `cargo test -p dinoe-oci` and fmt/clippy**; expected all pass, no warnings.
- [x] **Step 5: Commit** `git add crates/dinoe-oci && git commit -m "M3g: add bounded OCI image reference parser"` (local commit; final push in Task 8).

### Task 2: Shared bounded image importer refactor

**Files:**
- Create: `crates/dinoe-oci/src/importer.rs`
- Modify: `crates/dinoe-oci/src/lib.rs`, `crates/dinoe-oci/src/layout.rs`

**Interfaces:**
- Consumes: existing `ImageManifest`, `ImageConfig`, `apply_oci_layer`, constants/limits, `OciError`.
- Produces:
  - `pub(crate) trait BlobSource` with `fn read_blob(&mut self, descriptor: &Descriptor, max: usize, what: &str) -> Result<Vec<u8>, OciError>;` and `fn read_metadata_blob(&mut self, descriptor: &Descriptor, what: &str) -> Result<Vec<u8>, OciError>;` (default calls `read_blob(..., MAX_OCI_JSON_BYTES, what)` then charges through `fn charge_metadata(&mut self, bytes: usize) -> Result<(), OciError>`).
  - `pub(crate) fn apply_image_manifest<S: BlobSource + ?Sized>(source: &mut S, manifest_bytes: &[u8], image: &mut FilesystemImage, limits: &Limits) -> Result<(), OciError>` containing the current manifest parse/schema/mediaType/config-descriptor/layer-mediaType/config parse/architecture/os/rootfs/diff_ids/layer apply validation.
  - `pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &[u8], what: &str) -> Result<T, String>` shared helper.
  - `LayoutReader` implements `BlobSource` preserving current messages (`invalid {what} descriptor`, `{what} blob ... exceeds`, size/digest mismatch).

**Steps:**
- [x] **Step 1: Capture existing layout/layer tests green as baseline** (`cargo test -p dinoe-oci --test layout_contract --test layer_contract`); no new tests yet (pure refactor with existing regression suite).
- [x] **Step 2: Implement `importer.rs` + adapt `layout.rs`** so `import_layout_inner` reads manifest (selected) and calls `apply_image_manifest`, while `LayoutReader` implements `BlobSource`; preserve existing layout metadata charging (index + layout charge, metadata blob charge) and errors.
- [x] **Step 3: Run `cargo test -p dinoe-oci` + fmt/clippy**; expected all existing tests pass without assertion changes.
- [x] **Step 4: Commit** `crates/dinoe-oci && git commit -m "M3g: extract shared bounded OCI image importer"`.

### Task 3: Rust registry protocol, policy and fake-transport contracts

**Files:**
- Create: `crates/dinoe-oci/src/registry.rs`
- Modify: `crates/dinoe-oci/src/lib.rs` (feature `registry`, modules/exports, default features `["layout","registry"]`)
- Test: `crates/dinoe-oci/tests/registry_contract.rs`

**Interfaces:**
- Consumes: `ImageReference`, `HostPort`, `BlobSource`, `apply_image_manifest`, `Images/limits/constants`, `OciError`.
- Produces (exported from `lib.rs` under feature `registry`, default on):
  - `RegistryPolicy` (`new`, `allow_host(self, host: &str) -> Result<Self, OciError>`, `allow_insecure_loopback_http(self, bool) -> Self`, `require_digest(self, bool) -> Self`).
  - `RegistryRequest { pub url: String, pub headers: Vec<(String, String)>, pub max_body: usize }`, `RegistryResponse { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }`, `RegistryTransportError::{ResponseTooLarge, Other(String)}`, `pub trait RegistryTransport { fn get(&mut self, request: &RegistryRequest) -> Result<RegistryResponse, RegistryTransportError>; }`.
  - `pub fn import_registry_empty(reference: &str, policy: &RegistryPolicy, transport: &mut dyn RegistryTransport, limits: &Limits) -> Result<FilesystemImage, OciError>` and `pub fn import_registry(...)` (same args, adds default devices).
  - Constants in `registry` (and lib re-export where useful): `MAX_OCI_REFERENCE_BYTES=1024`, `MAX_REGISTRY_ALLOWED_HOSTS=64`, `MAX_REGISTRY_URL_BYTES=2048`, `MAX_REGISTRY_REDIRECTS=5`, `MAX_REGISTRY_AUTH_ATTEMPTS=2`, `MAX_REGISTRY_TOKEN_RESPONSE_BYTES=64*1024`, `MAX_REGISTRY_TOKEN_BYTES=16*1024`, `MAX_REGISTRY_CHALLENGE_BYTES=8*1024`, `REGISTRY_TIMEOUT_SECONDS=60`.

**Steps:**
- [x] **Step 1: Write failing `registry_contract.rs` tests with a deterministic `FakeTransport`** (records requests; hands out queued responses by URL; asserts policy check occurred before transport):
  - Full pull from local-layout-generated manifest/config/layer (small gzip tar) via index root and via direct manifest; `import_registry_empty`/`import_registry` image bytes equal `import_layout_empty`/`import_layout` for same fixture; default `/dev` behavior.
  - Index selection skips unknown media types with missing blob, selects first `linux/arm64` variant None/v8; nested index works to depth 8, depth 9 fails `Layout`/limit; no matching platform fails; descriptor scan >4096 fails; cumulative metadata >64 MiB fails; JSON >4 MiB fails; layer descriptor size >64 MiB fails before blob request; blob actual > descriptor size / transport `ResponseTooLarge` fails; digest/size mismatches fail; root manifest `Content-Type` missing/wrong/with parameters (parameters accepted) and body `mediaType` mismatch; `Docker-Content-Digest` invalid/mismatch; root digest ref mismatch; tag ref accepted; `require_digest` rejects tag before any transport request.
  - Policy: default policy denies registry host before transport; allow host allows; unlisted redirect Location -> `Policy`; loopback HTTP rejected unless opt-in and host non-loopback HTTP rejected; loopback HTTP allowed; URL userinfo/fragment/control/long URL rejected; token realm host denied -> `Policy`; allowed host max/validation; URL host/port matching.
  - Bearer auth: manifest 401 with Bearer challenge → token GET with percent-encoded `service`/`scope` and no Authorization → retry with `Bearer <token>` → cached token used on config/layer requests without 401; 401 with cached token triggers one refresh and succeeds; third 401 fails after 2 acquisitions; malformed/missing realm, Basic-only, non-b64token/empty/oversized token, token response >64 KiB, token endpoint 404/500/redirect policy failure; token response `access_token` only accepted; `token` preferred if both; error bodies with token not echoed.
  - Redirects: same-origin 307 preserves Authorization; cross-origin 307 to allowed CDN strips Authorization; post-cross-origin redirect back to registry does not re-add Authorization; redirect loop >5 fails; missing/invalid Location fails; root-relative Location resolves; 303 GET works; final non-200 404/429/500 fails with sanitized OCI error code/message and never huge/control-laden body.
- [x] **Step 2: Run failing test** (`cargo test -p dinoe-oci --test registry_contract`).
- [x] **Step 3: Implement `registry.rs`** per research §4.2/§4.3: policy/URL parser/resolver/origin matching, auth challenge parser/token cache/attempt loop, manual redirects/auth stripping, content-type/digest/size/body caps, root index traversal, `RegistryBlobSource` over `RegistryTransport`, shared importer call, defaults+validate, sanitized OCI/OAuth error extraction.
- [x] **Step 4: Run `cargo test -p dinoe-oci` including layout/layer/reference/registry + fmt/clippy**; expected all pass.
- [x] **Step 5: Commit** `crates/dinoe-oci && git commit -m "M3g: add policy-gated OCI registry pull protocol"`.

### Task 4: Optional `ureq` native HTTPS transport

**Files:**
- Create: `crates/dinoe-oci/src/ureq_transport.rs` (cfg `feature = "ureq"`)
- Modify: `crates/dinoe-oci/Cargo.toml` (optional `ureq = { version = "3.6", default-features = false, features = ["rustls"] }`; feature `ureq = ["registry", "dep:ureq"]`), `crates/dinoe-oci/src/lib.rs` (cfg module/re-export)
- Test: `crates/dinoe-oci/tests/ureq_transport_contract.rs` (`#![cfg(feature = "ureq")]`, local `TcpListener` HTTP loopback server)

**Interfaces:**
- Produces: `UreqTransport` with `pub fn new() -> Self`, `pub fn with_timeout(timeout: std::time::Duration) -> Self`, `impl Default`, `impl RegistryTransport for UreqTransport`.

**Steps:**
- [x] **Step 1: Write failing transport tests** with local `TcpListener` server: gets status/headers/body; 4xx/5xx returned as `Ok` response (not error); 302 not auto-followed; `max_body` exact-limit succeeds and +1 returns `ResponseTooLarge`; timeout returns `Other` (use `with_timeout(50ms)` server sleeps); headers are case-preserving values accessible; invalid URL transport error; `proxy(None)`/no redirect not directly observable but config reviewed.
- [x] **Step 2: Run test with `--features ureq` to see failure**.
- [x] **Step 3: Implement `UreqTransport`** using `ureq::config::Config::builder().http_status_as_error(false).max_redirects(0).max_redirects_will_error(false).proxy(None).timeout_global(Some(timeout)).max_response_header_size(64*1024).build()`; `agent.get(url).header(...).call()`; status/headers/body via `body_mut().with_config().limit(max as u64).read_to_vec()`; map `BodyExceedsLimit`→`ResponseTooLarge`, others→`Other`; validate max usize→u64.
- [x] **Step 4: Run `cargo test -p dinoe-oci --features ureq` + fmt/clippy (native + wasm target ensure feature off)**; expected pass.
- [x] **Step 5: Commit** `crates/dinoe-oci && git commit -m "M3g: add optional ureq rustls registry transport"`.

### Task 5: CLI `create --oci-image` + policy flags + end-to-end tests

**Files:**
- Modify: `crates/dinoe-cli/Cargo.toml` (dinoe-oci features `["layout","ureq"]`), `crates/dinoe-cli/src/main.rs` (`CreateArgs`, `create`)
- Test: `crates/dinoe-cli/tests/oci_registry.rs` (new; local `TcpListener` test registry helper)

**Interfaces:**
- Consumes: `dinoe_oci::{RegistryPolicy, UreqTransport, import_registry_empty}`; existing `apply_image_extras_with_devices`.
- Produces CLI options:
  - `--oci-image <REF>` conflicts with `--rootfs`, `--oci`, `--oci-ref`.
  - `--registry-allow <HOST>` repeatable, requires `--oci-image`.
  - `--registry-allow-insecure-loopback-http` bool, requires `--oci-image`.
  - `--registry-require-digest` bool, requires `--oci-image`.
  - Create path builds `RegistryPolicy`, calls `import_registry_empty`, applies extras with devices same order, persists store once/atomic; JSON/summary/store formats unchanged.

**Steps:**
- [x] **Step 1: Write failing CLI tests** using a local loopback HTTP registry server (`TcpListener` thread serving `/v2/<name>/manifests/<ref>`, `/v2/<name>/blobs/<digest>`, optional `/token` + 401 + cross-port redirect; generate small OCI layout from existing helper style and serve manifest/index/config/layer):
  - `create pulled --oci-image 127.0.0.1:PORT/app:1 --registry-allow 127.0.0.1:PORT --registry-allow-insecure-loopback-http --file ...` creates store, `exec` guest fixture works, JSON output unchanged; compare `fs.dinoefs` bytes to equivalent `create local --oci layout`; extras/dirs/devices/symlink applied after pull identically.
  - Policy denial without allow / error path leaves no store dir; `--registry-require-digest` rejects tag; digest ref pulls; `--registry-allow` without `--oci-image` clap usage exit 2; `--oci-image` conflicts with `--oci`/`--oci-ref`/`--rootfs`; malformed ref/error messages clean exit 1.
  - Local server Bearer auth challenge/token flow + cross-host redirect (two loopback ports; both allowed; assert Authorization absent on redirect port); digest/size/Content-Type mismatch fail with clear message and no partial sandbox.
- [x] **Step 2: Run failing CLI test**.
- [x] **Step 3: Implement CLI flags/branch**; ensure `oci_ref` clap requires `oci`/conflict semantics remain valid; map errors to `String`.
- [x] **Step 4: Run CLI tests + fmt/clippy**; expected pass.
- [x] **Step 5: Commit** `crates/dinoe-cli && git commit -m "M3g: add CLI registry image pull with policy flags"`.

### Task 6: TypeScript host registry client + `LocalSandboxStore.create`

**Files:**
- Create: `sdk/typescript/src/oci-registry.ts`
- Modify: `sdk/typescript/src/control.ts` (export `RegistryPolicy` type, `CreateOptions.ociImage`/`registryPolicy`, conflict validation, shared manifest apply helper, registry apply flow)
- Test: `sdk/typescript/test/oci_registry.test.ts` (new, plus Bun local HTTP server tests; keep existing `sdk.test.ts`/`control.test.ts` green)

**Interfaces:**
- Produces in `oci-registry.ts` (host-only, Node `fetch`/`URL`/crypto):
  - `export interface RegistryPolicy { allowedHosts: readonly string[]; allowInsecureLoopbackHttp?: boolean; requireDigest?: boolean; }`
  - `export interface RegistryReference {...}` and `export function parseImageReference(input: string): RegistryReference` matching Rust canonical/validation.
  - `export async function openRegistryImage(reference: string, policy: RegistryPolicy): Promise<RegistryImageSource>` where source exposes `root: { bytes; mediaType; digest }`, `fetchManifest(descriptor): Promise<Uint8Array>`, `readBlob(descriptor, max, what): Promise<Uint8Array>`; implements allowlist/URL/redirect/auth/token/digest/size/limit policy exactly as Rust; `fetch` streaming caps, manual redirects, 60s request timeout, cross-origin Authorization stripping; errors use prefixes `invalid OCI image reference: `, `OCI registry policy: `, `OCI registry pull failed: `.
- `control.ts`:
  - `CreateOptions` adds `ociImage?: string`, `registryPolicy?: RegistryPolicy`; exported type re-export.
  - `buildImage`: `ociImage` conflicts with `rootfs`/`ociLayout`/`ociRef`; `registryPolicy` requires `ociImage`; `ociRef` requires `ociLayout`; validate string/object fields; `ociImage` requires nonempty `registryPolicy`; call registry apply, then extras/devices/symlinks/default devices same order.
  - Shared `applyOciManifestBytes(manifestBytes, readMetadata, readBlob, image)` used by layout + registry; preserve existing layout messages/behavior.

**Steps:**
- [x] **Step 1: Write failing Bun tests** in `oci_registry.test.ts`:
  - Reference parse parity cases from Task 1 (valid/invalid/defaults/canonical/ports/IPv6 loopback).
  - `openRegistryImage` unit/integration with `Bun.serve` local loopback registry + token server + cross-port CDN: full pull through `LocalSandboxStore.create({ ociImage, registryPolicy })`, apply small synthetic image (echo/small fixture), extras order, pulled store `fs.dinoefs` bytes equal `create({ ociLayout })`; CLI parses same? (SDK vs CLI store bytes).
  - Policy: missing/empty allowedHosts, unlisted registry/token/redirect denied with zero requests to denied server; loopback HTTP off denied / on allowed; `requireDigest` rejects tag before fetch.
  - Auth/redirect security: 401 Bearer challenge with `service`/`scope` URL encoding, token response `access_token`, token cache across layers, one refresh then success, cap 2, Basic-only error, cross-origin redirect strips Authorization, redirect back doesn't re-add, redirect loop >5, malformed Location.
  - Limits/errors: chunked/oversized metadata/blob/token/challenge, Content-Type parameters accepted/wrong/missing, Docker-Content-Digest mismatch, root digest pin mismatch, nested descriptor size/digest mismatch, body mediaType mismatch, non-200 OCI error sanitized/no token echo, 404/500, conflicts (`ociImage` + `ociLayout`/`rootfs`/`ociRef`, `registryPolicy` alone), failed create leaves no sandbox.
- [x] **Step 2: Run failing test** (`bun test test/oci_registry.test.ts`).
- [x] **Step 3: Implement `oci-registry.ts` and refactor `control.ts`**; keep existing layout functions/tests unchanged in behavior/errors; ensure `bun run typecheck` clean.
- [x] **Step 4: Run `bun test` all + typecheck**; expected all pass.
- [x] **Step 5: Commit** `sdk/typescript && git commit -m "M3g: add TS host registry pull for LocalSandboxStore"`.

### Task 7: Versions, documentation, spec addendum and verification counts

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `sdk/typescript/package.json`, `crates/dinoe-mcp/tests/mcp_contract.rs`, `crates/dinoe-cli/tests/cli.rs` exact version, `README.md`, `sdk/typescript/README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§ status/roadmap/new §19, §18 historical), `docs/research/2026-12-24-m3g-registry-oci-pull.md` (verification section), this plan checkboxes.
- Re-run/record: full Rust workspace tests, Bun tests/typecheck, WASM release size/imports/ABI 5, release CLI `0.12.0`, `--oci` local Alpine smoke, real Docker Hub `alpine:3.22` `--oci-image` smoke with allowed hosts `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com`, BusyBox exec, local loopback registry test, docs counts.

**Steps:**
- [x] **Step 1: Bump versions to `0.12.0`** (`Cargo.toml` workspace + deps, `Cargo.lock`, SDK package.json, MCP/CLI version assertions) and confirm MCP tools unchanged/no host network.
- [x] **Step 2: Build release CLI/WASM and run all gates**, capture exact counts/size/imports/ABI 5 and real smoke evidence; run Docker Hub pull smoke and compare pulled Alpine image with local `--oci` store bytes where available.
- [x] **Step 3: Update docs** (README status/features/CLI/SDK/deviations/verified counts/version; SDK README API/examples/deviations; spec §19 authoritative addendum with delivered/deviations/verification and §18 historical reference; research verification; plan checkboxes).
- [x] **Step 4: Re-run fmt/clippy/tests/typecheck/WASM checks after docs; fix any drift.**
- [x] **Step 5: Commit** docs + version changes (e.g. `git add -A && git commit -m "M3g: document registry pull and bump to 0.12.0"`; may combine with engine commits only if clean).

### Task 8: Independent review, fixes, final gates, push and CI

**Files:** all M3g changes (`git diff` vs base), final verification logs (ignored `target/m3g-probe/`).

**Steps:**
- [x] **Step 1: Dispatch two fresh independent reviewers** (protocol/security/policy Rust+TS; integration/docs/versions/tests/parity), time-boxed, report concrete findings with severity/file/line/fix.
- [x] **Step 2: Fix every finding with regression tests, re-run targeted + full gates**, re-verify with reviewers if medium/high.
- [x] **Step 3: Final clean `git status`, diff check, fmt/clippy native+wasm/tests/TS/WASM/CLI/Alpine smoke; commit reviewed tree** (`M3g: add policy-gated registry OCI pull` if not already committed per task) and push `main`.
- [x] **Step 4: Watch GitHub Actions CI green; update plan final-delivery checkbox with tiny docs commit/push if needed and watch final CI green; report concise Indonesian summary.**

## Independent review fixes

- Combined/multiple `WWW-Authenticate` challenge parsing (quoted-comma-safe splitting of
  comma-joined challenges) added in both Rust and TS so `Basic ..., Bearer ...` headers
  work with `ureq` (separate header values) and Node/Bun `fetch` (comma-joined values);
  regression tests added in both languages.
- TS error sanitization now strips C1 controls (`U+007F..U+009F`) like Rust
  `char::is_control()`; C1 regression added.
- TS response-header cap now measures UTF-8 header bytes, cancels the body before
  rejecting, and is documented as post-receive (platform fetch limits apply); unit/stream
  regression and Rust-vs-TS documentation parity added.
- Added TS same-origin redirect Authorization retention, `access_token`-only fallback,
  two-acquisition cap, loopback-HTTP-without-opt-in policy error (mocked transport), and
  header byte-cap/cancel tests.
- Docs parity fixes: SDK README defines `allowedHosts` empty semantics; README extras order
  corrected to dirs -> files -> devices -> symlinks; spec §19.3/TS header-cap notes and
  README/research counts (40 Bun tests / 7 registry tests) aligned; CLI redirect coverage
  wording corrected.

- Rust review fixes (all Low): shared importer now caps manifests at 256 layers and
  256 MiB cumulative declared layer blob size (Rust+TS comparisons and regression cases);
  `ureq` preserves unrelated obs-text/non-UTF-8 response headers lossily (local raw-byte
  test) while consumed headers remain strict; loopback HTTP permission
  (`allow_insecure_loopback_http`/`allowInsecureLoopbackHttp`) is decoupled from initial
  endpoint scheme selection (`loopback_http_endpoint`/`loopbackHttpEndpoint`, CLI
  `--registry-loopback-http-endpoint`), requiring permission and allowing HTTPS loopback
  registries with permitted HTTP token realms/redirects (Rust+TS regressions/docs).
