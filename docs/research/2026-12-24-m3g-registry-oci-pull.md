# M3g research: host-mediated registry OCI pull and network policy

**Date:** 2026-12-24
**Scope:** roadmap item `M3 — remaining capabilities` after M3f (`0.11.0`):
registry OCI image pull (pull-only OCI Distribution subset) with explicit
network policy, exposed through the native CLI and the TypeScript host control
plane. Guest sockets/networking remain the following slice (`M3h`); M4 items
are unchanged.

No upstream source code was copied. Protocol grammars, media types, API
behavior and errno-free HTTP/policy facts below come from the public OCI
Distribution/Image specifications, the public distribution/reference grammar
documentation, and behavioral probes against real registries; the
implementation is clean-room Apache-2.0. Engine crates remain
`#![forbid(unsafe_code)]`.

## 1. Inputs reviewed

- Design spec §8 roadmap, §14 M3b local OCI layout import, §18 M3f state;
  README and SDK limitations at version `0.11.0` (snapshot v10, WASM ABI 5,
  `DINOEFS` v3, manifest format 2, 114 syscalls).
- `crates/dinoe-oci` (`model.rs`, `layout.rs`, `layer.rs`, `lib.rs`): OCI JSON
  models, media types, bounded local layout reader, digest/DiffID verification,
  tar/gzip/zstd layer application, whiteouts/metadata/hardlinks and limits.
- `crates/dinoe-cli/src/main.rs` (`create`, `--oci`, `--oci-ref`, extras order),
  `crates/dinoe-control` store API, `crates/dinoe-mcp` (host-path-free tools),
  `sdk/typescript/src/control.ts` (`LocalSandboxStore.create`, Host OCI layout
  reader/apply), `sdk/typescript/src/index.ts` (`FilesystemImage.applyOciLayer`),
  and Rust/TS OCI contract tests.
- Public OCI Distribution Spec (`opencontainers/distribution-spec` main),
  Distribution token authentication specification, OCI Image Index spec,
  Docker/OCI reference grammar (`distribution/reference` documentation) and
  the `ureq 3.6.0` HTTP transport API/features/MSRV.

## 2. Verified Linux/registry behavior

### 2.1 Real Docker Hub (Alpine 3.22) pull probes

Static C probes are not relevant for registry transport; the following were
observed with real HTTP requests (`target/m3g-probe/` artifacts are ignored):

- `GET https://registry-1.docker.io/v2/` -> `401` with
  `www-authenticate: Bearer realm="https://auth.docker.io/token",service="registry.docker.io"`,
  `docker-distribution-api-version: registry/2.0`, JSON error body.
- `GET /v2/library/alpine/manifests/3.22` without Authorization -> `401` with
  challenge `Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`.
  An invalid bearer token yields the same challenge with
  `error="invalid_token"`.
- `GET https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull`
  -> `200` JSON with both `token` and `access_token` (same value), `expires_in:
  300`, `issued_at` RFC3339.
- With `Authorization: Bearer <token>` and
  `Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json`:
  - `manifests/3.22` returns `200`, `content-type:
    application/vnd.oci.image.index.v1+json`, `content-length: 9218`,
    `docker-content-digest: sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`.
    The body SHA-256 equals the header digest. The index contains 16
    descriptors including `linux/arm64/v8` manifest
    `sha256:e233f2058b0628266762f745a2c17e623b418e0090f47d223909d1f9a7d4367e`
    (size 1025, OCI manifest).
  - Fetching that arm64 manifest by digest returns `200`, matching
    `content-length: 1025` and `docker-content-digest`; config descriptor is
    `sha256:062964...` (627 bytes, OCI config), one OCI layer
    `application/vnd.oci.image.layer.v1.tar+gzip`, size `4127385`.
  - Config blob `GET /v2/library/alpine/blobs/sha256:0629...` with bearer token
    returns `307` with `location: https://production.cloudfront.docker.com/...`
    (cross-host signed URL) and empty body. Following the redirect without
    forwarding Authorization returns `200`,
    `content-type: application/octet-stream`, `content-length: 627`, body
    architecture `arm64`, os `linux`, variant `v8`, rootfs type `layers`,
    diff_id `sha256:d0af45...`.
  - Missing tag returns `404` with JSON
    `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown",...}]}`.
- A local `registry:2` container at `http://127.0.0.1:5001/v2/` returns `200`,
  `content-type: application/json; charset=utf-8`, body `{}` — HTTP loopback
  registries are real and needed for tests/smoke; parameters on Content-Type
  must be ignored.

### 2.2 Distribution/Image protocol facts

- Pull endpoints: `GET /v2/<name>/manifests/<tag-or-digest>` and
  `GET /v2/<name>/blobs/<digest>`. A digest manifest request SHOULD verify the
  returned manifest against the requested digest. `Docker-Content-Digest`, if
  used, MUST be verified against the response body. Blob size and SHA-256 must
  match the descriptor; manifests/indexes reference descriptors by digest and
  size.
- Repository names match
  `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*`,
  max 255 characters. Tags match `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
- Manifest `Accept` negotiation is used; `Content-Type` parameters are ignored
  and, when a manifest has a `mediaType` field, it should match the response
  media type. OCI Image Index selection uses the first matching platform
  (`linux`/`arm64`, variant absent or `v8`); unknown media types encountered
  during index scanning MUST NOT error; nested indexes are depth-bounded.
- Redirects may occur and clients MUST NOT forward `Authorization` across host
  boundaries unless explicitly configured. Docker Hub blob redirects cross-host
  to a signed CDN URL and require the bearer token only on the registry leg.
- Reference normalization (Docker/OCI grammar): default domain `docker.io`
  (`index.docker.io` legacy alias), Docker Hub single-component names get
  `library/`; default tag `latest`; `name:tag`, `name@sha256:<64 lower hex>`
  and `name:tag@sha256:...` (pull by digest) are valid. Repositories are
  lowercase; domains are case-insensitive. Hosts may be DNS names, IPv4 or
  bracketed IPv6 with optional `:port`.
- Error responses may contain the OCI JSON error envelope
  `{"errors":[{"code","message","detail"}]}`; content/body format is otherwise
  not trusted.
- Distribution auth is challenge-driven: `401` with a Bearer
  `WWW-Authenticate` challenge (`realm`, optional `service`/`scope`), a GET to
  the realm with those query parameters returns JSON `token` or `access_token`,
  then the original request is retried with `Authorization: Bearer <token>`.
  Push, tags listing, referrers, deletion, Range/resume and private credential
  storage are outside pull scope.

### 2.3 Transport facts (`ureq 3.6`)

- `ureq 3.6.0`: MIT OR Apache-2.0, MSRV 1.85 (workspace MSRV 1.87), pure-safe
  Rust, blocking. Default features `rustls` + `gzip`; we disable `gzip` so
  response bytes are never transparently transformed (digests must hash wire
  bytes).
- `ConfigBuilder::http_status_as_error(false)` returns 3xx/4xx/5xx responses as
  `Ok`; `max_redirects(0)` disables automatic redirect following so policy can
  inspect every hop; `proxy(None)` disables env-proxy egress; `timeout_global`
  bounds resolve/connect/TLS/headers/body; `max_response_header_size` is
  bounded (default 64 KiB).
- `Body::with_config().limit(n).read_to_vec()` enforces a hard response-body cap
  (one byte over returns `Error::BodyExceedsLimit`).
- The `rustls` feature uses `aws-lc-rs` + Mozilla webpki roots by default; no
  custom CA/insecure TLS bypass is exposed. The optional transport is compiled
  only for native CLI/feature users, never for `dinoe-wasm`.

## 3. Option comparison

### 3.1 Protocol/transport placement

| Option | How it works | Pros | Costs/risks | Decision |
| --- | --- | --- | --- | --- |
| A. Pure-Rust protocol in `dinoe-oci` over a `RegistryTransport` trait; optional `ureq` HTTPS implementation; host-side `fetch` implementation in TS SDK | Protocol (references, policy, auth challenge, redirects, digest/limit enforcement, image import) lives in `dinoe-oci` behind feature `registry`; optional feature `ureq` provides native transport; TS `control.ts` implements the same protocol with host `fetch` for `LocalSandboxStore` | Keeps WASM no-import/ABI 5; reusable Rust library and testable fake transport; real rustls TLS in CLI; matches existing Rust/TS OCI parity pattern; small focused refactor of shared manifest/layout apply | Protocol logic exists in Rust and TS; must keep error/edge parity via shared fixtures/tests; native CLI gains `ureq`/rustls dependencies (feature-gated out of WASM) | **Chosen** |
| B. Put networking in WASM through host imports/callbacks | New WASM imports/exports for HTTP/auth/redirect; engine drives pull | One implementation | Breaks zero-import WASM guarantee, changes ABI 5, async host bridge, larger attack surface, conflicts "no hidden host access" | Rejected |
| C. Shell out to host `curl`/`docker` from CLI, TS uses fetch | Spawn host process for pulls | Tiny Rust deps | Hidden runtime dependency/version/flag behavior, proxies/env/credential leakage, no hard body/header/digest control, not reusable/testable, shell injection-adjacent risk | Rejected |
| D. Implement HTTP/TLS from scratch | Custom socket/TLS | No dependency | Unacceptable TLS/crypto/security risk | Rejected |

### 3.2 Image import code reuse

| Option | Pros | Costs | Decision |
| --- | --- | --- | --- |
| A. Extract shared manifest/config/layer validation+apply over a blob-source interface, reused by layout and registry in Rust and TS | One place for OCI content rules/messages; registry only adds source retrieval; existing layout tests stay as regression | Focused refactor of `layout.rs`/`control.ts` | **Chosen** |
| B. Copy the importer into a registry module | Less refactor now | Divergent media/size/config/error behavior; double maintenance | Rejected |

### 3.3 Policy and authentication scope

| Option | Pros | Costs | Decision |
| --- | --- | --- | --- |
| A. Explicit host allowlist for every outbound URL (registry, token realm, redirects), HTTPS only except opt-in loopback HTTP, no proxy, no retries, optional `require digest`, anonymous Bearer exchange only, no credentials/private auth | Clear security boundary, no SSRF-by-redirect or token-realm hole, deterministic tests, public Docker Hub works, avoids secret handling/storage in M3g | User must allowlist each actual host (Docker Hub needs `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com`); private registries unsupported (documented) | **Chosen** |
| B. Default-allow Docker Hub/CDNs or arbitrary redirects | One-flag convenience | Implicit hidden egress / SSRF policy bypass; token realm could redirect anywhere | Rejected |
| C. Add credential/Basic/OAuth refresh support now | Private registries | Secret storage/leak concerns, CLI password exposure, token refresh semantics, much larger surface | Deferred; explicit documented limit |

### 3.4 Integration surfaces

- **CLI:** `create NAME --oci-image REF --registry-allow HOST ...` with optional
  `--registry-allow-insecure-loopback-http` (permit HTTP loopback URLs),
  `--registry-loopback-http-endpoint` (select HTTP for the initial loopback registry
  endpoint; requires permission) and `--registry-require-digest`. Conflicts with
  `--oci`/`--oci-ref`/`--rootfs`; extras apply in the same order after the pulled image;
  JSON summary/store manifest format stay unchanged.
- **TypeScript SDK (`LocalSandboxStore.create`):** new `ociImage?: string` and
  `registryPolicy?: { allowedHosts: string[]; allowInsecureLoopbackHttp?: boolean;
  loopbackHttpEndpoint?: boolean; requireDigest?: boolean }`, mutually exclusive with
  `rootfs`/`ociLayout`/`ociRef`; host `fetch` transport is bounded/streaming and performs
  the same policy/auth/redirect/digest checks.
- **MCP:** unchanged (tools never accept host paths and model-supplied image
  references must not trigger server-side network egress). **Guest:** no
  network/socket syscalls added; this is a host creation action only.
- **Store/engine formats:** no changes to manifest format 2, `DINOEFS` v3,
  snapshot v10, syscalls 114, WASM ABI 5. Version bumps to **0.12.0**.

## 4. Chosen design

### 4.1 Reference parser (`dinoe-oci::reference`, TS `oci-registry.ts`)

- `ImageReference::parse(&str)`: bounded (≤ 1024 bytes), rejects empty/control/
  whitespace/backslash/`?`/`#`, parses optional `@sha256:<64 lower hex>`,
  optional `:tag` only after the last `/`, domain/path split using Docker/OCI
  conventions (`localhost`, `.`, `:`, `[` mark a domain; otherwise Docker Hub),
  Docker Hub defaults (`docker.io`, legacy `index.docker.io` -> `docker.io`,
  endpoint `registry-1.docker.io`, single-component `library/` prefix), and
  default tag `latest` only when neither tag nor digest is given.
- Repository grammar/max 255; tag grammar/max 128; host labels/ports validated
  (ports 1..65535, bracketed IPv6); host lowercased for network/canonical use.
  Canonical display `host[:port]/repo[:tag][@digest]`.
- Accessors expose canonical registry (`docker.io` or host[:port]), endpoint
  host/port, repository, tag, digest, loopback flag, manifest target
  (`digest` if pinned else tag). `Display`/`canonical()` deterministic.

### 4.2 Policy (`RegistryPolicy`)

- Immutable builder: `new()`, `allow_host(host)`, `allow_insecure_loopback_http`,
  `loopback_http_endpoint`, `require_digest`; max 64 exact `host[:port]` entries,
  validated/normalized.
- Every HTTP(S) URL is checked before calling transport: allowed host/port
  match, HTTPS required unless `allow_insecure_loopback_http` and the host is a
  loopback literal (`localhost`, `127.0.0.0/8`, `[::1]`) and scheme is HTTP.
  The same check applies to the initial registry, Bearer token realm, and every
  redirect target. `allow_insecure_loopback_http` only permits HTTP loopback URLs;
  selecting HTTP for the initial registry endpoint additionally requires
  `loopback_http_endpoint` (otherwise HTTPS is used while HTTP loopback token
  realms/redirects remain permitted; selecting the endpoint without the
  permission is a policy error). URLs reject userinfo, fragments,
  control/space/backslash, and exceed-length forms; URL length ≤ 2048 bytes.
- `require_digest` rejects tag-only references before any network call.
- No proxy is used by the standard transport (`proxy(None)`); environment
  proxy variables cannot bypass the allowlist. Allowlisted hosts are trusted
  by the caller; DNS/IP pinning is not part of M3g.

### 4.3 HTTP protocol/security (`dinoe-oci::registry`)

- Trait:
  `RegistryTransport::get(&mut self, &RegistryRequest) -> Result<RegistryResponse, RegistryTransportError>`
  where request carries URL, headers, and `max_body: usize`; response carries
  status, headers, and bounded body. Transport implementations MUST not follow
  redirects, transform bodies, or enforce policy; the protocol client performs
  all URL/policy/redirect/auth/digest checks.
- Client per pull:
  - Builds `GET <scheme>://<endpoint>/v2/<repo>/manifests/<target>` with
    `Accept` for OCI index + manifest and `User-Agent: dinoe-oci/<version>`.
  - Manual redirect loop: statuses 301/302/303/307/308, max 5 hops; `Location`
    absolute or origin-root-relative; every resolved URL policed; once a hop
    is cross-origin, Authorization is stripped permanently for that chain
    (same-origin redirects keep it). Redirect loops/over-limit/missing
    Location are explicit errors.
  - Auth loop: at most 2 Bearer token acquisitions per request. On 401 parse
    `WWW-Authenticate` (only Bearer supported; realm/service/scope with quoted
    or token values, escapes; bounded challenge bytes). Realm URL is policed;
    GET token URL with `service`/`scope` percent-encoded; response limited to
    64 KiB; accepts `token` or `access_token` (non-empty string ≤ 16 KiB,
    RFC 6750 b64token characters only); token cached in memory for the pull
    only, never logged/persisted. Non-Bearer/Basic-only/malformed challenges
    are explicit errors. Token responses are not retried and do not recurse
    auth.
  - Status handling: `200` success; other final statuses are errors with status
    and sanitized OCI/OAuth error code/message when JSON (bounded; no token or
    arbitrary body echo); 404/429/5xx stay explicit failures (no hidden retry).
  - Redirect/token redirects use the same policy and body cap.
- `UreqTransport` (optional feature `ureq`): rustls TLS verification, no
  insecure flags/custom CA, no auto redirects, HTTP status returned rather than
  raised, `proxy(None)`, global timeout 60s (configurable constructor for
  tests/advanced use), 64 KiB response-header cap, body read with
  `BodyWithConfig::limit(max_body).read_to_vec()` and explicit
  `ResponseTooLarge` mapping. Unrelated obs-text/non-UTF-8 response headers are
  preserved lossily instead of failing a valid request; consumed headers are
  parsed/validated strictly. No HTTP compression feature; wire bytes are hashed
  as received.
- Manifest/content validation:
  - Response `Content-Type` (parameters stripped, ASCII-case-insensitive) must
    be an OCI index or manifest media type; missing/other -> explicit error.
    Body `mediaType`, if present, must match the OCI constant (same rules as
    local layout).
  - Compute SHA-256 of manifest/index bytes. If `Docker-Content-Digest` is
    present, it must be a valid sha256 digest equal to the computed digest.
    Root digest reference requires computed digest == requested digest. Nested
    descriptors require exact descriptor size and digest. Blob/config/layer
    responses require exact descriptor size and SHA-256; if a digest header is
    returned it must equal the request/body.
  - Manifests are capped at 256 layers and 256 MiB cumulative declared layer
    blob size before fetching config/layers (shared with layout import).
  - Root index traversal: depth ≤ 8, descriptors examined ≤ 4096, cumulative
    metadata bytes ≤ 64 MiB; unknown media types skipped during scanning; first
    `linux/arm64` (variant absent/v8) descriptor wins; no match is an explicit
    error. Nested index blobs fetched by digest with metadata cap 4 MiB; final
    manifest fetched by digest or reused root manifest.
  - Shared importer reads config/layers through the same bounded descriptor
    validation as layout: config metadata ≤ 4 MiB; each layer blob ≤ 64 MiB and
    descriptor size enforced before request; malformed manifest/config/layer
    errors preserve M3b behavior/messages; final image validated against
    `Limits`, then defaults added (or caller adds extras before defaults).

### 4.4 Shared import refactor

- Rust `dinoe-oci` extracts `BlobSource` + manifest/config/layer apply helper;
  `LayoutReader` and `RegistryClient` both use it. Layout behavior/messages and
  all existing `layout_contract`/`layer_contract` tests remain unchanged.
- TS `control.ts` extracts the manifest/config/layer application helper over
  reader callbacks; `OciLayoutReader` and registry source share it. Registry
  client/reference/policy live in a new pure host module `oci-registry.ts`
  imported by `control.ts`; `LocalSandboxStore` keeps existing layout behavior.

### 4.5 Limits and explicit deviations/limits

- Reuse M3b bounds: JSON 4 MiB, blob 64 MiB, decompressed tar 64 MiB, 65,536
  tar entries, depth 8, 4,096 descriptors, cumulative metadata 64 MiB, zstd
  window 32 MiB; final sandbox `Limits` validated.
- New hard bounds: reference ≤ 1024 bytes, host ≤ 253/label ≤ 63, repo ≤ 255,
  tag ≤ 128, allowed hosts ≤ 64, URL ≤ 2048 bytes, redirects ≤ 5, auth
  attempts ≤ 2, token response ≤ 64 KiB, token ≤ 16 KiB, challenge ≤ 8 KiB,
  response headers ≤ 64 KiB (Rust `ureq` enforces while reading and preserves
  unrelated obs-text headers lossily; TS host `fetch` counts UTF-8 header bytes
  and cancels/rejects after headers arrive, subject to platform fetch limits),
  manifests ≤ 256 layers and ≤ 256 MiB cumulative declared layer blob size,
  one 60s request timeout (ureq transport), error text sanitized/truncated
  (including C0/C1 controls).
- **Pull-only:** no push, HEAD/Range/resume, tags/referrers/deletion, mirrors,
  proxies, retries, caching/lockfiles, or descriptor `urls` fallback; only
  registry blob/manifest endpoints are fetched. Nondistributable layer media
  types work only if the repository blob endpoint serves them.
- **OCI media types only:** same six layer media types and OCI
  index/manifest/config as M3b; Docker schema 2 media types remain unsupported.
- **Anonymous auth only:** public/unauthenticated registries and anonymous
  Bearer token exchange (Docker Hub works); no Basic credentials, token
  refresh hints, secret storage, private registries, custom CA, OS trust store,
  or TLS bypass. Token endpoints/referrals obey the same host policy.
- **Explicit host policy:** every registry/token/redirect host (with port) must
  be allowed; no default network allowance, no wildcards, no env proxy. HTTP is
  loopback-only and opt-in, with permission separate from initial-endpoint scheme
  selection. Tag pulls are mutable; `require_digest`/digest refs pin content. MCP tools stay host-path/network free; guest networking remains
  M3h. No store/manifest/DINOEFS/snapshot/ABI/syscall format change; version
  bumps to `0.12.0`.

## 5. Verification delivered

- Rust contract/unit tests added (workspace total **340 tests pass**; `dinoe-oci` 28 = 11
  layer + 4 layout + 2 reference + 8 registry protocol + 2 `ureq` transport + 1
  metadata/descriptor-bound unit; CLI +2 registry integration; existing layout/layer tests
  unchanged):
  - `registry_reference_contract`: Docker Hub normalization/aliases/defaults, tag+digest
    and digest-only references, IPv4/localhost/bracketed-IPv6 loopback/ports, uppercase
    domain normalization, repository/tag/host/port/length/control/query/fragment/digest
    rejection.
  - `registry_contract`: fake-transport full pull with byte-identical `FilesystemImage`
    output vs local layout import; default devices; Bearer challenge/token caching/refresh,
    `access_token` fallback, two-acquisition cap, malformed/Basic-only/oversized challenges,
    malformed/oversized tokens and token endpoint errors; same-origin redirect retention,
    cross-origin Authorization stripping (including no re-add on redirect back), unlisted
    redirect denial before transport, loop cap/error locations; policy default-deny,
    require-digest, allowlist cap/validation, port/default-port matching, loopback HTTP
    opt-in and non-loopback/redirect denial; Content-Type parameters/missing/wrong,
    Docker-Content-Digest mismatch, pinned root mismatch, nested manifest digest/size
    mismatch, metadata/layer descriptor limits, 257-layer/cumulative layer-size caps,
    blob digest/size mismatch, transport `ResponseTooLarge`, oversized root body, no-arm64
    match, descriptor scan cap, decoupled loopback HTTP permission/endpoint selection and
    HTTPS endpoint with HTTP token realm, combined Basic+Bearer challenge split, nested
    index/depth error, OCI error sanitization/no large body echo; local metadata/descriptor
    unit-bound test.
  - `ureq_transport_contract`: local loopback TCP server verifies status/headers/body/request
    headers including 404/302 non-error/no-follow, exact body limit and +1
    `ResponseTooLarge`, short timeout error, invalid URL error.
  - CLI `oci_registry`: local loopback HTTP registry server with Bearer challenge/token
    (scope/service), manifest/config/layer application, extras/dirs, byte-identical
    `fs.dinoefs` vs local `--oci` layout, `/bin/echo` exec, token/Authorization request
    assertions; usage/conflict errors, missing allowlist, require-digest, invalid reference,
    unreachable allowed host leave no partial store.
- TypeScript/Bun (40 tests across 3 files, clean `tsc --noEmit`): `oci_registry.test.ts`
  covers reference parse parity; authenticated real loopback registry pull via
  `LocalSandboxStore.create({ ociImage, registryPolicy })` with nested index, token cache,
  byte-identical `fs.dinoefs`/meta identity fields/exec vs local layout; cross-origin CDN
  redirect Authorization stripping and token reuse; redirect policy/loop;
  conflicts/policy/require-digest/allowlist cap/no requests/no partial state; digest-pinned
  pull; combined Basic+Bearer `WWW-Authenticate` headers; same-origin redirect auth
  retention/`access_token` fallback/acquisition cap; loopback HTTP policy without the opt-in
  flag (mocked transport without real network); decoupled loopback HTTP permission vs
  initial-endpoint HTTPS scheme (mocked transport); response-header byte cap/cancel; C1
  control sanitization; 257-layer and cumulative layer-size caps; Content-Type/
  Docker-Content-Digest/root pin/nested size/streaming metadata/token size/sanitized status
  errors; token-realm allowlist + HTTP denial; Basic-only challenge; descriptor scan cap;
  cumulative metadata cap; oversized token response streaming cap.
- Real registry smoke: release CLI `0.12.0` and TS host `LocalSandboxStore` pulled Docker
  Hub `alpine:3.22` with allowed hosts `registry-1.docker.io`, `auth.docker.io`,
  `production.cloudfront.docker.com`; both produced `fs.dinoefs` byte-identical to the M3b
  local `--oci` Alpine layout import and executed BusyBox (`3.22.8`, `aarch64`). Release
  denial smoke omitted `auth.docker.io` and failed with an explicit policy error/no sandbox.
- Artifact gates: release WASM **1,273,195 bytes**, **0 imports**, ABI **5**; release CLI
  `dinoe 0.12.0`; snapshot **v10**, `DINOEFS` v3, manifest 2, 114 syscalls unchanged.
- Independent review and final push/CI are recorded in the plan's Task 8 and final report.
