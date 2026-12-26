# Dinoe security guardrails

This document is the day-to-day security contract for features in Dinoe. The
Phase 0 audit (`docs/research/2026-12-25-phase0-security-audit.md`) found and
fixed a one-time backlog of issues; these guardrails keep new work from turning
back into ad-hoc patching.

## Trust model in one screen

- **Guest code is untrusted** (arbitrary AArch64 instructions/syscalls/pointers).
  The kernel has no host filesystem/socket/process/DNS I/O; network access is
  explicit default-deny literal policy + host transport.
- **Host FFI callers are trusted for pointer validity, not argument sanity.**
  `dinoe-wasm` is the only crate with `unsafe`; pointer/length/phase/UTF-8
  prechecks must fail closed before dereferencing.
- **Snapshots, store, and rootfs are trusted local artifacts.** FNV-1a/SHA-256
  are corruption detection, not authentication; do not restore untrusted blobs.
  Rootfs/store paths are trusted local paths; symlinked roots are rejected.
  Portable live `.dinoesnap` artifacts (format 1; `dinoe-artifact`, snapshot v17
  raw payload max 384 MiB, manifest max 64 KiB, max artifact `MAX_ARTIFACT_BYTES
  = 384 MiB + 65,592`) are **unauthenticated trusted-local blobs**: canonical
  manifest + SHA-256 trailer + core validation reject malformed/noncanonical/
  truncated/trailing/oversize/unsupported/live-network state, but no HMAC,
  signature or key management authenticates origin. They contain no host paths,
  timestamps, hostnames, PIDs, OS or tool versions. Restored state is validated
  by `Sandbox::restore`; `inspect --json` marks `authenticated:false` (snapshot
  export JSON metadata has no `authenticated` field).
  Detached `session.dinoesnap` files use the same artifact wrapper; legacy raw
  v17 snapshots remain readable for resume/export/fork/doctor and are rewritten
  as v1 only on the next session save (`save_session`; `snapshot export` returns
  a v1 wrapper without mutating the stored file and `snapshot import` accepts
  only v1 artifacts). Finalization removes the
  detached marker before committing the synced image rename (best-effort
  snapshot restore on failure) so stale sessions cannot overwrite newer state.
  MCP snapshot transfers validate tty-attached artifacts and restore only those
  into ephemeral in-memory sessions (non-durable), block export while queued
  input is pending, reject `close {save:true}` on unbound restored sessions,
  reject non-tty artifact imports and consume the transfer (use `dinoe snapshot
  restore` for non-tty snapshots), consume invalid imports, and cap 4 active
  transfers + 4 live sessions + reserved bytes at `MAX_ARTIFACT_BYTES` with raw
  chunks `1..=512 KiB` (32 MiB line bound unchanged). The store remains
  single-writer per sandbox with no cross-process
  lock; overlapping writers can race and must be serialized externally.
- **Image-cache consumers are read-only (M4b1).** The host-side
  content-addressed image cache (`images/refs.json`, manifests
  `images/manifests/sha256/<hex>.json` format 1, blobs `images/blobs/sha256/<hex>`
  canonical `DINOEFS` v3) is trusted-local state with SHA-256 integrity only, not
  authentication. Only host CLI `dinoe pull` writes it (plus `image rm`/prune).
  CLI `create --image`, MCP `image_ls`/`sandbox_create({image})` and TypeScript
  `LocalImageCache`/`LocalSandboxStore.create({image})` validate and read it
  **read-only**; cache readers make no network requests. MCP accepts no host
  paths from callers and MCP cache metadata/errors expose no store/host paths;
  TS cache metadata omits store paths, while TS errors follow existing
  local-store conventions and can include resolved cache/store paths.
  TypeScript `LocalImageCache`/`LocalSandboxStore` constructors still accept a
  local host store path and existing `rootfs`/`ociLayout` options remain
  host-path inputs. Rust consumers reuse `ImageStore`/shared overlay helpers; the
  TypeScript reader independently enforces canonical reference parsing, real
  cache directories, bounded regular files with no symlink following, strict
  bounded `refs.json` (≤1024 refs/≤512 KiB, sorted canonical refs, 64-hex
  digests, no duplicate/unknown keys/non-integer numbers), strict ≤16 KiB
  manifests (format 1, `linux/arm64`, `sha256:` rootfs, provenance rules,
  manifest SHA-256 match), blob metadata ≤384 MiB, SHA-256 blob verification,
  WASM `FilesystemImage` decode/validation, canonical v3 re-encode equality and
  handle close on all failure paths. MCP maps cache/store errors to messages
  without store paths (`CorruptImageStore` → `image cache is corrupt`; missing
  image hints at `image_ls`/host-side `dinoe pull`); validation failures mutate
  neither cache nor sandbox store.
- **Shared template step budget (M4b1).** CLI `--max-steps` default, MCP
  `MAX_TOOL_STEPS` (exec/session defaults and schema maxima) and TypeScript
  `TEMPLATE_DEFAULT_MAX_STEPS` (`LocalSandboxStore.exec` default) are
  **500,000,000** steps; core `DEFAULT_STEP_LIMIT` and SDK
  `DEFAULT_MAX_STEPS` remain **10,000,000**. The bound is finite and
  deterministic, explicit smaller user budgets still stop with `step_limit`,
  there is no fallback/retry, and existing MCP output/session/transfer bounds
  (`MAX_TOOL_SESSIONS=4`, etc.) are unchanged. No guest syscalls, network
  policy, WASM ABI (**11**, 0 imports, 82 exports = 79 functions + memory + 2
  globals), snapshot **v17**, `DINOEFS` v3, sandbox manifest 2 or image
  manifest/index 1 changed in M4b1. Task 6 local verification (clean tree
  `55f221c`, evidence commit `54e4a24`) passed all 10 evidence checks
  including `noHostPaths` and unchanged cache, plus workspace 643 tests/85
  suites, Bun 115 tests/7 files, Python 56 tests (10 validator), Miri 11
  passed/2 ignored of 13 on aarch64 and x86_64-unknown-linux-gnu, fuzz smoke
  8/8 targets (128 inputs), cargo-deny root+fuzz, MSRV 1.87, fmt/clippy and
  ABI/unsafe/sha2 checks. M4b1 is delivered: branch `m4b1-template-access`
  (tip `da6e23f`) merged to `main` as merge commit
  `f7924451a6e39835e7e3b859aeee2d229b5c69db`; reviews closed (fresh read-only
  reviews A/B, final whole-branch review Ready to merge, scoped re-review
  PASS); GitHub Actions delivery run `51954091632` succeeded on `f792445`;
  docs-only follow-up CI verified green before final delivery.
- **All other engine/tooling crates are `#![forbid(unsafe_code)]`.**
- **PTY/devpts/termios are synthetic bounded kernel objects.** Host terminal
  I/O is explicit bytes/API calls in the CLI/embedder; no host terminal fd
  enters the engine and `/dev/pts` node mutations are denied. PTY blocking
  waits carry exact byte/EOF-slot needs checked by wake predicates; snapshot
  validation enforces live session/ctty/foreground links and bidirectional
  `/dev/pts` node correspondence. Canonical lines are bounded to 64 KiB
  (overflow is closed/cleared with a typed error in MCP, never spun).
- **Network policy is default deny** with exact literal IP+port+protocol rules;
  no DNS/wildcards/ambient proxies. TS registry pulls use raw
  `node:net`/`node:tls` HTTP/1.1 (never `fetch`/`node:http`, which can honor
  proxy env on Bun Linux).
- **Residual risks** are tracked in the Phase 0 audit §5/§8 and must be revisited
  before a release that changes the trust model (e.g. authenticated snapshot
  envelopes, dumpable/procfs hardening).

## Toolchain guardrails

| Guardrail | Command | What it blocks |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check` | style drift |
| Lints/MSRV | `cargo clippy --workspace --all-targets --locked -- -D warnings`, wasm clippy, `cargo +1.87.0 check --workspace --all-targets --locked` | warnings, accidental 1.88+ syntax |
| Deterministic corpus tests | `cargo test --workspace --locked` (includes `dinoe-audit`, WASM FFI audit tests) + `bun test` (TS fuzz corpus) | regressions in bounded malformed-input behavior |
| Coverage-guided fuzz | `FUZZ_RUNS=16 ./fuzz/run.sh smoke` (CI push/PR); `./fuzz/run.sh campaign` (nightly 60s/target); `python3 scripts/check-fuzz-sha2-soft.py` | panics/aborts/timeouts/OOM on untrusted parser inputs; fuzz build losing the sha2 soft-backend cfg |
| Miri | `cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib` on x86_64 and aarch64 Linux runners | UB in the only `unsafe` (WASM FFI) boundary; aarch64 run verifies the forced soft sha2 backend builds/runs and would catch removal of the override (hardware path disabled until MSRV allows sha2 fix) |
| Dependency policy | `cargo-deny --locked check -D warnings` + `cargo-deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check -D warnings` | vulnerable/unsound/unmaintained/yanked crates, duplicate versions, wildcards, non-permissive licenses, foreign registries/git |
| Unsafe boundary | `./scripts/check-unsafe-policy.sh` | missing `forbid(unsafe_code)`, `unsafe` syntax outside `dinoe-wasm`, relaxed `unsafe_op_in_unsafe_fn` |
| WASM ABI surface | `python3 scripts/check-wasm-abi.py target/.../dinoe_wasm.wasm` | import/export drift (explicit 0-import, 82-export allowlist = 79 functions + memory + 2 globals; update deliberately on ABI bump) |
| Pinning | 40-character commit-SHA pins on every `uses:` (`owner/action@<sha> # tag`), released tool archives verified by SHA-256, committed `Cargo.lock`/`fuzz/Cargo.lock`, pinned `sha2 = "=0.11.0"` | supply-chain drift |

`cargo-deny` policy lives in root `deny.toml` (workspace) and `fuzz/deny.toml`
(fuzz-only NCSA allowance for `libfuzzer-sys`). CI runs both checks with
`-D warnings` (warnings fail the build) and skip/allow lists are kept exact. `postcard` intentionally disables default
`heapless-cas` features (only `use-std` is needed), which removes the unsound
`heapless 0.7.17` / unmaintained `atomic-polyfill` tree.

Pinned tool versions: cargo-deny 0.22.3 (CI downloads the Linux musl release
asset verified by SHA-256 `f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c`),
cargo-fuzz 0.13.2 (asset SHA-256
`b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c`),
libfuzzer-sys 0.4.13, and rustup `nightly-2026-07-02` with Miri. Locally install
matching tools (`cargo install cargo-deny --version 0.22.3 --locked`,
`cargo install cargo-fuzz --version 0.13.2 --locked`,
`rustup toolchain install nightly-2026-07-02 --component miri`).

`.cargo/config.toml` forces `sha2_backend="soft"`: Miri found pointer-provenance
UB in `sha2 0.11.0`'s aarch64 hardware backend (`vld1q_u32(&K32[i])` reads 16
bytes through a 4-byte reference). Upstream fixed it in releases requiring Rust
1.88, so while MSRV is 1.87 the soft backend is forced for workspace builds
invoked from this repository. Cargo-fuzz **always** sets its own `RUSTFLAGS`
(sanitizer/coverage), which takes precedence over `.cargo/config.toml`;
`fuzz/run.sh` therefore propagates `--cfg sha2_backend="soft"` into `RUSTFLAGS`
for every cargo-fuzz build, and `scripts/check-fuzz-sha2-soft.py` verifies the
release fingerprint in CI. Direct `cargo fuzz` invocations must include that
flag (or use `run.sh`). Ambient `RUSTFLAGS` overrides `.cargo/config.toml`, and
out-of-repo/downstream consumers of the publishable library crates do not
inherit the config, so they can still compile the aarch64 hardware backend;
this is a documented residual risk. Revisit and remove the override when the
workspace MSRV is deliberately raised.

## New-feature security Definition of Done

Every feature that touches a trust boundary or input surface must include:

1. **Threat-model delta:** what new input/host authority exists, who controls
   it, which asset is at risk, and which error is returned on failure. Update
   `docs/security/README.md` or the relevant research note if the trust model
   changes.
2. **Fail-closed bounds:** caps for bytes/pages/counts/time and transactional
   rollback on failure. Never allocate/copy before range/permission checks.
3. **Tests first:** positive path, hostile/malformed path, boundary limits,
   and authorization/policy negative cases. A semantic/authorization bug needs
   an invariant regression test, not just a crash test.
4. **Fuzz coverage:** new parsers/codecs/state decoders add or extend a
   libFuzzer target (or a documented deterministic corpus if byte fuzzing is
   inapplicable) plus at least one seed in `fuzz/seeds/<target>/`.
5. **FFI/unsafe:** only `dinoe-wasm` may contain `unsafe`; it must stay
   `#![deny(unsafe_op_in_unsafe_fn)]` (enforced by
   `scripts/check-unsafe-policy.sh`); pointer/handle/phase precedence and
   stale-error behavior are tested; Miri on both x86_64 and aarch64 runners
   must stay green.
6. **Compatibility:** snapshot v17/ABI 11/WASM export count (0 imports, 82
   exports = 79 functions + memory + 2 globals) and cross-language fixtures
   remain verified when touched; new host-only fields are `serde(skip)` or
   versioned. `.dinoesnap` artifact format is 1 (independent of snapshot v17);
   MCP line bound stays 32 MiB and snapshot transfer bounds stay documented.
   M4b1 added only read-only host cache consumers and the shared 500M template
   budget (core/SDK defaults stay 10M) without changing ABI/snapshot/syscall/
   image formats.
7. **Dependencies:** new crate/license/version goes through `cargo-deny`;
   prefer existing workspace deps; no GPL/AGPL/unknown sources; keep MSRV
   truthful; pin tools/actions and verify checksums.
8. **Docs truth:** update README/spec/research claims and residual risk notes;
   never claim a guarantee without a test or recorded measurement.
9. **Verification:** run all gates below and `./fuzz/run.sh smoke`; add the
   minimized fuzz input to seeds/tests and record any new security finding.

## Triage workflow

- **Fuzzer crash/timeout:** reproduce with `cargo fuzz run` + `tmin`, fix or
  tighten bounds, add deterministic regression test + seed, never mask panics.
- **Miri failure:** treat as real UB until proven a Miri limitation; stop and
  fix provenance/aliasing/layout; record the exact reproducer.
- **cargo-deny failure:** update/patch dependency or justify a narrowly scoped
  skip/ignore with a specific reason (tracking context recorded in the change
  or audit notes); never blanket-allow a license or disable an advisory class.
  Skip/ignore entries are reviewed at every release/audit and removed once the
  upstream duplicate/advisory no longer applies (cargo-deny warns on unmatched
  skips). Re-run both workspace and fuzz policies with `-D warnings`.
- **Audit/review finding:** mark severity, add failing regression test first,
  fix, re-run full gates, request read-only re-review for high/medium findings.

## Full local gate set

```sh
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check
./scripts/check-unsafe-policy.sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings
cargo +nightly-2026-07-02 clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
cargo test --workspace --locked
CARGO_TARGET_DIR=target/msrv187 cargo +1.87.0 check --workspace --all-targets --locked
cargo-deny --locked check -D warnings
cargo-deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check -D warnings
cargo +nightly-2026-07-02 miri setup
cargo +nightly-2026-07-02 miri test --locked -p dinoe-wasm --lib
FUZZ_RUNS=16 ./fuzz/run.sh smoke
python3 scripts/check-fuzz-sha2-soft.py
cargo build --locked --release -p dinoe-cli -p dinoe-bench
cargo build --locked -p dinoe-wasm --target wasm32-unknown-unknown --release
python3 scripts/check-wasm-abi.py target/wasm32-unknown-unknown/release/dinoe_wasm.wasm
(cd sdk/typescript && bun run scripts/build.ts --skip-cargo && bun run typecheck && bun test)
```

Nightly scheduled campaign and corpus cache live in
`.github/workflows/fuzz.yml` (runs visible in GitHub Actions); PR smoke and
x86_64/aarch64 Miri jobs live in `.github/workflows/ci.yml`.
