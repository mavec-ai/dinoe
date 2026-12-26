# Dinoe coverage-guided fuzzing

This standalone Cargo workspace contains libFuzzer targets for Dinoe's untrusted
input boundaries. It is excluded from the root workspace so nightly fuzzing
toolchain requirements and sanitizer flags never affect the stable/MSRV 1.87
workspace build.

## Targets

| Target | Boundary / invariants | Input mode / harness cap | Effective `run.sh -max_len` |
|---|---|---|---|
| `elf` | Static and PIE ELF64 loader (`load_elf_bounded`, `load_elf_dyn_bounded`) page budgets, truncation, transactional failures | Raw ELF bytes, ≤ 512 KiB, 64-page budget | 128 KiB |
| `cpu` | AArch64 decoder/executor (`CpuState::step`) | Code bytes (≤ 256 bytes executed, ≤ 512 total) with mapped code/data/stack and seeded registers; ≤ 32 instructions | 512 B |
| `network` | Network request/completion codecs (`decode_requests`, `decode_completion`) | Raw codec bytes, ≤ 16 KiB; both decoders called | 8 KiB |
| `snapshot` | Snapshot restore (`Sandbox::restore`) and live `.dinoesnap` artifact parsing (`dinoe_artifact::inspect`/`restore`) envelope/checksum, postcard decode, `validate_machine`, bounded resume; live guest-page snapshots | Byte 0 = `0`: raw restore of rest; `1`: wraps rest in valid v17 header + FNV-1a so postcard/validation run; `2`: `dinoe_artifact::inspect(rest)` then `restore(rest)`; other: raw `restore`; harness cap ≤ 4 MiB; seeds include a 1,060,032-byte live snapshot and a 1,060,157-byte `artifact_hello.snapshot` (`0x02` + valid `hello.elf` artifact) | 1,200,000 B |
| `fsimage` | `FilesystemImage` envelope decoder | Raw bytes, ≤ 4 MiB; seeds include a 36,421-byte image with 32 regular files across 8 directories (plus default devices/symlinks/dirs) | 64 KiB |
| `oci_layer` | OCI layer decompression/tar/diff_id/application (`apply_oci_layer`) | Byte 0 selects tar/gzip/zstd; digest computed over the expected uncompressed tar (using the same flate2/ruzstd caps) so valid tar, gzip, and zstd layers reach tar parsing/application; invalid compressed blobs still exercise decompression failure; ≤ 64 KiB | 64 KiB |
| `mcp` | MCP JSON-RPC line handling (`McpServer::handle_line`) with isolated per-input temporary store cleanup | UTF-8 newline-separated sequence (≤ 16 lines, e.g. legacy initialize→initialized→tools or modern `_meta`), ≤ 64 KiB; includes `snapshot_transfer.jsonl` exercising snapshot import transfer start/write/finish-invalid/abort lifecycle and error parsers, plus `image_ls.jsonl` exercising the 17-tool surface's read-only `image_ls` and cached `sandbox_create {image}` missing-image error | 16 KiB |
| `sandbox` | Full ELF build + bounded guest execution (`Sandbox::builder`, `run_steps`) with small deterministic resource limits | Raw ELF bytes, ≤ 512 KiB, 512 guest pages / 8 processes / 16 threads / 64 files / 5,000 steps | 128 KiB |

The harness caps in `src/lib.rs` are hard safety bounds for direct calls and
seeds; `run.sh` sets per-target `-max_len` values tailored to each input class.
`snapshot` includes a 1,060,032-byte live snapshot seed (guest stack/pages), a
1,060,157-byte `artifact_hello.snapshot` seed (byte `0x02` + `.dinoesnap`
artifact), and allows 1.2 MB inputs; `fsimage` includes a 36 KB image and
allows 64 KiB; `elf`/`sandbox` allow 128 KiB; `mcp` allows 16 KiB; `network`
8 KiB. Production limits for `FilesystemImage` (384 MiB encoded cap) and MCP
lines (32 MiB) are still above the fuzzer caps to keep continuous-campaign
throughput reasonable; add a separate slower target or raise `max_len_for` if
a format change needs larger inputs, and record the tradeoff here. Valid live
snapshot artifacts exceed the 64 KiB `mcp` harness cap (and its 16 KiB
`-max_len`), so `fuzz/seeds/mcp/snapshot_transfer.jsonl` exercises the
base64/transfer lifecycle and error parsers with an invalid artifact; valid
artifact decoding/restoration is covered by deterministic/native tests
(`dinoe-audit`, native `dinoe-wasm` tests), Miri covers pointer/phase/error
paths, and bench covers core snapshot encode/restore.

Shared bounds and setup live once in `src/lib.rs`; `fuzz_targets/*.rs` are thin
`fuzz_target!` wrappers. Panics/aborts are intentionally not caught: libFuzzer
must report them as crashes.

Not byte-fuzzed here: the host-side WASM FFI pointer contract requires valid
host allocations and is covered by Miri plus `dinoe-wasm` audit tests; TS
codecs/parsers and deterministic malformed corpora live in `sdk/typescript` and
`crates/dinoe-audit`.

## Prerequisites

- Rust nightly (`nightly-2026-07-02` pinned in CI; any recent nightly locally)
- [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) 0.13.2
  (`cargo install cargo-fuzz --version 0.13.2 --locked`)
- C++11 compiler (provided by macOS command-line tools / Ubuntu runners)
- `.cargo/config.toml` at the repo root forces sha2's pure-Rust soft backend
  for normal Cargo builds. `run.sh` additionally exports the cfg through
  `RUSTFLAGS` because cargo-fuzz sets its own `RUSTFLAGS` (which overrides
  Cargo config); `scripts/check-fuzz-sha2-soft.py` verifies the fuzz build
  fingerprint. If invoking `cargo fuzz` directly, include
  `RUSTFLAGS='--cfg sha2_backend="soft"'` (see `docs/security/README.md` for the
  Miri-detected sha2 0.11.0 aarch64 UB rationale)

## Run

```sh
# Compile every target and execute a small bounded smoke pass
FUZZ_RUNS=16 ./fuzz/run.sh smoke

# Timed campaign over all targets (default 60s per target)
FUZZ_TIME_PER_TARGET=60 ./fuzz/run.sh campaign

# One target only
FUZZ_TARGETS=snapshot FUZZ_TIME_PER_TARGET=30 ./fuzz/run.sh campaign
```

`FUZZ_TOOLCHAIN` overrides the rustup toolchain (default `nightly`; CI sets
`nightly-2026-07-02`). `run.sh` validates `FUZZ_RUNS` (positive integer) and
`FUZZ_TIME_PER_TARGET` (1–240 seconds), runs `cargo metadata --manifest-path
fuzz/Cargo.toml --locked` before building (so a stale fuzz lockfile fails), and
passes `--target <toolchain host triple>` explicitly (override with
`FUZZ_TARGET_TRIPLE`) because the prebuilt Linux cargo-fuzz musl binary
otherwise defaults to a musl target incompatible with ASan's static-CRT check.
Committed seeds live in `fuzz/seeds/<target>/` and are passed as read-only
secondary corpus directories; mutations/coverage corpus writes into
`fuzz/corpus/<target>/` (gitignored). Crash inputs are written to
`fuzz/artifacts/<target>/` (gitignored; uploaded by the scheduled workflow).

## CI

- `.github/workflows/ci.yml` job `fuzz-smoke`: pinned nightly + pinned
  cargo-fuzz 0.13.2 (SHA-256 verified release download), checks fmt/clippy of
  the fuzz workspace, runs `FUZZ_RUNS=16 ./fuzz/run.sh smoke` on every
  push/PR, and verifies the sha2 soft-backend fingerprint
  (`scripts/check-fuzz-sha2-soft.py`) so targets cannot rot silently.
- `.github/workflows/fuzz.yml`: daily schedule (`23 2 * * *` UTC) and
  `workflow_dispatch` with `seconds` input; restores `fuzz/corpus` from
  `actions/cache`, runs a campaign (60s/target default), saves corpus on
  success, and uploads `fuzz/artifacts` on failure/cancellation.

## Triage a crash

1. Reproduce on the pinned toolchain/host target (required for the prebuilt
   Linux cargo-fuzz binary, which defaults to musl without `--target`):
   ```sh
   export RUSTUP_TOOLCHAIN=nightly-2026-07-02
   export RUSTFLAGS='--cfg sha2_backend="soft"'
   target=$(rustc -vV | sed -n 's/^host: //p')
   cargo fuzz run --target "$target" <target> fuzz/artifacts/<target>/<crash-file> -- -runs=1
   cargo fuzz tmin --target "$target" <target> <crash-file>
   ```
2. Determine whether it is a real fail-closed/panic/OOM/timeout bug; fix the
   production code or tighten the harness (never swallow the panic).
3. Add a deterministic regression test (usually `crates/dinoe-audit` or the
   owning crate's tests) **and** copy the minimized input into the appropriate
   `fuzz/seeds/<target>/` directory (or add a regression test for crafted-header
   cases such as snapshot checksums).
4. Re-run `./fuzz/run.sh smoke`, the full workspace gates, and record the fix
   in the security audit/research log if it is a real security bug.

## Adding a target

1. Add a bounded public harness function to `src/lib.rs` with an explicit input
   cap and deterministic setup (no persistent host state; cleanup temp paths).
2. Add `fuzz_targets/<name>.rs` with `#![no_main]`, `#![forbid(unsafe_code)]`,
   and a thin `fuzz_target!(|data: &[u8]| dinoe_fuzz::<name>(data));`.
3. Add the `[[bin]]` table in `Cargo.toml` (`test = false`, `doc = false`,
   `bench = false`), append `<name>` to the default `targets` list and add a
   `max_len_for` entry in `run.sh`, and add at least one seed under
   `fuzz/seeds/<name>/`.
4. CI smoke/campaign jobs pick up the new target automatically once it is in
   `run.sh`'s default `targets` list; update this README and
   `docs/security/README.md` (and the seed provenance table).

## Limits

This is continuous baseline fuzzing, not a proof of security. It does not yet
cover deterministic guest-vs-Linux differential execution, long multi-state
syscall sequences beyond the bounded `sandbox` target, or the full Linux
kernel ABI (`epoll`, futex, timers) as standalone targets. Add targets as those
surfaces grow; the feature security checklist in `docs/security/README.md`
requires a fuzz seed/target when new parsers or codecs are introduced.
