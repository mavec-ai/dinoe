# Committed fuzz seeds

These files are read-only starting corpus inputs passed to each libFuzzer target
(`fuzz/run.sh`). They are intentionally small and deterministic; mutations and
new coverage units are written to the gitignored `fuzz/corpus/<target>/`.

| Target | Seeds | Provenance |
|---|---|---|
| `elf` | `hello.elf`, `m2a.elf`, `flockfs.elf`, `ptytool.elf` | Committed guest fixtures (`guest/fixtures/`) exercising static/dynamic ELF loaders (including parsing the `ptytool` ELF bytes) |
| `sandbox` | `hello.elf`, `m2a.elf`, `flockfs.elf`, `ptytool.elf` | Same fixtures through full sandbox build/execute with argv[1] `ptmx`; `ptytool.elf` executes its guest `/dev/ptmx` + `/dev/pts/N` + termios/winsize/ctty path while other fixtures ignore args |
| `cpu` | `arith.bin`, `branch.bin`, `memory.bin`, `exclusive.bin`, `system.bin`, `fp_simd.bin` | Little-endian AArch64 instruction words from the audit corpus (integer/FP/SIMD/system/LL-SC) |
| `network` | `request.bin`, `completion.bin`, `garbage.bin` | Valid minimal Connect request/completion encodings from the deterministic audit corpus plus oversized-count garbage |
| `snapshot` | `hello.snapshot`, `wrapped_payload`, `live_pages.snapshot`, `artifact_hello.snapshot` | Valid v17 snapshots of `hello.elf` via `Sandbox::snapshot` (fresh build 1,060,026 bytes; after 5 deterministic steps / guest stack+pages mapped 1,060,032 bytes); `wrapped_payload` is byte `1` + the headerless payload so the target rebuilds a valid v17 header/checksum; `artifact_hello.snapshot` is byte `2` + `dinoe_artifact::encode` of a fresh `hello.elf` sandbox (artifact 1,060,156 bytes, seed 1,060,157 bytes), verified to restore via `dinoe_artifact::restore(&seed[1..])` |
| `fsimage` | `minimal.image`, `large.image` | Encoded `FilesystemImage` containing `/data`, `/data/a.txt`, `/data/link`; `large.image` is a 36,421-byte image with 32 regular files across 8 directories (plus default devices/symlinks/dirs) across 8 directories |
| `oci_layer` | `tar.bin`, `gzip.bin`, `zstd.bin`, `empty.bin` | Mode byte `0/1/2` followed by a deterministic minimal USTAR tar layer containing `hello.txt` in tar, gzip, and zstd encodings (all valid compressed seeds reach tar parsing via the harness digest) |
| `mcp` | `initialize.jsonl`, `legacy_sequence.jsonl`, `tools_list.jsonl`, `tools_call.jsonl`, `modern_discover.jsonl`, `modern_tools_list.jsonl`, `modern_tools_call_ls.jsonl`, `modern_tools_call_create.jsonl`, `modern_sequence.jsonl`, `session_pty.jsonl`, `snapshot_transfer.jsonl`, `image_ls.jsonl`, `malformed.jsonl`, `bad_json.jsonl`, `method_not_found.jsonl` | Single-line legacy/modern requests, legacy `initialize`→`notifications/initialized`→`tools/list`→`tools/call` sequence, modern `_meta` (`2026-07-28`) discover/list/create/ls sequence, a full in-memory PTY session lifecycle (`create` with inline ELF, `session_start`/`send`/`resize`/`close`), a legacy snapshot transfer lifecycle (`sandbox_snapshot_import_start` totalBytes 3 → `sandbox_snapshot_import_write` offset 0 `"YmFk"` → `sandbox_snapshot_import_finish` invalid artifact → `sandbox_snapshot_transfer_abort` missing ID), a cached-image MCP sequence (legacy initialize → `image_ls` empty cache → `sandbox_create` with missing `image` error; M4b1 17-tool surface), and malformed/unknown-method lines |

Valid live snapshot artifacts exceed the 64 KiB `mcp` fuzzer cap (and its
16 KiB `-max_len`), so `snapshot_transfer.jsonl` exercises the transfer
lifecycle and error parsers with an invalid artifact; valid artifact
decoding/restoration is covered by deterministic/native tests (`dinoe-audit`,
native `dinoe-wasm` tests), Miri covers pointer/phase/error paths, and bench
covers core snapshot encode/restore.

To refresh snapshot/fsimage seeds after a format change, build the same
resources through the public Rust APIs (`Sandbox::snapshot`,
`dinoe_artifact::encode` with mode byte `2` prefix, `FilesystemImage::encode`)
and copy them here; do not hand-edit headers.
