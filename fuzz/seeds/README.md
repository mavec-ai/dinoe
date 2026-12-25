# Committed fuzz seeds

These files are read-only starting corpus inputs passed to each libFuzzer target
(`fuzz/run.sh`). They are intentionally small and deterministic; mutations and
new coverage units are written to the gitignored `fuzz/corpus/<target>/`.

| Target | Seeds | Provenance |
|---|---|---|
| `elf` | `hello.elf`, `m2a.elf`, `flockfs.elf`, `ptytool.elf` | Committed guest fixtures (`guest/fixtures/`) exercising static execution, PIE/thread paths, the `flock`/`statfs`/`fstatfs` syscalls, and PTY/devpts/termios ioctls |
| `sandbox` | `hello.elf`, `m2a.elf`, `flockfs.elf`, `ptytool.elf` | Same fixtures through full sandbox build/execute |
| `cpu` | `arith.bin`, `branch.bin`, `memory.bin`, `exclusive.bin`, `system.bin`, `fp_simd.bin` | Little-endian AArch64 instruction words from the audit corpus (integer/FP/SIMD/system/LL-SC) |
| `network` | `request.bin`, `completion.bin`, `garbage.bin` | Valid minimal Connect request/completion encodings from the deterministic audit corpus plus oversized-count garbage |
| `snapshot` | `hello.snapshot`, `wrapped_payload`, `live_pages.snapshot` | Valid v15 snapshot of `hello.elf` via `Sandbox::snapshot`; wrapped seed is byte `1` + the payload so the target rebuilds a valid header/checksum; `live_pages.snapshot` is a 1,059,959-byte live snapshot after 5 deterministic steps of `hello.elf` (guest stack/pages mapped) |
| `fsimage` | `minimal.image`, `large.image` | Encoded `FilesystemImage` containing `/data`, `/data/a.txt`, `/data/link`; `large.image` is a 36,421-byte image with 32 regular files across 8 directories (plus default devices/symlinks/dirs) across 8 directories |
| `oci_layer` | `tar.bin`, `gzip.bin`, `zstd.bin`, `empty.bin` | Mode byte `0/1/2` followed by a deterministic minimal USTAR tar layer containing `hello.txt` in tar, gzip, and zstd encodings (all valid compressed seeds reach tar parsing via the harness digest) |
| `mcp` | `initialize.jsonl`, `legacy_sequence.jsonl`, `tools_list.jsonl`, `tools_call.jsonl`, `modern_discover.jsonl`, `modern_tools_list.jsonl`, `modern_tools_call_ls.jsonl`, `modern_tools_call_create.jsonl`, `modern_sequence.jsonl`, `malformed.jsonl`, `bad_json.jsonl`, `method_not_found.jsonl` | Single-line legacy/modern requests, legacy `initialize`→`notifications/initialized`→`tools/list`→`tools/call` sequence, modern `_meta` (`2026-07-28`) discover/list/create/ls sequence, and malformed/unknown-method lines |

To refresh snapshot/fsimage seeds after a format change, build the same
resources through the public Rust APIs (`Sandbox::snapshot`,
`FilesystemImage::encode`) and copy them here; do not hand-edit headers.
