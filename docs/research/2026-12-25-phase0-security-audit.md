# Dinoe Phase 0 — security audit and hardening record (2026-12-25)

**Baseline audited:** commit `cc675fcd172974c7c3a6e53d6fedadacdd845255` (Dinoe
0.17.0, snapshot v15, WASM ABI 9, 128 syscalls).
**Working tree:** Phase 0 audit fixes on top of `cc675fc` plus new
regression/fuzz/benchmark tooling.
**Result:** 27 findings from three independent read-only auditors (2 high, 9
medium, 15 low, 1 informational). All 26 actionable findings were fixed with
regression tests; 1 informational FFI hardening note accepted as documented
trusted-host residual risk. No unresolved critical/high/medium finding remains.

## 1. Scope and threat model refresh

**Assets:** host filesystem/sockets/processes/credentials; guest integrity and
DAC boundary; deterministic execution and snapshot integrity; control store and
MCP tool isolation; network policy enforcement; supply chain/build integrity.

**Trust boundaries and attacker capabilities:**

- **Guest code is untrusted.** A guest can issue arbitrary AArch64 instructions
  and syscalls with hostile pointers/lengths; it must never obtain host FDs,
  host filesystem paths, host sockets/DNS/process access, or panic/abort the
  engine. Kernel parsing/validation, CPU decoder, ELF loader, snapshot restore,
  and network completion handling must fail closed and stay deterministic.
- **Host FFI/callers are trusted for pointer validity, but not for argument
  sanity.** `dinoe-wasm` documents that JS hosts pass valid linear-memory
  regions; guest code never supplies native pointers. Hosts may pass closed or
  wrong-phase handles, null pointers, oversized lengths, or malformed blobs;
  these must be rejected without unnecessary reads/allocations or stale errors.
- **Snapshots/store/rootfs are trusted local artifacts** (documented): restore
  validates structural invariants, bounds, W^X, references, credentials, etc.,
  but FNV-1a is corruption detection, not authentication; do not restore
  untrusted snapshots. Rootfs/store symlink rules reject symlinked roots and
  entries; store/rootfs inputs are trusted local paths.
- **Network boundary:** kernel core has no host I/O; `dinoe-net`/transports are
  explicit host adapters that re-check literal default-deny policy. No DNS,
  hostnames, wildcards, proxies, or ambient environment egress. Named-store and
  MCP paths stay host-network-free. Host-side registry/TS pulls must ignore
  ambient proxy env and only contact explicit allowlisted hosts.
- **Host tooling:** CLI host reads must be bounded/regular-file-only; MCP tool
  errors must not expose host store paths; TS control/transports must not leak
  handles, follow symlinked roots, or cross-wire state between sandboxes.

**Audited surfaces:** `dinoe-wasm` FFI; `dinoe-elf`; `dinoe-cpu` decoder/state;
`dinoe-mem`; `dinoe-kernel` syscalls/process/network/snapshot invariants;
`dinoe-core` run loop/fork/snapshot/fsimage; `dinoe-net` TCP/UDP/host pump;
`dinoe-cli`; `dinoe-control`; `dinoe-oci` tar/JSON/registry; `dinoe-mcp`;
`sdk/typescript` engine/control/network/registry; `Cargo.toml`/licenses/unsafe
surface; CI workflow.

## 2. Method

1. Three fresh independent read-only auditors reviewed the baseline in parallel
   (engine FFI/ELF/CPU/memory; kernel/snapshot/network; host/control/OCI/TS/
   CLI/MCP/CI). Each returned structured findings with trigger/impact/fix.
2. Findings were independently triaged against code/reproduction before fixes;
   every fix received a targeted regression test.
3. New deterministic, bounded fuzz/property/malformed corpus harness added:
   - `crates/dinoe-audit/tests/phase0_fuzz_contract.rs` (fixed-seed xorshift):
     ELF truncations/bit-flips/random headers, random AArch64 instruction corpus
     with seeded registers, network request/completion codec mutations and
     policy invariants, snapshot truncations/mutations + FilesystemImage
     decode fuzz, OCI reference/layer tar/gzip/zstd corpus with transactional
     failed-apply checks, MCP JSON-RPC line/schema fuzz.
   - `crates/dinoe-wasm/src/audit_tests.rs`: FFI handle/phase/pointer precedence,
     null/UTF8/limit rejection, random hostile scalar calls, error-slot clearing,
     ABI 9/lifecycle bounds.
   - `sdk/typescript/test/phase0_fuzz.test.ts`: TS network codec, IP literal
     parse/format round-trip, endpoint validators, completion encoder fuzz.
4. Full gates re-run after fixes: fmt, native clippy `-D warnings`, wasm clippy
   `-D warnings`, workspace tests, Bun typecheck/tests, release CLI/WASM builds,
   MSRV check with Rust 1.87.0, and read-only re-review of the fixes.

## 3. Findings, fixes, and regression tests

### Engine audit (WASM FFI / ELF / CPU / memory)

| ID | Severity | Finding | Fix and regression |
|---|---|---|---|
| A1 | Medium | FP two-source mask ignored bits 15:14, mis-executing valid FMAX/FMIN/FMAXNM/FMINNM/FNMUL and unknown opcodes as FMUL/FDIV/FADD/FSUB. | `crates/dinoe-cpu/src/fp.rs`: mask now checks bits 15:14 (`0xff20_cc00`); unsupported forms trap `SIGILL`, legal arithmetic unchanged. Test `unsupported_fp_minmax_simd_u_variants_and_casp_trap_as_illegal` (`dinoe-cpu`). |
| A2 | Medium | SIMD shift-by-immediate ignored U bit: SLI ran as SHL; SQSHRUN/SQRSHRUN ran as SHRN/RSHRN. | `crates/dinoe-cpu/src/simd.rs`: reject `U=1` for opcode 0x0a and narrowing 0x10/0x11 (trap instead of mis-execute). Same regression test. |
| A3 | Medium | Pair-exclusive size decoding accepted 0b00/0b11; 32-bit pair exclusives trapped and CASP-W executed as an unconditional 8-byte STXP (memory corruption). | `crates/dinoe-cpu/src/atomics.rs`: pair exclusives accept size 0b10 (W=4-byte) / 0b11 (X=8-byte); CASP forms return `None` → `SIGILL`, no store. Tests `unsupported_...` and `exclusive_monitor_invalidates_on_store_and_clrex_and_pair_w32_works`. |
| A4 | Medium | Exclusive monitor unimplemented: STXR/STLXR always succeeded across preemption/intervening writes; CLREX no-op (multi-threaded guest LL/SC lost mutual exclusion). | `dinoe-cpu` (`state.rs`, `atomics.rs`, `branch.rs`, `lib.rs`): per-`CpuState` reservation (serde-skipped), `GuestMemory` write/mutation generation (`dinoe-mem`), invalidation on writes/maps/protects/unmaps, CLREX, SVC boundary; `dinoe-core` clears all task reservations on scheduler switch/preemption and host-fork clone child. Tests: `exclusive_monitor_invalidates_on_store_and_clrex_and_pair_w32_works` (same-thread store/CLREX/pair W32), `svc_boundary_clears_exclusive_reservation` (SVC boundary), and core `scheduler_switch_clears_local_exclusive_monitor`, `snapshot_restore_clears_live_exclusive_reservation`, `host_fork_clears_child_reservation_and_parent_keeps_its_own`. |
| A5 | Low | SMOV never decoded (claimed supported); real SMOV encodings trapped. | `crates/dinoe-cpu/src/simd.rs`: decode `0x0e00_2c00` (SMOV) and `0x3c00` (UMOV); signedness from opcode; W/X-width constraints enforced. Test `smov_decodes_signed_lane_moves_and_rejects_invalid_widths`. |
| A6 | Low | ELF loader cast `filesz`/page spans to `usize` on wasm32 (malformed PT_INTERP accepted; unbounded loader could truncate map length). | `crates/dinoe-elf/src/lib.rs`: `usize::try_from` for PT_INTERP filesz/file ranges/map lengths; transactional rollback uses stored map lengths. Tests `oversized_pt_interp_filesz_is_rejected_before_truncating_to_usize`, `huge_load_segment_page_span_is_rejected_by_page_budget_or_conversion`. |
| A7 | Low | WASM FFI read/validated pointers before handle/phase; OCI-layer oversized-length doc contradicted implementation. | `crates/dinoe-wasm/src/lib.rs`: builder/image phase/handle prechecks before pointer reads for setters/fsimage adders/file helpers/apply_oci_layer; oversized OCI blob length returns `ERR_INVALID_ARGUMENT` without touching error slot; doc corrected. `dinoe_sandbox_network_complete` also prechecks handle/Built phase before pointer reads. Tests in `audit_tests.rs` (`ffi_prechecks_handle_phase_before_pointer_reads_and_clears_stale_errors`, updated lifecycle/null-pointer precedence assertions). |
| A8 | Low | Stale WASM error slot on successful `set_stdin`/`network_pending_len`/`pending_copy`/`expire_next_deadline`; `copy_out` narrowed `usize`→`i32` unsafely. | `crates/dinoe-wasm/src/lib.rs`: clear `slot.error` on those successes; `copy_out` uses `i32::try_from(take).unwrap_or(i32::MAX)`. Same FFI regression test. |
| A9 | Low | `GuestMemory::read` allocated before range/permission validation (latent OOM); `validate` accepted page-end u64 overflow and RWX pages. | `crates/dinoe-mem/src/lib.rs`: validate range/permissions before allocation; `validate` rejects u64 overflow and W^X pages. Tests `read_validates_range_and_permissions_before_allocating`, upgraded `validate_accepts_well_formed_pages_and_rejects_corrupt_snapshots`; core crafted-RWX snapshot test. |
| A10 | Informational | FFI pointer/OOM hardening: `dinoe_alloc` infallible `vec!` can abort on huge host request; FFI trusts host pointer validity; no catch_unwind. Also CLI lacked `#![forbid(unsafe_code)]` despite README claim. | Added `#![forbid(unsafe_code)]` to `crates/dinoe-cli/src/main.rs` making the claim true. FFI trusted-host pointer/OOM behavior remains documented contract (allocation failure may trap/abort; host must pass valid pointers/allocations). No guest-reachable path. |

### Kernel / snapshot / network audit

| ID | Severity | Finding | Fix and regression |
|---|---|---|---|
| B1 | **High** | `mprotect()` could add `PROT_WRITE` to a read-only `MAP_SHARED` file mapping (opened O_RDONLY), bypassing file write authorization and allowing writeback (`VM_MAYWRITE` missing). | `crates/dinoe-kernel/src/process.rs`/`sys.rs`: `VmRegion.may_write` set at mmap from shared-file fd write access (serde-skipped, snapshot wire-compatible; restore reconstructs `may_write=true` for private/anonymous/zero-device and already-writable regions, keeping read-only shared file regions conservatively false), preserved across split/merge; `mprotect` adding WRITE to shared region lacking may_write returns `EACCES` before mutation; O_RDWR-mapped READ→READ|WRITE still allowed. Tests `shared_file_mprotect_cannot_add_write_without_writable_fd`, kernel `restored_vm_region_may_write_is_reconstructed_conservatively`. |
| B2 | **High** | `openat(O_CREAT|O_EXCL)` followed a dangling final symlink and created/opened the target instead of `EEXIST` (classic symlink attack). | `crates/dinoe-kernel/src/sys.rs`: O_CREAT|O_EXCL never follows final symlink and returns `EEXIST` for any existing final entry (including dangling symlink, with/without O_NOFOLLOW) before type dispatch; O_CREAT without O_EXCL unchanged. Test `openat_creat_excl_rejects_dangling_symlink_without_following`. |
| B3 | Medium | TCP peer read-side EOF (`peer_closed`) made subsequent sends fail `EPIPE` and queued `SIGPIPE`, while poll reported writable; broke half-close request/response. | `crates/dinoe-kernel/src/net.rs`: removed `peer_closed` from send failure, write wake, and POLLOUT conditions; actual write failures still come from local shutdown/reset/hup and host Send BrokenPipe/Reset completions. Test `peer_read_eof_does_not_block_future_sends_or_queue_sigpipe`. |
| B4 | Medium | UDP `connect()` did not purge queued inbound datagrams from previous peers; connected socket delivered non-peer source and violated `validate_network_state` invariant. | `crates/dinoe-kernel/src/net_udp.rs`: on successful connect, retain only queued datagrams whose source equals the new peer; AF_UNSPEC disconnect unchanged. Test `udp_connect_purges_queued_datagrams_from_other_sources`; updated prior reconnect test that asserted the old behavior. |
| B5 | Low | Crafted snapshots could restore W+X pages/VM regions (bypassing W^X invariant). | `crates/dinoe-mem/src/lib.rs` `GuestMemory::validate` and `crates/dinoe-kernel/src/process.rs` `VmRegion::is_valid` reject WRITE+EXEC. Tests `vm_region_rejects_writable_executable_protection`, core `crafted_rwx_memory_snapshot_is_rejected_on_restore`, memory validate test. |
| B6 | Low | `next_tid` not validated on snapshot restore; `alloc_tid()` skipped only live threads, so a zombie/leader-exited process PID could be reused and overwrite process-table entry. | `crates/dinoe-kernel/src/lib.rs`: `alloc_tid` skips both `threads` and `processes` entries; new `validate_tid_allocator()` enforces `1..=i32::MAX` and is called by core `validate_machine`. Kernel unit test `alloc_tid_skips_zombie_process_ids_and_validator_checks_range`. |
| B7 | Low | `readv`/`writev` had no cumulative 1 MiB cap across iovecs (up to 1 GiB copy per syscall). | `crates/dinoe-kernel/src/sys.rs`: generic readv/writev clamp cumulative transfer to `MAX_IO_CHUNK`, preserving short/partial/blocking/fault semantics. Test `readv_writev_cap_cumulative_transfer_at_one_mib`. |
| B8 | Low | README/spec stale claims: snapshot version 14/13, policy “no mapped IPv6” contradicted canonicalization, stale single-task exclusive note. | README snapshot format now v15 (with four-kind policy/live server rejection), policy wording clarifies mapped policy literal canonicalization vs rejected guest mapped bind/listen literals, CPU/atomics/FP/SIMD notes updated; spec §9.1 updated with Phase 0 exclusive/FP/SIMD corrections. |

### Host / control / OCI / TS / MCP / CI audit

| ID | Severity | Finding | Fix and regression |
|---|---|---|---|
| C1 | Medium | TS registry pulls used global `fetch`; Bun routed through ambient HTTP_PROXY/HTTPS_PROXY, violating documented no-proxy policy and risking proxy observation/credential exposure. | `sdk/typescript/src/oci-registry.ts`: initial `node:http`/`node:https` replacement still honored proxy env on Bun 1.3.14 Linux (caught by first CI run, see §7), so the final implementation is a direct, bounded HTTP/1.1 client over `node:net`/`node:tls` sockets (never consults proxy env or fetch; TLS verification/SNI intact; Content-Length, chunked+trailer and close-delimited framing; 64 KiB header cap, body caps, redirect/timeout/error behavior preserved; malformed/conflicting framing fails closed). Stale `fetch` docs updated. Tests: `registry GETs ignore ambient HTTP(S)_PROXY environment variables`, live `raw HTTP/1.1 transport enforces framing, header and body bounds` (header cap, TE+CL conflict, truncation, malformed chunk, chunked trailer, close-delimited), and real local server mocks; `collectResponseHeaders` helper remains a unit test. |
| C2 | Medium | Host transports keyed only by sandbox-local socket IDs; sharing one transport/pump across sandboxes replaced/destroyed sockets and could cross-wire data. | Rust `dinoe-net` TcpTransport/UdpTransport fail closed on duplicate live socket/listener/accepted IDs instead of replacing; `NetworkPump` bound to one sandbox via new host-only `Sandbox::instance_id()` (fresh per fork/restore, not serialized/guest-visible). TS TcpTransport/UdpTransport fail closed on duplicate IDs/pending setups/listeners/accepts and reject duplicate TCP in-flight recv. Tests: Rust `tcp_transport_rejects_duplicate_live_socket_ids_without_replacing_them`, `udp_transport_rejects_duplicate_live_socket_ids_without_replacing_them`, `pump_fails_closed_if_reused_for_a_different_sandbox`; TS updated UDP ordering test + `TcpTransport rejects duplicate live socket ids without replacing existing sockets`. |
| C3 | Medium | CLI `PROGRAM` and `--stdin-file` used unbounded `fs::read` (`/dev/zero`, FIFOs, huge files could OOM/block). | `crates/dinoe-cli/src/main.rs`: shared `read_regular_file_bounded` (metadata/opened-fd regular check before/after open, 64 MiB cap, `take(cap+1)` read) used for both. `load_host_file` gained the same opened-fd regular/size recheck; `dinoe-bench` program load also bounded. Test `host_program_and_stdin_file_reads_require_bounded_regular_files` (directory, `/dev/null`, sparse >cap for program and stdin-file). Residual: path-based pre-checks still have a same-user TOCTOU/FIFO-open window, consistent with the documented trusted local store/rootfs path model (e.g., `store.rs`/`layout.rs`/TS control bounded readers); not a guest-reachable boundary. |
| C4 | Low | TS `LocalSandboxStore.exec` leaked a WASM FilesystemImage handle when identity validation threw before `finally`. | `sdk/typescript/src/control.ts`: decode/read/validate inside `try/finally { loaded.image.close() }`; `#loadImage`/`#loadSnapshot` close on `toBytes` error. Regression loop in `control.test.ts` runs repeated invalid identity overrides then valid flow. |
| C5 | Low | TS layout/rootfs root checks bypassed by symlink `/.` or trailing separators (lstat followed symlink-to-dir); Rust `collect_rootfs` same for trailing slash/`/.`. | `control.ts`: `resolve()` lexical normalization before lstat, plus explicit empty-path rejection (so `""` cannot resolve to cwd); `dinoe-control/src/hostfs.rs`: `components().collect()` normalization before symlink_metadata. TS tests cover empty strings, linked rootfs/layout with `/`, `/.'`, `/./`; Rust test `rootfs_root_symlink_bypass_with_dot_or_trailing_separator_is_rejected`. |
| C6 | Low | Resumed TS networked `run()` after `step_limit` re-dispatched in-flight requests (TCP recv lost stream data; UDP recv got EIO). | `sdk/typescript/src/index.ts`: per-Sandbox persistent network run state (started/active/completionQueue/failure/waitDeadline/transports) reused across resumable runs; mismatched transports or non-network run fail closed while pending; close clears; terminal exit clears via `try/finally` even if close-drain throws. New fixture `guest/programs/netresume.c`/`netresume.elf` and test `step_limit network run keeps in-flight recv and rejects changed transports` (`network.test.ts`). |
| C7 | Low | MCP tool errors returned raw control errors containing absolute host store paths, contradicting README. | `crates/dinoe-mcp/src/lib.rs`: `tool_control_error` maps `StoreIo`/`CorruptStore`/`HostIo`/`HostEntry` to category messages without host paths; guest-facing errors preserved. Test `tool_errors_do_not_expose_host_store_paths` replaces store sandboxes dir with a file and asserts no temp/store path in tool result. |
| C8 | Low | Declared MSRV 1.87 was false due to Rust 1.88 let-chains (`if let ... && ...`). | Removed let-chains in kernel/oci/net/procfs/test code (nested `if`s), preserving behavior; declared `rust-version = "1.87"` now true. Verified `cargo +1.87.0 check --workspace --all-targets --locked`; CI adds `msrv` job on Rust 1.87.0. |
| C9 | Low | CI used mutable action/toolchain refs, `bun-version: latest`, and Cargo without `--locked`. | `.github/workflows/ci.yml`: pinned `actions/checkout` v5 to `fbc6f399...`, `dtolnay/rust-toolchain` master to `d915a31d...`, `oven-sh/setup-bun` v2 to `0c5077e5...`; Bun pinned `1.3.14`; all Cargo checks/tests/builds use `--locked`; added MSRV job. |

## 4. Fuzz / malformed-corpus coverage

- `cargo test -p dinoe-audit` — 6 deterministic tests covering ELF mutations/
  truncations/random data, 5,000 random/targeted CPU instruction cases with
  random registers, 1,200+ network codec buffers/structured mutations plus
  policy invariants, snapshot truncation/flip/random restore fuzz (plus
  FilesystemImage decode fuzz), OCI references/layer tar/gzip/zstd mutations
  with transactional failure checks, and 500+ MCP JSON-RPC malformed lines.
- `cargo test -p dinoe-wasm` — 8 unit tests, including 2 new audit tests
  (FFI null/UTF-8/invalid-handle/closed-handle/phase precedence, random hostile
  scalar calls, error-slot clearing, oversized OCI precheck).
- `bun test test/phase0_fuzz.test.ts` — 5 deterministic tests (8,044 assertions
  in the Phase 0 run): network request decode corpus, length-prefix rejection,
  IP literal/format roundtrip, endpoint validator consistency, completion
  encoder total/error behavior.

## 5. Residual risks and documented trust-model limits

These are intentional/documented or accepted informational items, not
unresolved audit findings:

- **Snapshots are trusted artifacts; FNV-1a is not authentication.** Structural
  validation rejects malformed/corrupt/crafted-invalid state (including RWX), but
  a party who can rewrite a blob can recompute the checksum. Do not restore
  untrusted snapshots; consider an optional authenticated envelope for sharing.
- **WASM FFI trusts host pointers/allocations.** Guest code never controls
  native pointers; a buggy/malicious host that passes out-of-bounds pointers,
  mismatched free lengths, or huge allocations violates the documented FFI
  contract (and can abort/trap the module). `dinoe_alloc` failure behavior is
  host-side only; guest inputs cannot reach it.
- **Path-based open descriptors / simplified procfs FSCREDS.** Guest file,
  directory, device and proc fds follow paths after open and procfs uses
  uid/group FSCREDS without dumpable/LSM nuances; privileged setuid scenarios
  need the documented simplified DAC model. Same-real-uid `/proc/<pid>` access
  to setuid processes is documented as a residual limitation.
- **Network policy/transports:** default-deny exact literal IP:port policy,
  host-mediated transport validation, bounded UDP learned peers, and no
  ambient proxies; UDP source spoofing/learned-peer eviction is inherent to
  unauthenticated UDP as documented. Restored snapshots cannot add write
  permission to read-only shared file mappings (`may_write` serde-skipped
  conservatively false; already-writable restored mappings still work).
- **Exclusive monitor invalidation scope:** local reservation is cleared on
  same-memory writes/maps/protects/unmaps, CLREX, SVC/syscall boundaries,
  scheduler switches/preemption and host-fork child clone; cross-sandbox
  memories are isolated by construction. This is deterministic and sufficient
  for guest LL/SC correctness; a future shared-memory cross-sandbox feature must
  revisit monitor invalidation.
- **Portability caveats:** Bun 1.3 `node:net` half-open read limitation is
  documented in the SDK README; kernel half-close semantics were fixed and
  verified natively.
- **Supply chain:** CI actions are pinned by commit SHA, Bun exact version,
  and Cargo `--locked`; dependency/license policy is now continuously enforced
  by `cargo-deny` 0.22.3 (`deny.toml` + `fuzz/deny.toml`; see §8) with a
  permissive-only allowlist, source restrictions, duplicate/wildcard bans, and
  advisories deny policy. Only `dinoe-wasm` has unsafe FFI.

## 6. Independent read-only re-review of fixes

Two fresh read-only reviewers re-checked the Phase 0 diff:

- **Engine re-review (FFI/ELF/CPU/memory/kernel/core/WASM):** all audit items
  verified fixed (FP/SIMD decoding, pair exclusives/CASP, exclusive monitor
  invalidation paths, SMOV, ELF wasm32 casts, FFI precedence/error slot/GuestMemory
  hardening, mprotect/may_write, openat O_EXCL, TCP peer EOF, UDP connect purge,
  next_tid, readv/writev cap, MSRV). Follow-up low items were addressed:
  restored private/anonymous VMAs reconstruct `may_write=true` while shared file
  regions remain conservative; stale CPU module comments corrected;
  `materialize_clone` explicitly clears parent/child exclusive reservations;
  `dinoe_sandbox_network_complete` now checks handle/Built phase before pointer
  reads; snapshot/fork/SVC reservation-clearing regression tests added.
  Residual theoretical notes: reservation identity is `(addr,size,generation)`
  and generation uses wrapping `u64` (collision only after 2^64 mutations);
  snapshot blobs remain trusted artifacts.
- **Host/TS/control/CI re-review:** all audit items verified fixed (direct
  registry transport with proxy-env test, duplicate transport fail-closed +
  pump binding, CLI bounded reads, image-handle cleanup, path symlink root
  normalization, resumable network-run state + `netresume` test, MCP error
  sanitization, MSRV 1.87 + pinned CI actions/Bun/`--locked`/msrv job, fuzz
  harness quality). Follow-up low items were addressed: empty rootfs/layout
  string rejection (new regression caught and fixed), terminal network state
  clearing in `finally`, stale `fetch` docs/comments updated, bench program load
  bounded, RSS result commands sanitized of absolute developer paths,
  `load_host_file` post-open recheck. Accepted residual/trust-model item:
  path-based bounded readers retain a same-user TOCTOU/FIFO-open window under
  the documented trusted local store/rootfs model; the snapshot mutation fuzz
  corpus mostly stops at the FNV checksum while core crafted-valid-checksum
  tests cover deeper validation; header-cap helper test is unit-level because
  Node's parser enforces a stricter 16 KiB live limit.
- **Verdict:** no unresolved critical/high/medium finding; no new blocking
  finding from re-review.

## 7. Final verification (2026-12-25)

All final gates passed on the post-re-review tree:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` and
  `cargo clippy --locked -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings`
  — clean.
- `cargo test --workspace --locked` — **552 tests pass** across 70
  binaries/doc-test suites, 0 failed, 0 ignored.
- `cargo +1.87.0 check --workspace --all-targets --locked` — clean (MSRV claim).
- Release `dinoe-cli`, `dinoe-bench`, and wasm32 `dinoe-wasm` builds — success.
- Bun 1.3.14 in `sdk/typescript`: `bun run typecheck` clean; `bun test` —
  **101 tests pass** across 5 files after re-embedding the final module (the added
  test is the raw HTTP/1.1 framing/header-bound regression described below).
- Final WASM module at Phase 0 delivery: **1,575,478 bytes**, sha256
  `23e128022585c5cc60665f4a97dc142ca47c7aeeb667c126f6830cfd9821cf78` (the
  Phase 0.5 dependency rebuild produces the same size/exports with sha256
  `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`; see §8),
  **0 imports**, **73 exports** (70 functions + memory + `__data_end`/`__heap_base`),
  ABI 9.
- `python3 bench/run_dinoe.py && python3 bench/aggregate.py` rerun on the final
  build; all canonical and large stdout checksums matched across engines. Raw
  and aggregated evidence under `bench/results/`; docs updated to final numbers.
- **CI follow-up (Linux proxy behavior):** the first push CI run (`51713572603`)
  failed 7 TS registry tests on Ubuntu because Bun 1.3.14 Linux routes
  `node:http` through ambient `HTTP_PROXY` even with `agent: false` and caches
  proxy configuration. Replaced `node:http`/`node:https` with the raw
  `node:net`/`node:tls` HTTP/1.1 client above, added framing regression tests,
  and verified the full TS suite in Linux `oven/bun:1.3.14` containers both with
  and without dead proxy env vars, plus an HTTPS localhost/IP TLS probe with
  certificate verification and a Node 24 HTTP probe. Final Bun test count: 101
  tests across 5 files.
- **Delivery:** commits `ec1c478` and `c957bde` pushed to `main`; GitHub
  Actions CI run `51715090696` for `c957bde` completed **success** at
  2026-12-25T03:16:52Z (`msrv` and `rust-and-sdk` jobs, including the full SDK
  suite on Ubuntu with 101 tests). The docs follow-up commit records this run
  and its docs-only CI is verified green; final tree clean.

## 8. Phase 0.5 guardrails follow-up (2026-12-25)

After the Phase 0 delivery, Step 0.5 added permanent automated guardrails and
surfaced three additional dependency/tooling findings (recorded in
`docs/research/2026-12-25-phase0.5-security-guardrails.md`):

- **G1 (Medium, dependency UB):** Miri found `sha2 0.11.0`'s aarch64 hardware
  SHA-256 backend passes `&K32[i]` (4-byte reference) to `vld1q_u32` (16-byte
  SIMD read), violating pointer provenance when hashing OCI content. Upstream
  fixed it in releases requiring Rust 1.88; to keep MSRV 1.87 truthful, the
  workspace pins `sha2 = "=0.11.0"` and `.cargo/config.toml` forces sha2's
  documented `sha2_backend="soft"` pure-Rust backend. Because cargo-fuzz sets
  its own `RUSTFLAGS` (overriding Cargo config), `fuzz/run.sh` propagates that
  cfg and `scripts/check-fuzz-sha2-soft.py` verifies the fuzz build fingerprint
  in CI; Miri CI covers both x86_64 and aarch64 Linux. Digests are unchanged
  (OCI/registry tests); Miri passes all 8 `dinoe-wasm` tests.
- **G2 (Medium, dependency unsoundness; not known reachable through Dinoe’s std-only postcard usage):** `cargo-deny` found `postcard`'s default
  `heapless-cas` feature pulled `heapless 0.7.17` (nine RustSec unsound
  advisories RUSTSEC-2026-0574..0582) and unmaintained `atomic-polyfill 1.0.3`
  (RUSTSEC-2023-0089). Dinoe only uses postcard `use-std`; disabling default
  features removed the entire heapless/atomic-polyfill tree with no snapshot
  format change (`Cargo.lock` updated; snapshot v15 tests pass).
- **G3 (Low, CI hygiene):** target-specific Windows transitive duplicates
  (`windows-sys`/`windows-link`) and unused license allowlist entries were
  cleaned up with explicit documented skips/exact allowlist; both root and fuzz
  `cargo-deny` checks now pass with no warnings.

Permanent guardrails added: standalone `fuzz/` cargo-fuzz/libFuzzer workspace
with 8 bounded targets (`elf`, `cpu`, `network`, `snapshot`, `fsimage`,
`oci_layer`, `mcp`, `sandbox`) + committed seeds + PR smoke job + nightly
campaign workflow; Miri CI job on both x86_64 and aarch64 Linux runners;
`cargo-deny` CI job; `scripts/check-unsafe-policy.sh` and
`scripts/check-wasm-abi.py` invariant gates; and `docs/security/README.md`
with the new-feature security Definition of Done/triage workflow. Residual for
G1: `.cargo/config.toml` soft-sha override applies only to workspace builds
invoked from this repository (unless ambient `RUSTFLAGS` overrides it);
downstream/out-of-repo consumers of the publishable library crates do not
inherit it and could compile the aarch64 hardware backend until MSRV permits
sha2 >=0.11.1 or a patched release. These findings
are in addition to Phase 0's 27 findings; no unresolved critical/high/medium
finding remains after their fixes and verification (see Phase 0.5 plan/research
for exact evidence and residual limits). After the Phase 0.5 rebuild the WASM
module remains **1,575,478 bytes**, **0 imports**, **73 exports**, ABI 9 with
sha256 `16c9e4823b37370cdc713fbbcbd912d9b6056cb0147770b8f37291ddd5666b4b`.
