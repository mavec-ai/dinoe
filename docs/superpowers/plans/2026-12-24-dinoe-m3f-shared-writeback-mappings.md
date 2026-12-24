# Dinoe M3f — Shared / Write-Back Mappings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add deterministic `MAP_SHARED` file/anonymous/`/dev/zero` mappings with write-back to `MemFs`, cross-address-space coherence, `msync(2)`, snapshot v10 validation and full Rust/SDK verification.

**Architecture:** `GuestMemory` pages carry plain serializable `SharedPage { backing, offset, dirty }` metadata (`File { inode, detached }` or `Anonymous { id }`). `Kernel` writes dirty pages back by inode id (clamped to existing file length) and tracks `fs_generation`/`next_anon_shared_id`. Core reconciles dirty/clean shared pages across all address spaces at every CPU/syscall/signal/fault boundary, preserving deterministic plain-data state and exact fork/snapshot semantics. Snapshot bumps v9→v10; workspace/SDK version becomes `0.11.0`; syscalls 113→114 (`msync = 227`); WASM ABI stays 5; `DINOEFS` v3 and manifest format 2 unchanged.

**Tech Stack:** Rust workspace (`dinoe-abi`, `dinoe-mem`, `dinoe-kernel`, `dinoe-core`, `dinoe-control`, `dinoe-oci`, `dinoe-wasm`, `dinoe-cli`, `dinoe-mcp`), freestanding AArch64 C guest fixture via zig, TypeScript/Bun SDK, Docker Alpine 3.22 probes/smoke.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8/§17 and the M3f research/design `docs/research/2026-12-24-m3f-shared-writeback-mappings.md` (§4 architecture and §5 deviations).

## Global Constraints

- Clean-room Apache-2.0 only; no upstream code copied; `#![forbid(unsafe_code)]` everywhere except `dinoe-wasm` FFI.
- Deterministic plain serializable state; bounded allocations/reads; explicit errors; no panics on malformed snapshots/images/guest inputs; document every deviation in spec §18, README and SDK README.
- Version matrix: snapshot **v10** (rejects v9 and earlier), workspace/SDK **0.11.0**, WASM ABI **5**, `DINOEFS` **v3**, manifest **2**, syscalls **114** (`msync = 227`).
- Shared mapping write-back never extends a file; mapping pages past EOF stay zero-filled (documented deviation); detached last-link-unlinked backing keeps alias data coherent and snapshot-valid.
- Zero fmt/clippy warnings native + wasm32; full Rust/TS tests, release CLI/WASM/SDK smoke, real Alpine 3.22 shared-mmap smoke, independent review, commit/push and CI green.

## Review Focus

- `mmap` flag/type/permission ordering: `MAP_SHARED` writable on O_RDONLY must fail `EACCES`; `MAP_PRIVATE` writable on O_RDONLY must still succeed; anonymous offset `1` must fail `EINVAL`; shared anonymous ignores fd.
- Dirty write/alias propagation across fork and multiple mappings of the same file: child or mapping B must observe writes after the next instruction/syscall boundary, and file `read` must see mapping writes without `msync`.
- File length/EOF boundaries: mapping writes past EOF must not grow the file; `ftruncate` shrink/re-extend must zero pages; mapping past EOF must stay accessible zero-filled rather than panic/fault incorrectly.
- `msync` validation: unaligned address `EINVAL` even length 0; invalid/both sync+async flags `EINVAL`; VMA gap `ENOMEM`; private/read-only/prot-none/anonymous mapped ranges `0`; overflowing range safe `ENOMEM`.
- Snapshot/restore invariants: shared file/anon pages, `VmRegion.shared`, `next_anon_shared_id`, `fs_generation` and detached/linked inode backing must validate strictly and restore into deterministic multi-process coherence; malformed shared metadata must reject without panic.

---

### Task 1: `dinoe-mem` shared page metadata and validation

**Files:**
- Modify: `crates/dinoe-mem/src/lib.rs` (`Page`, `SharedBacking`, `SharedPage`, `GuestMemory`, `regions`, `validate`, map/write/unmap/clone/serde).
- Test: `crates/dinoe-mem/tests/memory_contract.rs`.

**Interfaces:**
- Produces:
  - `pub enum SharedBacking { File { inode: u64, detached: bool }, Anonymous { id: u64 } }` (`Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize`).
  - `pub struct SharedPage { pub backing: SharedBacking, pub offset: u64, pub dirty: bool }` (`Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize`).
  - `GuestMemory::map_shared(&mut self, addr: u64, len: usize, prot: Prot, backing: SharedBacking, offset: u64) -> Result<(), MemError>`
  - `GuestMemory::shared_page_at(&self, addr: u64) -> Option<SharedPage>`
  - `GuestMemory::shared_page_copy(&self, addr: u64) -> Option<Vec<u8>>`
  - `GuestMemory::shared_entries(&self) -> Vec<(u64, SharedPage)>`
  - `GuestMemory::dirty_shared_entries(&self) -> Vec<(u64, SharedPage)>`
  - `GuestMemory::refresh_shared_page(&mut self, addr: u64, data: &[u8], backing: SharedBacking) -> Result<(), MemError>`
  - `GuestMemory::shared_page_count(&self) -> usize`, `dirty_shared_page_count(&self) -> usize`, `has_shared_pages(&self) -> bool`, `has_dirty_shared_pages(&self) -> bool`
  - `GuestMemory::regions(&self) -> Vec<(u64, u64, Prot, bool)>` (shared flag included).
- `Page` gains `shared: Option<SharedPage>`; `GuestMemory` maintains `shared_count` and `dirty_shared_count` fields serialized in snapshot v10.
- `write` marks shared pages dirty; `unmap`/`map_shared`/`refresh_shared_page` maintain counts; bytes copy bypasses `prot` only for host refresh; `validate` rejects malformed shared offsets/backing ids/count mismatches.

- [x] **Step 1:** Add failing memory tests: `map_shared` metadata/dirty counts/regions split, alias refresh/clean propagation, `write` dirty flag, `unmap` count cleanup, invalid shared backing/offset/unaligned refresh/count corruption rejection via JSON and typed construction.
- [x] **Step 2:** Implement `SharedBacking`/`SharedPage`/`Page.shared`/counts/methods/`regions` shared flag/`validate`; update existing memory tests for 4-tuple regions.
- [x] **Step 3:** Run `cargo test -p dinoe-mem`; fmt/clippy.

### Task 2: ABI `msync` + mman constants

**Files:**
- Modify: `crates/dinoe-abi/src/sysno.rs` (`Msync = 227`, `from_u64`, `name`), `crates/dinoe-abi/src/mman.rs` (`MAP_SHARED_VALIDATE=0x03`, `MS_ASYNC=1`, `MS_INVALIDATE=2`, `MS_SYNC=4`; update comments).
- Test: `crates/dinoe-abi/tests/abi_contract.rs`.

**Interfaces:**
- Produces `Sysno::Msync`, `mman::{MAP_SHARED_VALIDATE, MS_ASYNC, MS_INVALIDATE, MS_SYNC}`.

- [x] **Step 1:** Add ABI pin assertions for `msync` syscall number/name and mman constants; expect failure.
- [x] **Step 2:** Implement constants/variant/decode/name; run `cargo test -p dinoe-abi`.

### Task 3: `MemFs` inode-id helpers

**Files:**
- Modify: `crates/dinoe-kernel/src/vfs.rs` (`inode_info`, `read_inode_at`, `write_inode_existing_at`).
- Test: `crates/dinoe-kernel/src/vfs.rs` unit tests.

**Interfaces:**
- Produces:
  - `pub fn inode_info(&self, id: InodeId) -> Option<NodeInfo>`
  - `pub fn read_inode_at(&self, id: InodeId, offset: u64, max: usize) -> Option<&[u8]>` (Some partial/empty for regular file past EOF; None missing/non-file).
  - `pub fn write_inode_existing_at(&mut self, id: InodeId, offset: u64, data: &[u8], now: Timestamp) -> Result<(), FsError>` (copies only within current file bytes, never extends, updates mtime/ctime when bytes written).

- [x] **Step 1:** Add failing VFS tests: inode lookup by id across rename/hardlink/removal, read partial/past EOF, write clamped within existing length and no growth/mtime behavior, missing/non-file errors.
- [x] **Step 2:** Implement helpers; run `cargo test -p dinoe-kernel --lib`; fmt/clippy.

### Task 4: Kernel shared mappings, `VmRegion.shared`, write-back helpers and `msync`

**Files:**
- Modify: `crates/dinoe-kernel/src/process.rs` (`VmRegion.shared`, `VmRegion.file_inode`, inode-aware merge/`is_valid`, constructors/tests), `crates/dinoe-kernel/src/lib.rs` (`Kernel.next_anon_shared_id`, `Kernel.fs_generation`, getters, dispatch `Msync`), `crates/dinoe-kernel/src/sys.rs` (`sys_mmap`, `sys_munmap`, `sys_mprotect` shared preservation, `sys_msync`, flush/read helpers, `fs_generation` bumps, permission/flag/offset validation), `crates/dinoe-kernel/src/procfs.rs` (`maps` `s`/`p`), kernel contract tests.
- Create: `crates/dinoe-kernel/tests/shared_mapping_contract.rs`.

**Interfaces:**
- `Kernel`:
  - fields `next_anon_shared_id: u64` (init 1), `fs_generation: u64` (init 0), getters `next_anon_shared_id()`, `fs_generation()`.
  - `pub fn shared_file_page_read(&self, inode: u64, offset: u64) -> Option<Vec<u8>>` (4096 bytes zero-padded; None detached/missing/non-file).
  - `pub fn shared_file_page_write(&mut self, inode: u64, offset: u64, data: &[u8], writer_tid: Option<u64>) -> bool` (clamped to existing length, metadata/privileged bits/generation; true attached, false detached).
  - `pub fn allocate_anon_shared_id(&mut self) -> Result<u64, Errno>`.
  - `VmRegion { start, end, prot, offset, name, shared: bool, file_inode: Option<u64> }`.
- `sys_mmap`: validates type `MAP_PRIVATE`/`MAP_SHARED`/`MAP_SHARED_VALIDATE`, flags, global page-aligned offset, permissions (read required for file device; shared `PROT_WRITE` requires writable file), prevalidates file offset+length/`EOVERFLOW` and reads initial bytes around a fixed-range flush before replacing memory, creates shared pages with file inode or anon/zero backing, maps `VmRegion.shared`/`file_inode`; merge requires matching inode.
- `sys_msync`: flag/alignment/length/VMA walker rules from research §2.4; flushes dirty file shared pages via helper; `MS_*` accepted per probes.
- File mutations (`write`, `writev` via `do_write`, `sendfile`, `ftruncate`, `open O_TRUNC`, `unlink`, `rename`) bump `fs_generation`; shared page flush/helper bumps when bytes written.
- `sys_munmap`/`MAP_FIXED` flush dirty shared pages in range before dropping memory; fixed replacements are all-or-nothing (failed `MAP_FIXED` preserves old mappings/regions).

- [x] **Step 1:** Write failing kernel tests for permissions/flags/offset, shared file initial data/writeback clamp, anon/zero backing, shared VM region/maps rendering, inode rename/hardlink/unlink detach behavior, generation bumps, `msync` flag/alignment/gap/private/overflow cases.
- [x] **Step 2:** Implement memory/kernel changes; update all `VmRegion` construction sites with `shared`/`file_inode`.
- [x] **Step 3:** Run kernel tests incl. new contract; update old test expecting `MAP_SHARED` EINVAL; fmt/clippy.

### Task 5: Core reconciliation, fork/exec/snapshot v10 and strict validation

**Files:**
- Modify: `crates/dinoe-core/src/lib.rs` (`SNAPSHOT_VERSION=10`, `Sandbox.shared_synced_generation`, reconcile helpers + run-loop boundaries, `vm_regions_from_memory` shared flag, `vm_regions_match_memory` shared flag, `validate_machine` shared metadata/backing rules, builder/restore initialization).
- Update version/snapshot assertions in all tests (`0.9`/`0.10` -> `0.11.0`, snapshot 9 -> 10).

**Interfaces:**
- `Sandbox::reconcile_shared(&mut self, writer_tid: Option<u64>, refresh_if_fs_changed: bool)`:
  - flushes dirty pages across all address spaces, propagates data/backing to all aliases keyed `(backing, offset)`, marks detached when inode vanished;
  - refreshes clean file pages when `refresh_if_fs_changed` and `kernel.fs_generation() != shared_synced_generation`, zero-filling past file length and marking missing inodes detached;
  - updates `shared_synced_generation`.
- Called after each CPU step, each syscall outcome/retry, signal/fault delivery, before any `run_steps` exit break.
- Snapshot validation checks regions/pages shared agreement, region `file_inode` bounds and page-backing match, file backing attached inode regular / detached absent with `inode < MemFs::next_inode`, canonical offsets, anon id `< next_anon_shared_id`, per-anonymous-id constant `offset - page_addr` layout across splits/forks, and shared flag/protection coverage.

- [x] **Step 1:** Add failing core unit tests: snapshot v10 roundtrip/rejection, VM shared flag coverage mismatch, malformed shared backing/detached/anon-id validation, reconciliation across two address spaces/detach semantics.
- [x] **Step 2:** Implement reconciliation and snapshot validation; integrate run loop; update snapshot version tests; run core tests; fmt/clippy.

### Task 6: Guest fixture, end-to-end tests, SDK parity and smoke

**Files:**
- Create: `guest/programs/shared.c`, rebuild `guest/fixtures/shared.elf` via `sh guest/build.sh`.
- Create: `crates/dinoe-core/tests/shared_mapping_contract.rs` (fixture default/check, fork shared/private/anon/zero/file coherence, msync errors, truncate/EOF, maps `s`, staged snapshot split restored run).
- Modify: `sdk/typescript/test/sdk.test.ts` (run `shared.elf` through real WASM engine, verify output/no unsupported syscalls).
- Modify: `crates/dinoe-cli/tests/cli.rs` or smoke commands for release shared fixture; docs updates (Task 7).

**Fixture modes:**
- default/check: exercises file shared initial/write/read without msync, msync sync/async/invalid, second alias, mprotect->RO file write visibility, fork shared file/anon/zero vs private isolation, truncate shrink/re-extend zero, write-past-EOF no extension, `/proc/self/maps` `rw-s` and `rw-p`, unmap/re-map, error matrix.
- `staged`: maps file shared + anon shared, writes before stage, forks with pipe coordination while parent busy-loops; prints `stage=start`/`stage=end`; after restore parent triggers child to write mapped pages, parent verifies file+anon visibility; deterministic output/step counts and snapshot v10 roundtrip.

- [x] **Step 1:** Write fixture, build it, run default smoke manually and fail core integration tests first.
- [x] **Step 2:** Pass tests across kernel/core/CLI; add SDK fixture test; run full workspace tests.
- [x] **Step 3:** Run Alpine 3.22 shared-mmap probe/smoke and record verification evidence.

### Task 7: Docs, versions, final gates, independent review, commit/push/CI

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `sdk/typescript/package.json`, READMEs, spec §18 + status/roadmap, research doc verification section, plan checkboxes.
- Update all pinned version/syscall/snapshot assertions and MCP/CLI/SDK version tests.

**Steps:**
- [x] Bump version 0.11.0; update all pinned assertions `0.11.0`, syscall count 114, snapshot v10, ABI 5 unchanged, docs feature matrix/deviations/verification.
- [x] Run fmt, native+wasm clippy `-D warnings`, `cargo test --workspace`, WASM release build (zero imports, ABI 5, record size), TS embed/typecheck/test, release CLI build `0.11.0`, shared fixture and Alpine smoke.
- [x] Dispatch independent review of whole diff; fix findings with regression tests; re-run gates.
- [ ] Final delivery (performed after committing the reviewed tree): commit `M3f: add shared write-back mappings`, push `main`, watch GitHub Actions CI green and report.

## Independent review fixes

- Added stable `VmRegion.file_inode`; shared/private file regions merge only when the
  backing inode matches, so a recreated path adjacent to a detached old VMA stays split
  and snapshot-valid (staged fixture regression + process unit test).
- Snapshot validation now enforces region-inode bounds, page-vs-region inode equality,
  detached inode `< MemFs::next_inode` (new getter), and per-anonymous-id global
  `offset - page_addr` layout across `mprotect` splits and forks (malformed unit cases).
- `MAP_FIXED` (`mmap`) now prevalidates/reads file offset+length (`EOVERFLOW`, probed in
  Alpine 3.22), inode kind and initial bytes after fixed-range flush before unmapping;
  failures preserve the old mapping/regions (shared+private kernel regression).
- Fixed CLI/MCP version and syscall/TS/doc/claim parity: exact `dinoe 0.11.0` CLI test,
  `shared.elf` CLI test, 114-syscall count assertion, complete SDK expected lines, WASM
  comment, README test breakdown/historical wording and fresh verification counts.
