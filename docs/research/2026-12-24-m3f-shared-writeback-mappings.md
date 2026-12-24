# M3f research: shared and write-back memory mappings

**Date:** 2026-12-24
**Scope:** roadmap item `M3 — remaining capabilities` from
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 after M3e (`0.10.0`):
`MAP_SHARED` file/anonymous/`/dev/zero` mappings, write-back coherence with
file syscalls, `msync`, fork/exec/snapshot semantics and validation.

No upstream source code was copied. Linux syscall numbers, flag values, errno
values and observable behavior below are ABI/behavior facts; the implementation
is clean-room Apache-2.0. Engine crates remain `#![forbid(unsafe_code)]`.

## 1. Inputs reviewed

- Design spec §8 roadmap, §17 M3e state; README/SDK limitations and deviations
  at `0.10.0` (snapshot v9, WASM ABI 5, `DINOEFS` v3, manifest format 2,
  113 syscalls).
- Current engine surfaces: `crates/dinoe-mem/src/lib.rs` (`GuestMemory`,
  per-page `Prot`/data, `regions`, snapshot `validate`),
  `crates/dinoe-kernel/src/sys.rs` (`sys_mmap`/`munmap`/`mprotect`, read/write
  file paths, `ftruncate`, `sendfile`), `vfs.rs` inode-table `MemFs` and
  mutation/time helpers, `process.rs` `VmRegion` tracking and validation,
  `procfs.rs` maps rendering, `crates/dinoe-core/src/lib.rs` run loop, fork,
  exec, snapshot v9 validation and restore, plus WASM/SDK/control/CLI/MCP
  surfaces.
- Local zig 0.17.1 Linux headers (`asm-generic/mman-common.h`,
  `asm-generic/unistd.h`, musl `sys/mman.h`) and man-page semantics.
- **Real AArch64 behavior probes** (research-only, ignored under
  `target/m3f-probe/`): static musl C programs compiled with zig 0.17.1 and run
  in Alpine 3.22 `linux/arm64` (kernel `6.8.0-117-generic` in the container).

## 2. Verified Linux behavior

### 2.1 `mmap` flag, argument and permission rules

Probe results (`basic`, `perm`, `extra`, `mmap_overflow`):

- `mmap` requires page-aligned `offset` even for `MAP_ANONYMOUS`: offset `1`
  returns `EINVAL`; length `0` returns `EINVAL`.
- `MAP_SHARED` file mapping:
  - `PROT_READ|PROT_WRITE` on an `O_RDONLY` fd returns `EACCES`.
  - `PROT_READ` on an `O_WRONLY` fd returns `EACCES` (mapping requires reading).
  - `PROT_NONE` on `O_WRONLY` also returns `EACCES`.
  - `PROT_READ|PROT_WRITE` on `O_RDWR` succeeds; `PROT_WRITE` alone succeeds;
    `PROT_EXEC` on `O_RDONLY` succeeds (W^X enforcement remains Dinoe-specific).
- `MAP_PRIVATE` file mapping:
  - `PROT_READ|PROT_WRITE` on `O_RDONLY` succeeds (private COW).
  - `PROT_WRITE` or `PROT_READ` on `O_WRONLY` returns `EACCES`.
- `MAP_SHARED|MAP_ANONYMOUS` ignores the fd argument (even a closed/bad fd is
  accepted), but still requires page-aligned offset.
- Non-anonymous `MAP_SHARED` with fd `-1`/closed returns `EBADF`.
- `MAP_SHARED|MAP_PRIVATE` is the Linux `MAP_SHARED_VALIDATE` value `0x03`:
  it behaves as shared for a regular file (writes are visible through `read`),
  but `MAP_SHARED_VALIDATE|MAP_ANONYMOUS` returns `EINVAL` in the probe.
- Shared mappings of character devices: `/dev/zero` succeeds and behaves as a
  zero-filled shared object shared across `fork`; `/dev/null`, `/dev/full`,
  `/dev/random`, `/dev/urandom` return `ENODEV`; `/dev/tty` cannot be opened
  without a controlling terminal in the probe.
- `MAP_FIXED` replaces existing mappings (existing Dinoe behavior retained).
- File mappings whose page-aligned `offset + length` overflows `u64` return `EOVERFLOW`
  (75) for both `MAP_SHARED` and `MAP_PRIVATE`; `MAP_FIXED` with such an offset fails with
  `EOVERFLOW` and leaves the old mapping/data untouched (`target/m3f-probe/mmap_overflow.c`
  run in Alpine 3.22).

### 2.2 Coherence and fork

Probe results (`basic`, `coherence`):

- A write through a `MAP_SHARED` file mapping is immediately visible to
  `read(2)` on another fd **without** `msync(2)`, and to a second shared mapping
  of the same file. A `write(2)`/`pwrite` updates all shared mappings.
- `fork` inherits shared file and `MAP_SHARED|MAP_ANONYMOUS` mappings by
  sharing updates in both directions. `MAP_PRIVATE` mappings remain isolated:
  child writes do not affect parent or the backing file.
- `/dev/zero` with `MAP_SHARED` is inherited and shared across `fork`.
- Changing a mapping to `PROT_READ` via `mprotect` hides writes at the PTE
  level but the mapping still observes file writes by other descriptors.
- `rename(2)` of the backing file does not break mapping coherence; writes via
  the mapping appear in the renamed file. Unlinking the last name keeps the
  existing mapping aliases coherent with each other; opening the old path
  returns `ENOENT`.
- `ftruncate` extension exposes zeros in mappings; `ftruncate` shrinking
  truncates the visible mapping data, and re-extending exposes zeros (not old
  data). `O_TRUNC`/`ftruncate(0)` resets file and mapping content.
- `madvise(MADV_DONTNEED)` on a clean/dirty shared mapping keeps file/content
  coherence in the probe (no observable stale data).

### 2.3 EOF and partial-page behavior

Probe results (`eof2`):

- On a file of size 10 mapped over one page: bytes `0..=9` are file data;
  reads/writes at `m[10]` (the zero tail inside the partial last page) do not
  fault, do **not** extend the file, and are discarded by a later truncate
  extension (the new bytes read back as zero). Reads/writes on the next page
  (`m[4096]`) raise `SIGBUS`.
- File size 5000 mapped over 3 pages: `m[5000..8191]` within the partial page
  tail does not fault; `m[8192]` (fully beyond EOF) raises `SIGBUS`. Extending
  to 8192 exposes new zero data; writing then persists via the mapping.
- Empty file mapped with `MAP_SHARED`: accesses raise `SIGBUS`.
- Dinoe already documents that mappings past EOF zero-fill instead of raising
  `SIGBUS` (M1/M2b2). M3f keeps that deterministic deviation for shared
  mappings, but preserves the verified file-size rule: **mapping writes never
  extend the file**, and bytes beyond current EOF are discarded/clamped on
  write-back. Refreshes after truncate/extension zero all bytes beyond the new
  file length.

### 2.4 `msync(2)` AArch64 ABI and errors

- AArch64 asm-generic `__NR_msync = 227`; Linux UAPI flags:
  `MS_ASYNC=1`, `MS_INVALIDATE=2`, `MS_SYNC=4`.
- Probes (`basic`, `msync2`, `msync3`, `extra`):
  - Unaligned address returns `EINVAL` even when `length == 0`; `addr == 0`
    is aligned, so `msync(0, 0, MS_SYNC)` returns `0`.
  - Nonzero `length` need not be page-aligned (`1`/`4097` return `0`); the
    range is rounded up to whole pages.
  - Invalid flag bits or both `MS_SYNC|MS_ASYNC` return `EINVAL`; flags `0`,
    `MS_ASYNC`, `MS_SYNC`, `MS_INVALIDATE`, `MS_SYNC|MS_INVALIDATE`,
    `MS_ASYNC|MS_INVALIDATE` return `0` for mapped ranges.
  - `msync` on a mapped `MAP_PRIVATE` range, `PROT_NONE` shared range,
    `MAP_SHARED|MAP_ANONYMOUS` range, or read-only shared range returns `0`.
  - Unmapped start returns `ENOMEM`; a hole in the middle of a mapped range
    returns `ENOMEM`; a range that starts mapped and extends past the last VMA
    (with no later VMA) returns `0` in the probe. The walker is VMA-based:
    start must be in a VMA; after crossing a VMA, a gap before a later VMA in
    the range is `ENOMEM`, while running off the final VMA into an unmapped
    suffix is accepted.
  - A huge overflowing length returned `0` in the probe due to Linux's wrap
    behavior; Dinoe intentionally rejects overflowing ranges with `ENOMEM`
    (safe explicit deviation).

### 2.5 `/proc/<pid>/maps`

- Shared VMAs render `s` in the fourth permissions character (`rw-s`, `r--s`)
  instead of `p` (`rw-p`) (`/proc/maps` probe via Alpine shell/common Linux
  behavior; existing Dinoe renders `p` only).

## 3. Option comparison

| Option | How it works | Pros | Cost/risks | Decision |
| --- | --- | --- | --- | --- |
| A. Shared `Rc<RefCell<Page>>` frames in `GuestMemory` | Shared mappings share mutable page objects between mappings and forked address spaces; custom clone/serde preserves identity | Immediate alias coherence without per-instruction sync; CPU path cheap | Interior mutability in the deterministic data model; non-trivial serde/clone identity; kernel needs cross-address-space page lookup at `mmap`; harder validation and plain-data guarantees | Rejected |
| B. Explicit shared page metadata + boundary reconciliation | `GuestMemory` pages keep plain data plus serializable `SharedPage { backing, offset, dirty }`; core flushes/propagates dirty pages after each CPU step/syscall/signal and refreshes clean file pages when the kernel FS generation changes; file backing keyed by inode id | Plain deterministic state; preserves existing deep-clone/serde model; no interior mutability/unsafe; works across fork, exec families and snapshot restore by key `(backing, offset)`; easy strict validation; bounded work only when shared mappings exist | Needs disciplined reconciliation at all memory-writing boundaries; per-instruction flush/propagation for dirty shared pages; no page-cache eviction (documented) | **Chosen** |
| C. Page-cache/fault-driven memory engine | Rework `GuestMemory`/CPU accesses around page in/out faults and a kernel-owned page cache with SIGBUS/eviction | Closest to Linux page cache; supports eviction/SIGBUS/madvise exactly | Large invasive CPU/memory/kernel/core redesign; far beyond M3f slice; changes hot interpreter interface and snapshot identity | Deferred (M4/hardening) |

## 4. Chosen architecture

### 4.1 `dinoe-mem`: serializable shared page metadata

- `SharedBacking`:
  - `File { inode: u64, detached: bool }`
  - `Anonymous { id: u64 }`
- `SharedPage { backing, offset, dirty }` stored on each shared mapping page.
  - `offset` is page-aligned object/file byte offset (mapping offset plus page
    index).
  - `dirty` marks writes that have not yet been propagated/write-back.
- `GuestMemory` keeps its existing plain `BTreeMap<u64, Page>` (`prot`,
  `data`, optional `shared`) plus maintained `shared_count` and
  `dirty_shared_count` counters for O(1) fast paths. `validate()` rejects
  malformed pages/shared metadata/count mismatches.
- Methods: `map_shared`, `shared_page_at`, `shared_page_copy`, `shared_entries`,
  `dirty_shared_entries`, `refresh_shared_page`, `shared_page_count`,
  `dirty_shared_count`. Writes through shared pages mark them dirty; host-side
  refreshes overwrite page data bypassing `prot` (permissions stay per-mapping)
  and clear/set dirty deterministically. `regions()` includes a shared flag;
  adjacent pages coalesce only when `(prot, shared presence)` match.
- Existing private mappings and `/dev/zero` private mapping behavior are
  unchanged.

### 4.2 `dinoe-kernel`: inode-backed file I/O and `msync`

- `MemFs` gains public inode-id helpers:
  `inode_info`, `read_inode_at` (bounded slice, `Some(empty)` past EOF),
  `write_inode_existing_at` (copies only within current file length;
  updates mtime/ctime; cannot extend/allocate) and `next_inode` (allocator
  bound used by detached-backing validation). Rename/hardlink keep the same
  inode id; unlink of the last link removes the inode.
- `Kernel` gains `next_anon_shared_id` (starting at 1, monotonic, snapshot v10)
  and `fs_generation` (monotonic counter bumped on content/size/namespace
  mutations relevant to mappings and on shared writeback; snapshot v10).
- `sys_mmap`:
  - Validates flags, `length`, page-aligned `offset` for all mappings, type
    `MAP_PRIVATE`/`MAP_SHARED`/`MAP_SHARED_VALIDATE` (`0x03`, file/zero only,
    anonymous rejected `EINVAL`), file/device access permissions (shared
    writable requires fd writable; all file mappings require readable), and
    existing page/VM-region budgets.
  - File mappings prevalidate `offset + length` (`EOVERFLOW` as probed) and
    inode kind before any flush, then read initial bytes after the fixed-range
    flush but before replacement; `MAP_FIXED` failures leave the old mapping
    and VM regions untouched.
  - File shared mapping backs pages by the file's inode id and page offset,
    initialized from current file bytes zero-padded past EOF. Anonymous shared
    and shared `/dev/zero` allocate a new anonymous backing id, zero-filled.
  - Shared VM regions carry `shared: true`; private VM regions `shared: false`.
- `VmRegion` gains `shared: bool` plus `file_inode: Option<u64>` (guest file
  mappings carry the stable inode id; anonymous/zero/heap/stack/loader regions
  carry `None`); offset splitting continues for file-backed labels; `is_valid`
  rejects shared `[heap]`/`[stack]` and non-path regions with `file_inode`;
  `merge_regions` requires matching `file_inode`, so contiguous same-inode
  shared/private file regions still merge while a recreated path never merges
  with an older detached VMA; `/proc/maps` prints `s` for shared VMAs and `p`
  for private VMAs.
- `sys_msync` (`Sysno::Msync = 227`, syscall count **114**):
  - Validates flags (`!0x7` or both `MS_SYNC|MS_ASYNC` -> `EINVAL`), address
    alignment before zero-length check (`EINVAL`), zero length -> `0`.
  - Checks the active process's VMA walker with the verified Linux gap rules
    (`ENOMEM` for unmapped start/gap before a later VMA; accepted mapped prefix
    ending past the last VMA), using checked range math (`ENOMEM` on overflow).
  - Flushes dirty file-backed shared pages in the range through the kernel
    write-back helper; anonymous pages are propagated by core reconciliation;
    private/read-only/prot-none ranges are accepted as no-ops.
- Shared page I/O helpers on `Kernel`:
  - `shared_file_page_read(inode, offset) -> Option<Vec<u8>>`: returns `4096`
    bytes zero-padded from the inode's current bytes, or `None` if the inode
    is missing/non-regular (detached).
  - `shared_file_page_write(inode, offset, data, writer_tid)`: clamps write to
    current file length (never extends), writes existing bytes via
    `MemFs::write_inode_existing_at`, updates mtime/ctime, clears
    setuid/setgid privilege bits using the writer task's credentials, bumps
    `fs_generation` when bytes change, returns `false` for detached/missing.
- Shared range flushing before `munmap`/`MAP_FIXED` replacement in kernel
  handlers; `sys_unlinkat`/`sys_renameat` and file content/size syscalls bump
  `fs_generation` so core refreshes/detaches aliases after the syscall.
- File write-back never extends a file. Partial tail pages past EOF retain the
  Dinoe zero-fill deviation; full pages past EOF are accessible zero-filled
  (instead of Linux `SIGBUS`), and bytes beyond EOF are discarded/clamped.
- Unlinked-last-link mappings become `detached: true` (inode id retained but
  absent from MemFs) while preserving alias data and snapshot support. Rename
  and hard links continue through the stable inode id.

### 4.3 `dinoe-core`: deterministic boundary reconciliation

- `Sandbox` tracks `shared_synced_generation`. Reconciliation runs:
  - After each retired CPU instruction (dirty pages only) before any syscall.
  - After every syscall outcome (dirty flush plus refresh if the kernel FS
    generation changed).
  - After signal/fault frame delivery and blocked-syscall retries that write
    guest memory.
  - Before returning from `run_steps`/`run`, guaranteeing clean shared state
    for `fork`, `snapshot`, `filesystem_image` and re-snapshot determinism.
- Dirty flush: collect dirty shared pages across all live address spaces;
  for file backings write clamped data via `Kernel::shared_file_page_write`
  (or mark detached when the inode vanished), then propagate the page bytes
  and updated backing/dirty state to **all** aliases with the same
  `(backing, offset)` across all address spaces. Anonymous backings propagate
  in memory only.
- Refresh: for each clean attached file backing key, read the current inode
  page through `Kernel::shared_file_page_read`; update all aliases (zeroing
  bytes beyond current EOF); missing inode marks aliases detached while
  preserving data. Anonymous/detached pages are not refreshed from file.
- `fs_generation` fast path avoids scanning shared pages on syscalls when no
  shared mappings exist or no file/namespace mutation occurred.
- Fork clones plain pages/metadata (`GuestMemory::clone`), so parent/child
  aliases reconcile by key after every boundary. Exec replaces memory (private
  private loader pages) after clean boundaries.

### 4.4 Snapshot v10 and validation

- Snapshot version **10**; v9 and earlier rejected. Workspace/SDK version
  **0.11.0**. WASM ABI stays **5** (no new exports required; guest `msync`
  works through the engine). `DINOEFS` stays v3; manifest format 2 unchanged.
- New serialized state: shared page metadata in `GuestMemory`, `VmRegion.shared`
  and `VmRegion.file_inode`, `Kernel.next_anon_shared_id` and
  `Kernel.fs_generation`.
- `validate_machine` additionally enforces:
  - VM-region/page protection coverage includes shared flags; region
    `file_inode` bounds (`0 < id < next_inode`) and path-label validity.
  - Every region's pages either all have shared metadata (`VmRegion.shared`) or
    none; shared file regions have attached/detached file backing with
    canonical sequential offsets and each page backing inode equal to the
    region's `file_inode`; shared anonymous regions have valid
    `Anonymous { id }` with `1 <= id < next_anon_shared_id` and contiguous
    offsets.
  - Attached file backing inode exists and is a regular file; detached file
    backing inode is absent from MemFs and satisfies `0 < inode < next_inode`
    so a future allocation cannot revive it; inode ids are non-zero.
  - Each anonymous backing id has a single constant `offset - page_addr`
    relation across all pages of all address spaces (tolerating `mprotect`
    splits and partial munmap gaps, while rejecting duplicate offsets,
    nonlinear reuse and moved fork aliases).
  - `next_anon_shared_id >= 1`; page/VM-region shared state cannot disagree.
- Staged shared fixture tests write shared file/anonymous/fork mappings before
  a snapshot split, restore, and continue with deterministic post-restore
  write-back/propagation.

## 5. Explicit deviations and bounds

- No page-cache eviction/swap or fault-driven page-in; private mappings retain
  eager copy semantics and shared mappings keep per-address-space page copies
  synchronized by reconciliation at instruction/syscall boundaries.
- Linux `SIGBUS` for accessing full pages past EOF is replaced by deterministic
  zero-filled mappings (existing documented deviation). Mapping writes never
  extend files; bytes past EOF are clamped/discarded on write-back and cleared
  by the next truncate/extension refresh. Partial last-page tails follow the
  zero-tail observation but are not persisted beyond EOF.
- Write-back is immediate after each dirty instruction/syscall boundary rather
  than deferred kernel writeback; `msync(MS_ASYNC)`/`msync(0)` are accepted and
  behave as immediate/synchronous enough for deterministic coherence.
  `msync` ranges check VMA gaps as probed; overflowing `addr+len` returns
  `ENOMEM` instead of Linux's wrap edge result.
- `madvise(2)` remains a no-op; no `MADV_DONTNEED` eviction. `MAP_SHARED_VALIDATE`
  is accepted as shared for file/`/dev/zero` (anonymous rejected `EINVAL`);
  unknown flags still `EINVAL` (no `MAP_SYNC`/other validate-only flags).
- No `memfd_create`, `shm_open`/POSIX shared memory or SysV SHM; anonymous
  shared mappings are available via `MAP_SHARED|MAP_ANONYMOUS` and
  `/dev/zero`, shared through `fork` only.
- File backing is inode-id based, so rename/hardlinks stay coherent; last-link
  unlink detaches existing mappings while preserving their data/aliases and
  snapshot validity. VMAs record the backing file inode and merge only when it
  matches, so recreated paths stay separate from older detached VMAs. File
  mapping `offset + length` overflow returns `EOVERFLOW` like probed Linux and
  `MAP_FIXED` error paths preserve the old mapping. Path-based descriptor
  deviations from M3c/M3e are unchanged.
- Mapping write-back clears setuid/setgid via the writer task's credentials and
  updates mtime/ctime; no writeback failure/signal is surfaced for a detached
  inode (write succeeds in mapping, file absent). `MAP_PRIVATE` file mappings
  remain eager copies and are unaffected by later file writes.

## 6. Verification delivered

- Kernel contract tests (`shared_mapping_contract`, 5 tests) cover shared
  file/anon/zero mappings, permission/flag/offset validation, `MAP_FIXED`
  offset-overflow preservation, msync flags/alignment/gaps/overflow, write-back
  clamping, truncate/rename/unlink detachment, VM region shared flag/offset
  and maps `s`/`p`; memory-contract tests (12 total) cover shared
  metadata/counters/validation; VFS inode-helper `next_inode`/I/O unit tests
  and kernel shared `VmRegion` inode-aware merge tests cover the lower layers.
- Core tests (`shared_mapping_contract`, 2 tests) exercise `shared.elf`:
  file/anon/zero mapping, read/write coherence, clear_child_tid shared write,
  msync rules, aliases, fork shared vs private, truncate/EOF/unlink/rename/
  O_TRUNC bounds, `/proc/maps`, and staged snapshot split with a
  recreated-path adjacent-inode `MAP_FIXED` VMA plus file+anon+detached+fork
  aliases; core M3f validation unit test rejects malformed detached/missing/
  anon backing, region-inode mismatch, future detached inode ids and
  anonymous layout corruption, plus VMA coverage.
- TypeScript/WASM test runs `shared.elf` through the real WASM module; no new
  WASM exports; ABI stays 5 (33 Bun tests total); CLI tests pin `dinoe 0.11.0`
  and run `shared.elf` default/staged; ABI contract pins 114 syscalls.
- Full gates: fmt clean; native+wasm clippy `-D warnings` clean; workspace
  **325 tests pass**; release WASM zero imports, **1,272,900 bytes**, ABI 5;
  TS typecheck/Bun **33 pass**; release CLI `0.11.0`, **114 syscalls**;
  `shared.elf` default/staged smoke and Alpine 3.22 OCI smoke (including
  `shared.elf` default/staged + BusyBox `/proc`/`/dev` checks); Alpine 3.22
  `mmap_overflow` probe verified `EOVERFLOW` and old-mapping preservation.
