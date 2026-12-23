# M3a — inode filesystem metadata and hard links Implementation Plan

> **For agentic workers:** follow task-by-task, keep tests failing-then-passing where practical, and verify with the full gates at the end. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `MemFs` inode-based with real mode/uid/gid/atime/mtime/ctime metadata and hard links; expose and mutate it through the Linux ABI (`chmod`/`chown`/`utimensat`/`linkat`/stat/getdents/openat/mkdirat), persist it in a canonical `DINOEFS\0` v2 image (v1 decode compatible) and snapshot v6, and keep CLI/MCP/TS store parity.

**Architecture:** `dinoe-kernel::vfs` gains `InodeId`, `Timestamp`, `NodeMeta`, `Inode` and an inode table inside `MemFs`; path APIs stay, time-aware methods let syscalls update mtime/ctime; link counts are stored and validated. `dinoe-abi` adds syscall numbers/flags/errno-side constants. `dinoe-core::fsimage` encodes v2 with inode groups and decodes v1/v2; snapshot version bumps to 6 and validation covers the filesystem graph. Store layout/manifest and WASM ABI symbols stay unchanged.

**Tech Stack:** Rust 1.96.1 workspace, serde/postcard, `dinoe-abi`/`dinoe-kernel`/`dinoe-core`/`dinoe-control`/`dinoe-cli`/`dinoe-mcp`/`dinoe-wasm`, TypeScript/Bun, freestanding zig AArch64 guest fixture.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 and §13; research in `docs/research/2026-12-24-m3a-filesystem-metadata-hardlinks.md`.

## Global Constraints

- Apache-2.0 clean-room only; no GPL/Linux/upstream code copied; engine/control/MCP crates stay `#![forbid(unsafe_code)]`; only `dinoe-wasm` FFI may use unsafe.
- Deterministic plain serializable state; no host I/O from guests; bounded allocations and validation before mutation; explicit typed errors; no panics on malformed snaps/images/wires; no silent gaps.
- M3a does NOT add DAC permission enforcement/credentials/setuid semantics; this deviation is documented, never claimed as enforced.
- Image format v2 canonical/deterministic; v1 decodes with deterministic defaults; snapshot v6; version `0.6.0`; WASM ABI stays `2`; manifest format stays `1`; MCP tool schemas unchanged.
- Zero fmt/clippy warnings native+wasm; all Rust/Bun tests pass; release CLI/WASM/SDK smoke and CI green; docs verified counts/sizes only after final rebuild.

## Review Focus

- Inode/link correctness: hardlink shares inode/data/meta; unlink one vs last link; rename same-inode/links/subtree/empty-dir; directory nlink; replacement detaches hardlink; getdents/stat inode agreement; no panics/cycles/unreachable inode from malformed snapshot; validation catches corrupted link counts, bad names/modes/nsec, over-limit fs.
- Syscall ABI: linkat flags/default non-follow owner semantics; fchmod/fchmodat/fchmodat2 flags/errors/symlink EOPNOTSUPP; fchown/fchownat -1/AT_EMPTY_PATH/NOFOLLOW; utimensat NULL/null-path futimens/UTIME_NOW/OMIT/nsec validation/ctime; openat O_CREAT/mkdirat mode+umask; errors for missing paths/non-dirs.
- Wire format: v2 decode rejects bad magic/version/checksum/truncation/trailing/bad meta/nsec/mode/duplicate paths across groups/root/missing parents/empty or too-long target/structural cap/size; v1 decode compatibility; canonical encode independent of insertion order; hardlink groups encode data/target once; metadata round-trips exactly.
- Persistence/parity: store create/exec/snap/fork/rm preserves metadata/hardlink groups; v1 store image remains loadable; CLI/WASM/TS store interop with metadata fixture; no hostfs/mcp schema changes; WASM ABI unchanged, zero imports.
- Compat: existing M0–M2b2 behavior/tests remain green; snapshot v6 intentionally rejects v5; docs version/format/counts accurate; no stale v5/174/18 claims where current numbers belong.

---

### Task 1: ABI constants and syscall numbers

**Files:**
- Modify: `crates/dinoe-abi/src/lib.rs` (`AT_SYMLINK_FOLLOW`, `UTIME_NOW`, `UTIME_OMIT`)
- Modify: `crates/dinoe-abi/src/sysno.rs` (`Linkat = 37`, `Fchmodat2 = 452`, names, docs)
- Modify: `crates/dinoe-abi/tests/abi_contract.rs`

- [x] Step 1: Add failing ABI assertions for new numbers/constants.
- [x] Step 2: Implement constant/sysno additions and update stub comments for chmod/chown/utimensat.
- [x] Step 3: Run `cargo test -p dinoe-abi` + fmt.

### Task 2: Inode-based `MemFs` with metadata, hard links and validation

**Files:**
- Rewrite/refactor `crates/dinoe-kernel/src/vfs.rs`
- Modify `crates/dinoe-kernel/src/lib.rs` if needed
- Test: `crates/dinoe-kernel/tests/kernel_contract.rs` (MemFs unit tests + syscalls later)

**Interfaces:**
- `InodeId = u64`; `Timestamp { sec: i64, nsec: u32 }` with `from_unix_ns`, validation; `NodeMeta { mode, uid, gid, atime, mtime, ctime }` with `file_default`/`dir_default`/`symlink_default`/`new`/`with_times` (mode `07777`, nsec `< 1e9`).
- `Node { File(Vec<u8>), Dir(BTreeMap<String, InodeId>), Symlink(String) }`, `Inode { meta, node }`, `MemFs { root, inodes, next_inode }` (serde).
- `NodeInfo { kind, size, ino, mode, uid, gid, nlink, atime, mtime, ctime }`.
- Path APIs stay: `resolve_path`, `read_link`, `file_len`, `read_at`, `truncate`, `list_dir`, `entry_count`, `total_bytes`, `max_file_size`, `create_file`, `create_dir`, `create_symlink`, `rename`, `unlink_file`, `remove_dir`, `set_len`, `write_at`, `add_file`, `add_dir`, `add_symlink`, `node_info`, `kind`, `kind_direct`.
- New metadata/link APIs: `add_file_with_meta`, `add_dir_with_meta`, `add_symlink_with_meta`, `add_hard_link`, `metadata`, `set_mode`, `set_owner`, `set_times`, `link`, `list_dir_with_ino`, `validate`, time-aware `_at(now)` variants (create/open/mkdir/symlink/rename/unlink/remove/truncate/set_len/write/link) and semantic `PartialEq`.

- [x] Step 1: Write failing tests in `kernel_contract.rs` for inode identity/hardlink nlink+data+meta sharing, unlink one/last, rename same-inode no-op and link/dir moves, dir nlink/root/tmp, `memfs_validate` rejects cycles/unreachable/bad nlink/bad meta/bad names.
- [x] Step 2: Implement inode table, metadata, mutation/link/validation methods; keep limits/check-before-mutate semantics; update `entry_count`/`total_bytes`/`max_file_size` for hardlink groups.
- [x] Step 3: Run vfs/kernel tests, fmt, clippy.

### Task 3: Guest syscalls for metadata, hard links, modes/umask

**Files:**
- Modify `crates/dinoe-abi/src/{lib,sysno}.rs` constants/flags as needed
- Modify `crates/dinoe-kernel/src/sys.rs` (`encode_stat`, stat/fstat, getdents, openat/mkdirat, fchmod/fchmodat/fchmodat2, fchown/fchownat, utimensat, linkat, rename/unlink/remove/write/truncate now propagation, faccessat unchanged)
- Modify `crates/dinoe-kernel/src/sys_process.rs` only if path/kind touches
- Test: `crates/dinoe-kernel/tests/kernel_contract.rs`, `guest/programs/meta.c` + `guest/fixtures/meta.elf` + `guest/build.sh`

- [x] Step 1: Write failing kernel tests covering stat fields (mode/uid/gid/nlink/ino/times after create/write/truncate/chmod/chown/utimensat), getdents ino = stat ino for hardlinks/dot/dotdot, openat/mkdirat mode+umask, linkat flags/errors/symlink cases, fchmod/fchmodat/fchmodat2, fchown/fchownat, utimensat NULL/futimens/UTIME flags/nsec/flags, same-inode rename, snapshot fs-related movement unchanged.
- [x] Step 2: Implement syscall handlers with strict flag/pointer validation and now timestamp propagation; no DAC enforcement.
- [x] Step 3: Add freestanding `guest/programs/meta.c` fixture (raw syscalls; verifies metadata/hardlink/mode/umask behavior) and compile with `guest/build.sh`; add core/CLI integration test using fixture.
- [x] Step 4: Run kernel tests, fmt, clippy.

### Task 4: `FilesystemImage` v2 and core snapshot v6

**Files:**
- Modify `crates/dinoe-core/src/fsimage.rs` (v2 encode/v1+v2 decode, metadata/hardlink APIs, error mapping, semantic eq)
- Modify `crates/dinoe-core/src/lib.rs` (SNAPSHOT_VERSION=6, `validate_machine` calls `MemFs::validate` + fs limits, re-export `NodeMeta`/`Timestamp`, builder default unaffected)
- Test: `crates/dinoe-core/tests/fsimage_contract.rs`, `crates/dinoe-core/tests/core_contract.rs`, `crates/dinoe-core/src/lib.rs` unit snapshot tests

- [x] Step 1: Write failing fsimage tests for v2 metadata/hardlink roundtrip/determinism, v1 decode defaults, malformed v2 blobs (meta mode/nsec, cross-group duplicates, root, missing parent, empty/too-long target, group count/path count/entry cap/trailing/truncation), hardlink replacement detach, limits; core snapshot v6 roundtrip + v5 reject + invalid fs snapshot reject.
- [x] Step 2: Implement v2 wire codec (bounded reader, 48-byte root/dir/group meta, exact metadata applied after tree build), v1 compatibility, new FilesystemImage APIs; bump snapshot version and validation.
- [x] Step 3: Update/extend core tests; run core tests, fmt, clippy.

### Task 5: Store/CLI/MCP/TS integration, fixture and smoke

**Files:**
- Modify tests in `crates/dinoe-control/tests/control_contract.rs`, `crates/dinoe-cli/tests/control.rs`, `crates/dinoe-mcp/tests/mcp_contract.rs`, `sdk/typescript/test/sdk.test.ts`, `sdk/typescript/test/control.test.ts`
- Possibly no production changes needed in control/cli/mcp/wasm/TS except version bumps; verify.
- Add compile cleanup for existing tests: `kernel_contract` h.open should pass mode 0644 where needed; fsimage malformed version test; snapshot docs.

- [x] Step 1: Add store tests: v1 image decodes/loads; exec meta fixture persists chmod/link/utimensat; snap/fork preserve hardlink groups/meta; CLI control test runs meta fixture; MCP exec persists metadata; TS SDK/control interop runs meta fixture and checks v2 image opaque roundtrip via FilesystemImage.fromBytes/toBytes.
- [x] Step 2: Update any affected tests/fixtures/build scripts; run control/CLI/MCP tests.
- [x] Step 3: Build WASM release, embed SDK, run typecheck + Bun tests; verify existing TS tests pass with v2 format and ABI 2 unchanged; zero WASM imports.

### Task 6: Version/docs/research/plan/spec/README sync

**Files:**
- Modify `Cargo.toml`/`Cargo.lock`, `sdk/typescript/package.json` if version 0.6.0
- Modify `README.md`, `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§8 status/roadmap, §13 final verification), `docs/research/2026-12-24-m3a-filesystem-metadata-hardlinks.md`, this plan
- Regenerate/verify size/counts after final build.

- [x] Step 1: Bump version to 0.6.0 and docs status/format/snapshot v6/image v2/M3 split; document deviations precisely (no DAC enforcement, hostfs defaults, open-fd path behavior, noatime).
- [x] Step 2: Run fmt, clippy native+wasm, full Rust tests, WASM release size/imports, SDK build/typecheck/Bun tests, release CLI smoke (create/exec/snap/fork/ls/rm/mcp + meta fixture), cross-language interop, `git diff --check`.
- [x] Step 3: Independent review diff; fix findings; rerun affected/full gates; record final counts/sizes in README/spec/plan/research.
- [x] Step 4: Commit on `main`, push, watch CI green.

## Implementation notes (final)

- All tasks implemented on `main` as one M3a commit on top of M2b2 `33636a6`; version bumped
  to `0.6.0` in workspace crates and `@mavec/dinoe`. Snapshot version 6; `DINOEFS` v2 with
  v1 decode; WASM ABI remains 2; manifest/store layout unchanged.
- **Kernel/VFS:** inode-table `MemFs` (`InodeId`, `ROOT_INODE=1`, `Timestamp`, `NodeMeta`,
  `Inode { meta, node, links }`), semantic `PartialEq`, time-aware mutation APIs,
  hard-link/nlink maintenance, strict `MemFs::validate`, real inode/mode/nlink/uid/gid/
  timestamps in `stat`/`getdents64`; `linkat`+`fchmodat2`; mode/umask on `openat`/`mkdirat`;
  `fchmod`/`fchmodat`/`fchown`/`fchownat`/`utimensat` metadata semantics; no DAC enforcement
  (documented non-goal, fixed uid/gid 1000).
- **Image/core:** `DINOEFS` v2 payload = 48-byte root metadata, dirs with metadata, file/
  symlink inode groups (sorted paths, data/target once), canonical encode with `MemFs::
  validate`; decode validates metadata/groups/parents/caps and applies exact metadata after
  tree build; v1 decode defaults. `FilesystemImage` APIs `with_meta`/`add_hard_link`/
  `metadata`/`symlink_metadata`. Snapshot v6 + `validate_machine` filesystem invariants and
  limits.
- **Fixtures/tests:** new `guest/programs/meta.c`/`meta.elf` (raw-syscall metadata/hardlink
  exercise plus `verify` mode). Final counts: **192 Rust tests** (4 ABI, 10 memory, 12 ELF,
  28 CPU, kernel 57, core 47, CLI 17, control 7, MCP 10) and **23 Bun tests** (17 engine SDK
  + 6 `LocalSandboxStore`); wasm release **664,539 bytes** with zero imports; native+wasm
  clippy and fmt clean.
- **Documented deviations:** metadata stored/reported/persisted but no DAC/capability/setuid/
  sticky-deletion/setgid-inheritance/xattr/ACL enforcement; host rootfs/inline preloads use
  deterministic default metadata; no `statx`/`mknodat`/device nodes; atime not auto-updated
  (noatime); legacy `fchmodat` ignores flags; `fchmodat2` symlink mode EOPNOTSUPP; `linkat`
  doesn't enforce `AT_EMPTY_PATH` capabilities/protected_hardlinks; open fds remain path-based (unlink/rename of the opened path breaks later fd I/O even if another hard link remains);
  snapshot v6 rejects v5 and earlier; image v2 reads v1, encodes v2 only. Remaining M3 slices
  (OCI local import, timers, /proc/devices, DAC credentials, shared/write-back mmap, sockets)
  stay future work.
- **Verification:** fmt/clippy native+wasm, workspace tests, WASM release size/imports, SDK
  build/typecheck/Bun tests, release CLI/meta-fixture/MCP smoke, cross-language interop,
  independent review findings fixed (many-hardlink validation bound, RENAME_NOREPLACE
  EEXIST including same-inode/same-path, utimensat early both-UTIME_OMIT/times-first/*
  NULL-path flags EINVAL, linkat/fchownat error ordering, ctime on ownership no-op, builder
  sibling ctime preservation, docs/tests), commit/push and CI recorded before final report.
