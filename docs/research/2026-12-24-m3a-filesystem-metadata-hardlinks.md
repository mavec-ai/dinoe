# M3 research: capability slices, with M3a filesystem metadata and hard links chosen

**Date:** 2026-12-24
**Scope:** design road map item 5 (`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8):
"Capabilities & images" — OCI image pull/flatten into overlay MemFs, network policy + sockets,
shared/write-back mappings and permission/ownership metadata, timers, `/proc` and device nodes.
This document compares the candidate slices against the current codebase and the official
specifications, chooses the first slice (M3a), and records the ABI/format facts used to design it.

No upstream source code was copied. OCI rules and Linux ABI semantics below are specification and
UAPI facts; implementation remains clean-room Apache-2.0.

## 1. Inputs reviewed

- `docs/superpowers/specs/2026-12-23-dinoe-design.md` §3–§8, §9–§12 (intent, anti-goals,
  architecture, roadmap, M2b2 control plane and store format).
- `README.md` current implementation and documented deviations (especially M2b2 store/image
  format, `MemFs`, `getdents64`/stat, `openat`/`mkdirat`, chmod/chown/utimensat stubs, snapshot
  version 5, M3 list).
- Current code: `crates/dinoe-kernel/src/vfs.rs` (`Node`, `MemFs`, `NodeInfo`, path resolution,
  limits), `crates/dinoe-kernel/src/sys.rs` (stat encoding, open/mkdir/symlink/unlink/rename,
  chmod/chown/utimensat/faccessat), `crates/dinoe-core/src/fsimage.rs` (`DINOEFS\0` v1 wire
  format), `crates/dinoe-core/src/lib.rs` (snapshot envelope/validation, builder, export),
  `crates/dinoe-control/src/hostfs.rs`, `sdk/typescript/src/{index,control}.ts`.
- **OCI Image Format Specification v1.1.1** (latest GitHub release verified via
  `https://api.github.com/repos/opencontainers/image-spec/releases/latest` → `v1.1.1`,
  2025-03-03) documents fetched 2026-12-24 from `raw.githubusercontent.com/opencontainers/
  image-spec/main/`: `spec.md`, `image-layout.md`, `descriptor.md`, `manifest.md`, `layer.md`,
  `config.md` (v1.1.1 release URLs checked for layout/manifest/descriptor).
- **Linux man-pages 6.20** pages fetched from man7.org on 2026-12-24: `open(2)`, `mkdir(2)`,
  `umask(2)`, `chmod(2)`, `chown(2)`, `linkat(2)`, `utimensat(2)`, `statx(2)`, `inode(7)`,
  `timerfd_create(2)`, `setitimer(2)`/`getitimer(2)`, `mknod(2)`, `socket(2)`, `mmap(2)`,
  `proc_pid(5)`.
- **Linux UAPI facts** from local zig 0.17.1 libc headers (same source used in M2b1):
  `any-linux-any/asm-generic/unistd.h`, `asm-generic/stat.h`, `linux/stat.h`, `linux/fcntl.h`,
  `linux/timerfd.h`, and musl `generic-musl/sys/stat.h`.

## 2. Candidate slices and comparison

M3 combines features with very different risk, dependencies and guest-visible value. Splitting
it into slices (each with its own tests, version/format bump if needed, and review) avoids
shipping a half-working bundle.

| Slice | What it unlocks | Key dependencies / risk | Verdict |
|---|---|---|---|
| **A. Filesystem metadata + hard links** | Real `stat`/`ls -l` values (mode/uid/gid/mtime/nlink/ino), `chmod`/`chown`/`utimensat`/`linkat`, inode identity, faithful layer metadata | Core `MemFs` inode-table rewrite, `DINOEFS` v2 (v1 decode compatible), snapshot v6, syscalls; well-bounded, no new dependencies | **M3a (chosen)** |
| B. OCI local import/flatten | Run real OCI images from a local layout (`index.json` → manifest → config → layers) | OCI layer spec **requires** mode/uid/gid/mtime, hardlink references and whiteouts; needs metadata/inodes first; tar/gzip/SHA-256 parsing; new dependencies; config `User` needs credentials | M3b after M3a |
| C. Deterministic timers | `timerfd_create/settime/gettime`, `setitimer`/`getitimer`, POSIX timers, `alarm`; event-loop timeouts and signals | New anon-object table, scheduler `advance_next_deadline` integration for timer expiries, signal delivery for real timers; snapshot v6; `timerfd` alone is smaller, POSIX/SIGEV_THREAD is broad | M3c after M3a |
| D. Synthetic `/proc` + device nodes | BusyBox `ps`/`free`/`uptime`, `/dev/null`/`zero`/`random`/`tty` semantics | New virtual node layer in VFS (or kernel dispatch), process-state rendering, device ops; `/proc` surface is open-ended | M3d |
| E. Shared / write-back mappings | `MAP_SHARED` anonymous/file mappings, `msync` | Current memory model is per-address-space CoW pages; file writeback hooks and shared page ownership are invasive across `dinoe-mem`/core | Defer to M3/M4 platform |
| F. Network policy + sockets | Guest sockets, host-mediated egress policy | Conflicts with the current no-import WASM module and deterministic snapshot model; requires a new host capability boundary/optional native path and policy design | Defer until capability boundary design |
| G. Hardening (fuzz, differential Linux tests, wall-clock cancellation) | Robustness and confidence | Independent of feature slices; can run in parallel | Parallel track, not a feature milestone |

Why M3a first:

1. **OCI layer extraction cannot be done faithfully without it.** OCI `layer.md` lists required
   file attributes for additions/modifications "where supported": mtime, uid, gid, mode, xattrs,
   symlink reference and hardlink reference; non-directory hardlinks share an inode and link
   count; changeset application must remove-and-recreate non-directories when types/attributes
   change. Extracting layers while ignoring metadata or copying hardlink targets would be a
   fake implementation and would force a second image-format rewrite later.
2. **Format churn is avoided.** `DINOEFS` and snapshot blobs are serialized `MemFs` state. Adding
   metadata and inode identity first produces one deliberate format bump (`DINOEFS` v2, snapshot
   v6); OCI import can then reuse the final format.
3. **It is self-contained and testable without external crates or network.** Kernel/Rust tests
   plus a new freestanding guest fixture exercise the real syscall ABI; the hotel/WASM/TS store
   path carries the new image bytes opaquely.
4. **It matches the roadmap wording.** §8 says "permission/ownership metadata"; storing,
   reporting, mutating and persisting that metadata is the prerequisite. DAC enforcement,
   credentials/capabilities and setuid/setgid semantics are a separate explicitly documented
   boundary (see §5) rather than a hidden shortcut.

## 3. Verified specification facts for M3a

### 3.1 OCI layer implications (why metadata and hardlinks are prerequisites)

From OCI Image Format Specification v1.1.1 `layer.md`:

- Layer media types: `application/vnd.oci.image.layer.v1.tar`, `...tar+gzip` are MUST-support;
  zstd is SHOULD; nondistributable variants are deprecated but consumers are expected to support
  preexisting images. Layer tarballs MUST NOT contain duplicate entries for the same path.
- File types include regular files, directories, sockets, symlinks, block/char devices, FIFOs
  "where supported".
- File attributes "where supported" MUST include mtime, uid/gid (names ignored on UID/GID
  platforms), mode, xattrs, symlink reference and hardlink reference.
- Hardlinks: all file types except directories; non-directory entries with link count > 1 share
  the same inode/device; tar typeflag `1` + `linkname`. Extraction of hardlinks referring to
  files outside the layer may fail.
- Applying a layer over an existing path: directories replace attributes; all other types are
  semantically remove (unlink) then recreate from the layer entry. This is why `FilesystemImage::
  add_file` replacing an existing path must detach any hardlink group rather than mutate the old
  inode in place.
- Whiteouts: `.wh.<basename>` removes a lower-layer path; `.wh..wh..opq` is an opaque whiteout
  hiding all lower children; `.wh.` with empty basename is invalid; whiteouts only affect lower
  layers and the marker itself is never visible. M3a does not implement OCI extraction; M3b
  records/uses these rules.
- `config.md`: `config.User`, `Env`, `Entrypoint`, `Cmd`, `WorkingDir`, `StopSignal`; `rootfs.
  diff_ids`; architecture/os REQUIRED; extra JSON fields must be ignored without error.
- `descriptor.md`: SHA-256 digest verification is a MUST (`sha256:[a-f0-9]{64}` lowercase hex);
  size/digest verification before consuming; embedded `data` is base64; unknown media types must
  not error when storing/copying. `image-layout.md`: `oci-layout` + `index.json` + optional
  `blobs/<alg>/<encoded>`; unknown files in layout ignored; missing blobs may be fulfilled
  externally.

M3a therefore implements the storage/inode prerequisites (metadata + hardlink sharing + nlink +
inode identity) and leaves tar/gzip/zip-like extraction, SHA-256, OCI config and registry pull to
M3b. xattrs, device nodes and sockets/FIFOs are not modeled in M3a; an M3b importer must reject
unsupported layer entries explicitly (never silently drop them).

### 3.2 Linux ABI metadata and hardlink facts

Source: man-pages 6.20 and local asm-generic UAPI headers; AArch64 uses the asm-generic table.

**Syscall numbers (asm-generic):**

| Syscall | Number |
|---|---:|
| `mknodat` | 33 (not in M3a) |
| `linkat` | 37 |
| `fchmod` / `fchmodat` | 52 / 53 |
| `fchownat` / `fchown` | 54 / 55 |
| `openat` | 56 |
| `utimensat` | 88 |
| `timerfd_create/settime/gettime` | 85 / 86 / 87 (not in M3a) |
| `statx` | 291 (not in M3a) |
| `fchmodat2` | 452 |
| `socket/bind/listen/accept/connect/sendto/recvfrom/setsockopt/getsockopt/shutdown/accept4` | 198–210, 242 (not in M3a) |

**Inode/stat facts (`asm-generic/stat.h`, `inode(7)`):**

- `st_mode` = file type (`S_IFMT=0170000`) | 12 mode bits (`07777`: rwxrwxrwx + setuid/setgid/
  sticky). Only the 12 mode bits are stored per inode; type comes from the node kind.
- `st_nlink` is the hard-link count; `st_uid`/`st_gid` owner/group (u32); `st_ino` inode number;
  timestamps have seconds + nanoseconds. Device number is a synthetic constant (dev 1) for the
  in-memory filesystem; block count is `ceil(size/512)`.
- New inodes take uid/gid from the creating process. M3a keeps the existing single guest identity
  (uid/gid 1000) for all image-created/default entries; `chown` can update stored ownership for
  metadata fidelity because DAC/capability enforcement is explicitly out of M3a scope (§5).

**`openat` / `mkdirat` creation modes (`open(2)`, `mkdir(2)`, `umask(2)`):**

- `openat` arg 4 is `mode` when `O_CREAT` creates a file/`O_TMPFILE` (not modeled); effective
  mode is `mode & ~umask` (`umask` masks only `0777`). When the path already exists the mode
  argument is ignored.
- `mkdirat` arg 3 is `mode`; effective dir mode is `mode & ~umask & 0777` on Linux; the sticky
  bit (`01000`) is also honored per `mkdir(2)` VERSIONS. M3a stores `mode & 01777 & ~umask`
  (sticky preserved, setuid/setgid stripped; `umask` applies to the low 0777 bits).
- Current Dinoe `openat` ignores the mode argument, `mkdirat` ignores mode, and umask is stored
  but unused; M3a fixes all three. Default image/rootfs preloads keep deterministic defaults
  (files 0644, dirs 0755, symlinks 0777, uid/gid 1000, fixed sandbox epoch mtime) because host
  umask/ownership vary by machine and Rust/TS rootfs collection must remain byte-identical.

**`chmod` / `fchmod` / `fchmodat` / `fchmodat2` (`chmod(2)`):**

- Mode bits are the low 12 bits (07777); type bits are not settable.
- `fchmod(fd, mode)` and `chmod(path, mode)` resolve symlinks (mode of target). `fchmodat` is a
  3-argument kernel syscall (`dfd, filename, mode`) — the flags register is ignored by the
  kernel; userspace `fchmodat(..., flags)` uses `fchmodat2` when flags are nonzero.
- `fchmodat2(452)` takes flags: `AT_SYMLINK_NOFOLLOW=0x100` (operate on link itself; Linux
  filesystems do not support changing symlink mode → `EOPNOTSUPP` when the target is a symlink),
  `AT_EMPTY_PATH=0x1000` (empty pathname operates on `dirfd`; `AT_FDCWD` operates on cwd).
  Other flags → `EINVAL`.
- Successful chmod updates `ctime` to the current time.
- M3a implements `fchmod`, legacy 3-arg `fchmodat` (flags ignored), and new `fchmodat2`; no
  owner/capability permission check yet (explicitly documented; DAC enforcement later).

**`chown` / `fchown` / `fchownat` (`chown(2)`):**

- `-1` (`(uid_t)-1` = `0xffffffff`) in owner/group means leave unchanged.
- `fchownat` flags: `AT_SYMLINK_NOFOLLOW` (operate on link itself) and `AT_EMPTY_PATH` (empty
  path operates on `dirfd`, including non-directory fds); other flags `EINVAL`.
- Path resolution follows a final symlink by default. A successful ownership call updates
  `ctime` even when both IDs are unchanged (`fchown(fd, -1, -1)`).
- M3a stores the requested u32 uid/gid (including `0xffffffff` as "unchanged" semantics) and
  always sets ctime to now on success; `fchownat` validates flags before reading the path.

**`utimensat` (`utimensat(2)`):**

- Args: `dirfd`, `pathname`, `times`, `flags`. `times` is a 2-element `struct timespec` array:
  `[0]` atime, `[1]` mtime. `times == NULL` sets both to current time. `tv_nsec == UTIME_NOW
  (0x3fffffff)` sets that stamp to now (ignoring `tv_sec`); `tv_nsec == UTIME_OMIT (0x3ffffffe)`
  leaves that stamp unchanged (ignoring `tv_sec`). Valid normal nsec is `0..=999_999_999`; other
  values → `EINVAL`.
- The syscall first copies/validates the two timespecs (`EFAULT`/`EINVAL`), then returns `0`
  immediately if both `tv_nsec == UTIME_OMIT` — before flags, path, or fd validation.
- `pathname == NULL` (with a file-descriptor `dirfd`) is the `futimens(fd, times)` kernel entry
  point: operate on the open file/directory. Linux rejects any nonzero flags in this case
  (including `AT_EMPTY_PATH`) with `EINVAL`; `AT_FDCWD` with NULL path is invalid.
- `flags` (non-NULL pathname): `AT_SYMLINK_NOFOLLOW` (operate on symlink itself),
  `AT_EMPTY_PATH` (empty pathname operates on `dirfd`; `AT_FDCWD` operates on cwd); other flags
  `EINVAL`.
- ctime is set to current time when timestamps are set; if both stamps are `UTIME_OMIT` nothing
  is modified (early return above). Setting explicit timestamps versus now has different
  privilege rules in Linux; M3a has no DAC enforcement and applies requested timestamps
  (documented).
- Atime automatic updates on reads are not modeled (equivalent to `noatime` mount semantics);
  stored atime is reported and settable.

**`linkat` / hard links (`linkat(2)`):**

- Args: `olddirfd`, `oldpath`, `newdirfd`, `newpath`, `flags`. `newpath` must not exist (`EEXIST`);
  directories cannot be linked (`EPERM`); missing parent/path → `ENOENT`, non-directory prefix →
  `ENOTDIR`, too many symlinks/loop → `ELOOP`, `oldpath`/`newpath` resolution as other `*at`.
  Linux resolves/checks the old path, then checks/creates the new path (`EEXIST`/`ENOENT`/
  `ENOTDIR`) before the directory-source `EPERM`; M3a follows that order.
- `oldpath` is **not** dereferenced by default; `AT_SYMLINK_FOLLOW=0x400` makes the source follow
  a final symlink. Thus a hard link can be created to a symlink inode itself (both names are the
  same symlink). `AT_EMPTY_PATH=0x1000` with empty `oldpath` links the file referred by
  `olddirfd` (directories still `EPERM`; `AT_FDCWD` with empty path refers to cwd → `EPERM`).
- Hard links share inode, data, metadata; `nlink` counts directory entries; unlinking one name
  only removes that directory entry while other links remain. `rename` where old and new are
  links to the same inode is a successful no-op (POSIX/Linux) unless `RENAME_NOREPLACE` is set,
  in which case the positive destination returns `EEXIST` (also for `renameat2(x, x,
  RENAME_NOREPLACE)`).
- `getdents64` `d_ino` and `stat.st_ino` must agree for all names of one inode.
- Protected-hardlinks permission policy (`fs.protected_hardlinks`) is a capability/ownership
  policy; M3a has no DAC enforcement and allows hard links like the existing permissive model
  (documented; future credentials milestone).

**Time/stamp representation:** store `(sec: i64, nsec: u32)` per timestamp; validate `nsec <
1_000_000_000` on decode and syscall input. The fixed sandbox realtime epoch is
`1_700_000_000_000_000_000 ns` (existing `REALTIME_EPOCH_NS`), so default metadata mtime is
`1_700_000_000 s` and existing stat tests keep their expected value.

## 4. Chosen M3a design decisions

### 4.1 Inode-table `MemFs`

Replace the recursive tree value enum with an inode table:

```
InodeId = u64 (root = 1, default /tmp = 2, next_inode starts at 3, monotonic)
Inode { meta: NodeMeta, node: Node }
Node { File(Vec<u8>), Dir(BTreeMap<String, InodeId>), Symlink(String) }
NodeMeta { mode: u32, uid: u32, gid: u32, atime: Timestamp, mtime: Timestamp, ctime: Timestamp }
MemFs { root: InodeId, inodes: BTreeMap<InodeId, Inode>, next_inode: InodeId }
```

- All non-directory hard links are multiple directory entries pointing at the same `InodeId`;
  directories remain singly linked (no directory hardlinks; rename checks ancestry).
- `nlink` is stored per inode and maintained on create/link/unlink/rename/remove-dir; directory
  nlink follows Linux (`2 + number of child directories`; root also `2 + child dirs`). Snapshot
  validation recomputes expected links vs stored links, rejects unreachable/cyclic/duplicate-
  parent directories, invalid names/paths, bad modes/nsecs and inconsistent `next_inode`.
- Existing path-based APIs (`add_file`, `read_at`, `write_at`, `set_len`, `list_dir`, etc.) stay
  available; time-aware `_at(now)` variants let syscalls update mtime/ctime deterministically.
  Direct API default timestamp is the fixed sandbox epoch (matches existing stat expectations).
- Inode numbers replace path-hash inode numbers in `stat` and `getdents64`; hard-linked names
  report the same `ino`; `.`/`..` report the directory/parent inode.
- Replacing a non-directory via `add_file` detaches the old inode (decrementing link count) and
  creates a fresh inode, matching OCI non-directory replacement semantics and preventing
  mutation of other hard links.
- File writes/truncation update `mtime`/`ctime`; metadata operations update `ctime`; directory
  create/unlink/rename/symlink/link update parent directory `mtime`/`ctime`.
- Stored `atime` is not auto-updated (noatime policy).

### 4.2 `DINOEFS\0` format v2 with v1 decode compatibility

Header remains magic `DINOEFS\0`, version u16, FNV-1a-64 payload checksum. Version `2` payload:

```
meta(48 bytes LE)                 # root directory metadata (root "/" is implicit)
u32 dir_count
  repeat: u32 path_len + path, meta(48 bytes LE)
u32 file_group_count
  repeat: meta(48 bytes), u32 path_count,
          path_count * (u32 path_len + path),
          u32 data_len + data
u32 symlink_group_count
  repeat: meta(48 bytes), u32 path_count,
          path_count * (u32 path_len + path),
          u32 target_len + target
```

`meta(48 bytes)`: `mode u32, uid u32, gid u32, atime_sec i64, atime_nsec u32, mtime_sec i64,
mtime_nsec u32, ctime_sec i64, ctime_nsec u32` (little-endian, no padding). Root metadata is
encoded so guest `chmod /`/`utimensat /` survives store exec and fork. Canonical encode:
paths canonical absolute <= PATH_MAX; directories sorted by path; file/symlink groups sorted by
their lexicographically smallest path, paths within each group sorted; `path_count >= 1`; data
and targets read once per inode group. Decode validates before allocation/acceptance: structural
entry cap counts dirs + every path in every group; group count bound; metadata mode `<= 07777`
and nsec `< 1e9`; duplicate paths across/all groups rejected; root not listed; empty symlink
target/target length > PATH_MAX rejected; parent/conflict errors become
`Error::FilesystemImage`. `encode` emits v2; `decode` accepts v1 (assigning default metadata and
one inode per entry) and v2. Decode applies exact metadata after constructing the tree so
parent mtime/ctime updates from adding children cannot overwrite layer attributes. UTF-8/strict
path validation, required parent directories and trailing-byte rejection are retained. This keeps
existing v1 store blobs readable while new stores/snapshots use v2.

### 4.3 Snapshot version 6

`MemFs` serde representation changes (inode table `BTreeMap<InodeId, Inode>` + metadata +
`next_inode`). Snapshot format bumps from 5 to 6; `Sandbox::restore` rejects older versions.
`validate_machine` additionally validates `kernel.fs()` invariants and configured filesystem
limits before accepting a snapshot (no cycles/unreachable inodes/invalid metadata/over-limit
entries or bytes), so a malformed snapshot cannot cause unbounded traversal/encoding.

### 4.4 Syscall surface in M3a

- Add `Sysno::Linkat = 37` and `Sysno::Fchmodat2 = 452`, plus `AT_SYMLINK_FOLLOW = 0x400`,
  `UTIME_NOW = 0x3fff_ffff`, `UTIME_OMIT = 0x3fff_fffe`.
- Implement `linkat` semantics above (including `AT_SYMLINK_FOLLOW`/`AT_EMPTY_PATH`, same-inode
  rename no-op, EEXIST/EPERM/ENOENT/ENOTDIR/EINVAL, hard links to regular files and symlinks).
- Implement metadata mutation in `fchmod`, `fchmodat` (legacy 3-arg; flags value ignored as the
  kernel does), `fchmodat2`, `fchown`, `fchownat`, `utimensat` (including NULL path/futimens,
  UTIME_NOW/OMIT, AT_EMPTY_PATH/NOFOLLOW). All return the documented errno for missing paths,
  invalid flags, invalid nsec, non-file fds, symlink-mode attempts (`EOPNOTSUPP` for
  `fchmodat2` + `AT_SYMLINK_NOFOLLOW` on a symlink).
- `openat` honors mode arg 4 masked by `umask` on creation; `mkdirat` honors mode arg 3 masked
  by `umask` (0777 bits; special bits masked per Linux; sticky honored) and records parent
  mtime/ctime. Symlink creation defaults mode 0777.
- `newfstatat`/`fstat` report real mode/uid/gid/nlink/ino/timestamps; `getdents64` reports real
  inode numbers for entries and dot/dotdot. `faccessat`/`faccessat2` keep existing existence
  validation (no DAC enforcement in M3a).
- No new guest syscall permission enforcement, no `mknodat`, no `statx`, no xattrs, no device
  nodes, no socket syscalls.

### 4.5 Public Rust APIs (`dinoe-kernel` + `dinoe-core`)

- `vfs::{Timestamp, NodeMeta, InodeId, MODE_MASK, DEFAULT_*}` with `NodeMeta::file_default/
  dir_default/symlink_default`, `with_times`/constructors, and `MemFs` metadata/hardlink methods
  (`add_file_with_meta`, `add_dir_with_meta`, `add_symlink_with_meta`, `add_hard_link`,
  `metadata`, `set_mode`, `set_owner`, `set_times`, `link`, `validate`).
- `FilesystemImage`: `add_file_with_meta`, `add_dir_with_meta`, `add_symlink_with_meta`,
  `add_hard_link`, `metadata`, plus existing default-metadata wrappers; `encode` v2, `decode`
  v1/v2. `NodeInfo` carries `ino`, `mode`, `uid`, `gid`, `nlink`, timestamps.
- Store layout/manifest and `fs.dinoefs` filename are unchanged; `manifest.format` stays `1`.
  WASM ABI stays `2` (opaque `FilesystemImage` bytes and existing builder/export symbols; no
  new SDK/WASM symbols). TypeScript `FilesystemImage` round-trips v2 bytes transparently and
  guest syscalls through the WASM engine exercise this slice; TS host rootfs preloads continue
  to use deterministic default metadata.

## 5. Explicit M3a non-goals and documented deviations

- **No DAC enforcement / capabilities / setuid/setgid**: metadata (mode/uid/gid) is stored,
  reported, mutated and persisted, but open/read/write/exec/access checks remain permissive and
  guest credentials stay fixed at uid/gid 1000 (`setuid` family remains no-op). `chmod`/`chown`
  do not enforce owner/privilege checks in M3a. This is deliberate: the roadmap item is
  metadata; credentials/permission enforcement needs a separate design (configurable identity,
  root/capability semantics, exec bits across host rootfs/builder/CLI/SDK/MCP) and is listed as
  the next prerequisite before trusting images that rely on DAC isolation. No code/API claims
  that modes are enforced.
- **Sticky-bit deletion rules, setgid directory inheritance, file capabilities/ACLs/xattrs**:
  bits may be stored in mode where applicable but not enforced/inherited; no xattr syscalls.
- **Host rootfs/`--file`/inline preload metadata**: defaults above; host permissions/ownership
  are not copied, keeping cross-host/cross-language deterministic images. OCI import (M3b) will
  carry layer tar metadata through the new `with_meta` APIs and TS ABI additions if needed.
- **Open file description semantics**: `dup`/`fork` still copy offsets and open fds still
  resolve by path (documented pre-existing deviations); hard links work through path lookup and
  inode sharing. Unlinking or renaming the path an open descriptor was opened through still
  makes later path-based fd I/O fail, even when another hard link to the inode remains; fixing
  open-file-description/inode references is deferred.
- **Atime** is stored/settable but not auto-updated on read (noatime semantics). `ctime` updates
  on metadata/data/dir changes (including ownership calls with unchanged IDs). `utimensat` with
  both `UTIME_OMIT` returns success before path/flags validation, per Linux.
- **Not in M3a:** `statx`, `mknodat`, device/FIFO/socket nodes, symlink mode changes, OCI/tar,
  timers, `/proc`, shared/write-back mmap, networking, xattrs, live snapshots/`.dinoesnap`.

## 6. Verification plan (detailed)

- **Kernel/VFS tests:** inode allocation/link counts, hardlink data/metadata sharing, unlink one
  link vs last link, rename same-inode/links/subtree/not-empty, directory nlink/root/tmp,
  getdents ino equality + dot/dotdot, stat fields after create/open/mkdir/symlink/chmod/chown/
  utimensat/write/truncate, umask + mode application on file/dir creation, linkat all flag/
  error/symlink cases, fchmod/fchmodat/fchmodat2/chown/utimensat NULL/futimens/UTIME flags/
  invalid nsec/AT_EMPTY_PATH/NOFOLLOW, snapshot validation rejects cyclic/unreachable/link-
  count/name/meta corruption.
- **Core/image tests:** v2 encode/decode roundtrip metadata + hardlink groups, deterministic
  ordering independent of insertion order, v1 decode compatibility with default metadata, v2
  malformed blobs (bad magic/version/checksum/trailing/truncation, duplicate paths across
  groups, bad metadata mode/nsec, empty target, conflict/structural cap), encode/decode limit
  caps, export after guest run preserves metadata/hardlinks, snapshot v6 roundtrip byte-identical
  + rejects v5.
- **Store/CLI/MCP/TS tests:** store create/exec/snap/fork/rm preserves metadata + hardlink
  groups; v1 image store file remains loadable; guest fixture executes metadata/hardlink syscalls
  via CLI and TS LocalSandboxStore on a shared store; MCP exec persists metadata; TS engine
  `FilesystemImage` opaque roundtrip; existing 179 Rust + 22 Bun gates remain green.
- **Guest fixture:** add `guest/programs/meta.c` compiled via `guest/build.sh` to
  `guest/fixtures/meta.elf` exercising stat/chmod/chown/utimensat/linkat/umask/mkdir/open
  metadata and hardlink read/write/link counts through raw AArch64 syscalls.
- **Full gates:** fmt, clippy native+wasm, `cargo test --workspace`, WASM release build/size/
  imports, SDK build/typecheck/Bun tests, release CLI/control/MCP smoke, cross-language
  interop, zero warnings; docs/version `0.6.0`, snapshot v6, image v2; independent review then
  commit/push/CI.
