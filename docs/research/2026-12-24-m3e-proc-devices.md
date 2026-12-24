# M3e research: synthetic procfs and device nodes

**Date:** 2026-12-24
**Scope:** roadmap item `M3 — remaining capabilities` from
`docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 after M3d (`0.9.0`):
synthetic deterministic `/proc` plus safe in-guest device nodes, with VFS,
stat/getdents/readlink, DAC, snapshot, control/store and SDK/WASM parity.

No upstream source code was copied. Linux syscall numbers, structure layouts,
flags and observable rules below are ABI/behavior facts; the implementation is
clean-room Apache-2.0. All new engine crates keep `#![forbid(unsafe_code)]`.

## 1. Inputs reviewed

- Design spec §8 roadmap, §15–§16 state after M3c/M3d; README/SDK
  limitations and documented deviations at `0.9.0` (snapshot v8, WASM ABI 4,
  `DINOEFS` v2, manifest format 2, 112 syscalls).
- Current kernel/core surfaces: `vfs.rs` inode table and resolver,
  `sys.rs` path/fd/stat/mmap/ioctl/read/write/readlink/getdents handling,
  `process.rs` process/thread state, `lib.rs` syscall dispatch/lifecycle,
  `dinoe-core/src/lib.rs` builder/loader/scheduler/snapshot validation,
  `fsimage.rs` v2 encoding, `dinoe-control/src/hostfs.rs`, `dinoe-oci/src/layer.rs`,
  `dinoe-wasm`, CLI, MCP and TypeScript SDK.
- Local zig 0.17.1 headers (`asm-generic/unistd.h`, `stat.h`, `fcntl.h`,
  `sysmacros.h`, `mman.h`, `poll.h`) and man-pages semantics.
- Linux v6.12 behavior facts for procfs magic links, device `open`/`read`/
  `write`/`llseek`/`mmap`, `mknodat`, and `new_encode_dev`.
- **Real AArch64 behavior probes** (research-only, ignored under
  `target/m3e-probe/`): static musl C programs compiled with zig 0.17.1, run in
  Alpine 3.22 `linux/arm64` (kernel `6.8.0-117-generic` in the container),
  including root and cross-uid (`setuid(1000)`) visibility tests.

## 2. Verified Linux behavior

### 2.1 Device node ABI and metadata

- On AArch64 Linux, char device inode mode is `S_IFCHR | perms`
  (`0o020000 | 0666` = `0x21b6` for `/dev/null`); `st_rdev` uses the Linux
  userspace/new encoding:
  `(minor & 0xff) | ((major & 0xfff) << 8) | ((minor & ~0xff) << 12)`.
  Probes: `1:3 -> raw 259 (0x103)`, `1:5 -> 261`, `1:7 -> 263`,
  `1:8 -> 264`, `1:9 -> 265`, `5:0 -> 0x500`.
- Standard container `/dev` entries: dir `0755 root:root`; char `0666` nodes
  `null (1:3)`, `zero (1:5)`, `full (1:7)`, `random (1:8)`, `urandom (1:9)`,
  `tty (5:0)`; symlinks `fd -> /proc/self/fd`, `stdin/stdout/stderr ->
  /proc/self/fd/{0,1,2}`. `stat` size/blocks are 0, blksize 4096.
- `mknodat(dfd, path, mode, dev)` is asm-generic syscall **33**; Linux `dev_t`
  is decoded as 12-bit major / 20-bit minor. Char/block creation requires
  `CAP_MKNOD` (Dinoe maps this to effective uid 0); `S_IFREG` is a regular
  file; block/FIFO/socket node kinds are not modeled by Dinoe and will fail
  explicitly.

### 2.2 Device open/read/write/lseek/mmap/ioctl behavior (probed)

- Open flags: `O_TRUNC` is accepted and ignored for char devices; `O_APPEND`,
  `O_NONBLOCK`, `O_NOCTTY` accepted; `O_DIRECTORY` -> `ENOTDIR`;
  `O_CREAT|O_EXCL` on an existing device -> `EEXIST` (even for `/dev/tty`);
  wrong access direction read/write -> `EBADF`.
- `/dev/null`: `read` returns 0 **without touching or validating the buffer**;
  `write` returns `count` **without reading/validating the buffer**.
- `/dev/zero`: `read` fills zeros and validates the destination (`EFAULT` for
  bad pointer); `write` returns `count` without reading the buffer.
- `/dev/full`: `read` behaves like zero; `write` always returns `ENOSPC`
  (including `count == 0` and bad pointers).
- `/dev/random` and `/dev/urandom`: `read` fills bytes and validates the
  buffer; `write` validates the source buffer and succeeds (input is ignored for
  Dinoe's deterministic stream; Linux mixes entropy).
- All five devices: `lseek(fd, off, whence)` (SET/CUR/END) returns 0; Linux's
  `noop_llseek` ignores the offset. `ftruncate` -> `EINVAL`; `fsync` ->
  `EINVAL` (syscall not implemented in Dinoe); `ioctl(TCGETS)` -> `ENOTTY` on
  null/zero/full (random/urandom driver-specific `EINVAL`; Dinoe returns
  `ENOTTY` for all char devices as a documented simplification).
- `mmap(MAP_PRIVATE)`: `/dev/zero` succeeds as a zero-filled private mapping
  (read/read-write, any page-aligned offset ignored); `/dev/null`, `/dev/full`,
  `/dev/random`, `/dev/urandom` -> `ENODEV`. `MAP_SHARED` remains unsupported
  globally in Dinoe.
- `/dev/tty` with no controlling terminal: open -> `ENXIO`. Unknown char
  major/minor -> `ENXIO` when no modeled driver exists.
- `poll`: all probed devices and proc files report requested `POLLIN|POLLOUT`
  readiness (`revents=0x5`), including read-only `/proc/version`.

### 2.3 Procfs observed behavior

- `/proc` is a virtual mount (`proc` fs), not ordinary image content; Dinoe
  exposes it synthetically and shadows any preloaded `/proc` tree.
- Global entries probed: `uptime`, `version`, `stat`, `cpuinfo`, `meminfo`,
  `loadavg`, `filesystems`, `devices`, `misc`, `cmdline`, `mounts` symlink ->
  `self/mounts`, dirs `sys/kernel`, `self`, `thread-self`, and numeric PIDs.
  Regular proc files report `S_IFREG | 0444` (owner root for global files),
  size 0, blocks 0; `/proc/self/environ` is `0400`; `/proc/self/comm` is
  `0644`; symlinks are `S_IFLNK | 0777` with size 0 for magic links (fd links
  can report 64).
- Directory modes probed: `/proc` `0555`, `/proc/self/fd` `0500`,
  `/proc/self/fdinfo` `0555`, `/proc/self/task` `0555`. Per-process entries
  are owned by the target process (`root` in the root-container probe).
- `self` readlink returns the caller's decimal TGID (relative name);
  `thread-self` returns `<tgid>/task/<tid>`; `exe` -> canonical executable
  path; `cwd` -> cwd; `root` -> `/`; `/proc/self/fd/N` -> underlying path,
  `pipe:[inode]`, or `anon_inode:[...]`.
- Open/stat/read/lseek: proc files read dynamically; `lseek(SEEK_SET/CUR)`
  works, `SEEK_END` -> `EINVAL`; `ftruncate` -> `EINVAL`; `mmap` -> `EIO` for
  global seq files or `ENODEV` for pid files (Dinoe returns `ENODEV`/read-only
  consistently); `open(O_WRONLY)` on global files -> `EACCES`; some pid files
  accept open-write then fail `write(EINVAL)` (Dinoe makes all proc files
  read-only and rejects write opens with `EACCES`; documented deviation).
  Mutations (`unlink`, `chmod`, `mkdir`, create under `/proc`) fail; Linux
  returns `EACCES`/`EPERM`/`ENOENT`/`EXDEV` depending on operation. Dinoe uses
  explicit read-only errors (`EACCES`/`EXDEV` for cross-fs link/rename where
  useful) and never mutates hidden backing content.
- `/proc/<pid>/fd` getdents lists open descriptors as symlinks with numeric
  names; `/proc/self/fd/N` open of a regular file reopens the file with a new
  offset (probe: parent offset 2, reopened read started at byte 0). Opening a
  pipe's proc fd link succeeds and the new descriptor reaches the same pipe.
  Dinoe expands path-backed fd links to their canonical target path and clones
  non-path descriptors (stdio, pipes, eventfd, timerfd, epoll) with normal
  reference counting.
- Cross-uid visibility (root target, caller uid 1000): `status`, `stat`,
  `cmdline`, `comm`, `limits`, `mounts`, `task` are readable; `environ`,
  `maps`, `exe`, `cwd`, `fd` are denied `EACCES` (Linux `ptrace_may_access` /
  FSCREDS policy). `lstat` still reports metadata. Dinoe implements a
  simplified FSCREDS check (root or matching uid+gid among target
  real/effective/saved/fs ids) for `environ`, `maps`, `exe`, `cwd`, `root`,
  `fd`/`fdinfo` entries and their follow/readlink/open operations.
- `/proc/<pid>/stat` has 52 whitespace-separated fields with `comm` in
  parentheses, state, ppid/pgrp/session, cpu ticks (`USER_HZ=100`), starttime
  ticks, vsize bytes, rss pages, signal masks, exit code, etc.
  `/proc/<pid>/status` named fields (`Name`, `Umask`, `State`, `Tgid`, `Pid`,
  `PPid`, `Uid/Gid` 4 ids, `Groups`, `Threads`, signal masks, `Vm*`, caps).
  `/proc/<pid>/maps` lines: `start-end perms offset dev inode [path]`, with
  `perms` = `rwxp`/`---p` and special names `[heap]`, `[stack]`.
- `/proc/<pid>/cmdline` and `environ` are NUL-separated strings; zombies have
  empty cmdline/maps and an unreadable exe; comm/stat/status remain until the
  zombie is reaped.

## 3. Option comparison and decisions

### 3.1 Procfs architecture

| Option | Behavior | Cost/risk |
| --- | --- | --- |
| A. Materialize proc files in MemFs and refresh before syscalls | VFS code unchanged | Stale/snapshot-polluted state, wrong stat sizes, writes mutate fake files, process exits leak entries; rejected |
| B. Separate procfs provider in kernel + shared path resolver | Live deterministic synthesis, proc never persisted, DAC/stat/getdents/readlink unified | Medium kernel work: kernel-owned resolver, path syscalls branch on `/proc` |
| C. Trait-object filesystem layer | Generic mount table | Large refactor of MemFs/snapshots/serde, overkill for one synthetic mount; rejected |

**Chosen: B.** `dinoe-kernel::procfs` synthesizes entries from current kernel
state; a kernel path resolver replaces `MemFs::resolve_path_with` for syscall
paths and resolves symlinks across MemFs and procfs (so `/dev/fd ->
/proc/self/fd` and `/proc/self/exe -> /bin/busybox` work). `/proc` is always
mounted and shadows preloaded content; mutations under `/proc` are rejected
without touching MemFs. FdEntry gains read-only `ProcFile { path, offset }`
and `CharDevice(OpenDevice)`.

### 3.2 Device node representation

- **Chosen:** first-class `Node::CharDevice(DeviceId)` in MemFs with
  `DeviceId { major <= 0xfff, minor <= 0xfffff }`, `FileKind::CharDevice`,
  `NodeInfo.device: Option<DeviceId>`, stat `S_IFCHR` + Linux `st_rdev`,
  hard links/DAC/chmod/chown/utimens/rename/unlink/getdents parity.
- Behavior whitelist: `null 1:3`, `zero 1:5`, `full 1:7`, `random 1:8`,
  `urandom 1:9`, `tty 5:0` (open `ENXIO`). Unknown char ids are representable
  metadata and open fails `ENXIO`; no host device access is ever possible.
- Auto-seeded default `/dev` entries in new `FilesystemImage`s and in
  `SandboxBuilder` sandboxes without an image: `/dev` dir, the six standard
  char nodes, and `fd`/`stdin`/`stdout`/`stderr` symlinks. Explicit preloaded
  entries are never overwritten by defaults; `MemFs::new()` stays root+`/tmp`
  so low-level kernel tests and old v2 images keep their existing tree.
  Preloaded regular `/dev/null` remains an explicit override (documented).
- `mknodat` syscall (number 33) added: `S_IFCHR` root-only (effective uid 0),
  `S_IFREG` normal creation, other types rejected `EOPNOTSUPP`; mode/umask and
  setgid-parent rules reuse existing creation helpers. Total syscalls 113.
- `DINOEFS` bumps **v2 -> v3** adding a canonical char-device group list
  (metadata + major/minor + sorted paths); v1/v2 still decode with no char
  nodes. Snapshot v9 serializes char nodes naturally inside MemFs.

### 3.3 Process metadata and `/proc/self/maps`

- `Process` gains serialized, validated metadata: `exe_path: Option<String>`,
  `comm: String` (<=15 bytes, sanitized basename), `cmdline: Vec<u8>`,
  `environ: Vec<u8>` (each capped at 64 KiB, documented deviation),
  `start_time_ns: u64`, `vm_regions: Vec<VmRegion>`. Zombies clear
  exe/cmdline/environ/vm_regions but keep `comm`. Exec updates metadata
  atomically; fork copies it; failed exec leaves it unchanged.
- `Virt` region tracking lives in `Process`:
  `VmRegion { start, end, prot, offset, name }`; kernel `mmap`/`munmap`/
  `mprotect`/`brk` update it alongside `GuestMemory`; core supplies initial
  regions (coalesced from the loaded memory, stack labelled `[stack]`) and
  exec regions; snapshot restore validates that every live process's
  `vm_regions` covers exactly its task address-space pages with matching
  protections (no hidden desync).
- Initial builder executable metadata: resolved guest file path if
  `program_name` names an existing regular file in the guest rootfs, else
  `/memfd:dinoe` (prevents exposing host paths in `/proc/self/exe`). Exec uses
  the canonical executable path (interpreter path for shebang scripts) and
  the adjusted argv, matching Linux.
- `/proc/<pid>/maps` is rendered from `vm_regions` (accurate ranges/prots;
  file path label recorded by guest `mmap`, `[heap]`/`[stack]` labels; initial
  ELF segment paths are not individually labelled, documented). `/proc`
  content is bounded to 1 MiB per generated file.

### 3.4 Scope of synthetic proc entries

- Global: `/proc`, `/proc/self`, `/proc/thread-self`, `/proc/mounts` symlink,
  `/proc/{uptime,version,stat,cpuinfo,meminfo,loadavg,filesystems,devices,misc,cmdline}`,
  `/proc/sys/kernel/{ostype,osrelease,hostname,version,pid_max}`.
- Per process `/proc/<pid>` and per live thread `/proc/<pid>/task/<tid>`:
  `cmdline`, `comm`, `status`, `stat`, `statm`, `maps`, `environ`, `mounts`,
  `mountinfo`, `limits`, `cgroup`, plus magic links `exe`, `cwd`, `root`, and
  directories `fd`, `fdinfo`, `task`; `/proc/<pid>/fd/<n>` magic links and
  `/proc/<pid>/fdinfo/<n>` regular files. Numeric entries are deterministic
  ascending; unsupported Linux proc names return `ENOENT` (explicit gap).
- Content formats follow the verified Linux field names/order where practical;
  synthetic values derive only from deterministic kernel/core state (virtual
  monotonic clock, CPU instruction time, limits, credentials, vm_regions).
  `/proc` writes are rejected; `/proc/self/comm` is readable only (PR_SET_NAME
  remains unsupported; documented).

### 3.5 Container/rootfs/OCI image integration

- Host rootfs collector (`dinoe-control`) collects host char devices (Linux
  and macOS host `dev_t` decoding, bounds-checked) with modes and rejects
  block/FIFO/socket nodes. `HostTree`/`build_image_with_modes` create them.
- OCI tar layers accept `EntryType::Char` with 12/20-bit major/minor and size
  0, map them to char devices; block/FIFO/socket/other types remain rejected.
- CLI `run`/`create` accept `--device GUEST=MAJOR:MINOR[:MODE]` extras
  (mode octal, default 0666); extras apply in deterministic dirs/files/devices/
  symlinks order with rootfs/OCI. SDK/TS `SandboxBuilder` and
  `FilesystemImage` add `charDevice`/`addCharDevice`; TS rootfs walker mirrors
  Rust host collection (including devices) for byte-identical CLI↔SDK images.
- WASM ABI bumps **4 -> 5** with additive exports for sandbox/image char
  devices; module remains zero-import. Manifest format 2 and store layout are
  unchanged. Versions: workspace/SDK `0.10.0`.

## 4. Explicit deviations and bounds

- `/proc` is a single synthetic mount; no configurable mounts, namespaces,
  cgroups, sysfs, net, per-process ptrace/dumpable nuances, `/proc/<tid>` root
  entries, `smaps`/`numa_maps`/`mem`/`pagemap`/`kcore`, `PR_SET_NAME`, writable
  proc knobs, or `comm` writes. Unsupported names return `ENOENT`.
- `cmdline`/`environ` per process are truncated at 64 KiB; generated proc
  files at 1 MiB; `/proc/self/exe` for host-preloaded builder programs with
  no guest file is `/memfd:dinoe`.
- Proc write opens return `EACCES`; mutations under `/proc` return explicit
  errors (`EACCES`, or `EXDEV` for cross-filesystem link/rename); exact Linux
  per-file errno quirks are not reproduced.
- Device `ioctl` is `ENOTTY` for all char devices; `random`/`urandom` share
  Dinoe's deterministic SplitMix64 stream with `getrandom` (no entropy pool,
  blocking, or mixing of writes); `tty`/unknown devices open `ENXIO`; no block,
  FIFO, socket nodes; `mmap` on `/dev/zero` is private-only; no `splice`/
  `sendfile` device fast paths.
- `mknodat` supports char and regular nodes only; root privilege is effective
  uid 0 with Dinoe's simplified capabilities.
- `st_dev` remains synthetic `1` for all inodes; proc inodes use high-bit
  path-hash ids; proc dir sizes are 0 like Linux.
- `/dev` defaults are seeded in new images/builder sandboxes; `MemFs::new`
  stays minimal and old v2 images retain their original entries until explicit
  device nodes are added or the sandbox is rebuilt through new images.
- `DINOEFS` v3 rejects v3 corruption and encodes char groups canonically; v1/v2
  decode unchanged. Snapshot v9 rejects v8 and earlier. Existing 112 syscalls
  plus `mknodat` = **113**. WASM ABI 5.
