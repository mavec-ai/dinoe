# Dinoe M3e — Synthetic procfs + Device Nodes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add deterministic synthetic `/proc` and safe first-class char device nodes across VFS/syscalls, snapshots, filesystem images, host/OCI import, CLI/MCP store and TypeScript/WASM SDK.

**Architecture:** Device nodes are MemFs inodes (`Node::CharDevice(DeviceId)`); `/proc` is a kernel-synthesized read-only mount resolved by a kernel path walker that spans MemFs and procfs. Per-process exec/cmdline/environ/comm/VM-region metadata is serialized in `Process` (snapshot v9), updated atomically on exec/fork/mmap/brk, and validated against core address spaces on restore. `DINOEFS` v3 encodes char-device groups (v1/v2 decode preserved), WASM ABI 5 adds additive exports, and version becomes `0.10.0`.

**Tech Stack:** Rust workspace (`dinoe-abi`, `dinoe-mem`, `dinoe-kernel`, `dinoe-core`, `dinoe-control`, `dinoe-oci`, `dinoe-wasm`, `dinoe-cli`, `dinoe-mcp`), freestanding AArch64 C fixture via zig, TypeScript/Bun SDK, Docker Alpine 3.22 probes/smoke.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` (§8 roadmap, §15–§16 current state) and `docs/research/2026-12-24-m3e-proc-devices.md` (verified ABI facts + deviations).

## Global Constraints

- Clean-room Apache-2.0 only; no GPL/upstream code copied; `#![forbid(unsafe_code)]` everywhere except `dinoe-wasm` FFI.
- Deterministic serializable state; bounded allocations/reads; explicit errors; no panics on malformed snapshots/images/proc paths; document every deviation in spec §17, README and SDK README.
- Preserve M3d semantics: snapshot v8 -> **v9**, WASM ABI 4 -> **5**, `DINOEFS` v2 -> **v3** (v1/v2 decode), manifest format 2 unchanged, syscalls 112 -> **113** (`mknodat`), version **0.10.0**.
- Zero fmt/clippy warnings native + wasm32; all Rust/Bun tests green; release CLI/WASM/SDK/MCP smoke + CI green; `/proc` must never mutate or expose hidden MemFs content; no host device/path access.

## Review Focus

- Preloaded `/proc` content must stay hidden/unreachable and never be mutated by create/unlink/rename/link/chmod/chown/utimens/truncate; preloaded `/proc` files must not show up through `/proc` getdents/stat.
- Path resolution through magic/relative symlinks (`/dev/fd`, `/proc/self/fd/N`, `/proc/self/exe`, `/proc/self/root/...`, cwd inside `/proc`) must enforce DAC and symlink depth, and never let `..` escape incorrectly or touch hidden `/proc` inodes.
- Snapshot validation must reject malformed process metadata/VM regions and mismatched address-space protections, while valid session/fork/exec/zombie states restore deterministically.
- Device semantics that differ by device (`null`/`zero`/`full`/`random`/`urandom`/`tty`/unknown), open flags ordering, bad-pointer handling, `mmap` only `/dev/zero`, fd access direction, and `O_CREAT|O_EXCL`/`O_DIRECTORY` ordering must match verified probes or be explicitly documented.
- Cross-uid proc inspection policy and per-process ownership must block `environ`/`maps`/`exe`/`cwd`/`root`/`fd*` while allowing `status`/`stat`/`cmdline`/`comm`, and must not leak process metadata across credentials.
- Import/format boundaries: malformed DINOEFS v3 char groups, huge/duplicate paths, OCI device major/minor overflow, host non-char special files, and `mknodat` unprivileged/other-type requests must fail atomically with no partial store/image state.

---

### Task 1: ABI constants + device inode model + DINOEFS v3

**Files:**
- Modify: `crates/dinoe-abi/src/errno.rs` (add `XDev=18`, `NoDev=19`), `crates/dinoe-abi/src/sysno.rs` (add `Mknodat = 33` mapping/name/pin), `crates/dinoe-abi/tests/*` if pinned.
- Modify: `crates/dinoe-kernel/src/vfs.rs` (DeviceId, Node::CharDevice, FileKind::CharDevice, NodeInfo.device, builder/getter methods, resolution/list/stat validation, `add_default_devices`).
- Modify: `crates/dinoe-core/src/fsimage.rs` (DINOEFS v3 encode/decode with char groups, v1/v2 decode, `FilesystemImage::{add_char_device,add_char_device_with_meta,add_char_device_with_mode}` and `new()` defaults).
- Tests: `crates/dinoe-kernel/src/vfs.rs` unit tests, `crates/dinoe-core/tests/fsimage_contract.rs`.

**Interfaces:**
- Produces: `pub struct DeviceId { pub major: u32, pub minor: u32 }` with `new`, `is_valid`, `decode_rdev(u32) -> DeviceId`, `encode_rdev() -> u64`, `behavior() -> Option<CharDeviceKind>`/whitelist helpers; `NodeMeta::char_default()`; `MemFs::add_char_device_with_meta`, `MemFs::create_char_device_at`, `MemFs::with_default_devices`; `NodeInfo.device: Option<DeviceId>`; `FileKind::CharDevice`.
- `FilesystemImage::add_char_device(path, major, minor)`, `add_char_device_with_meta(path, major, minor, meta)`, `add_char_device_with_mode(path, major, minor, mode)` (default meta `NodeMeta::char_default()`: mode 0666, uid/gid 1000, INITIAL).
- DINOEFS v3 payload appends after symlink groups: `u32 char_group_count`, each `48-byte meta + u32 major + u32 minor + u32 path_count + paths`; groups sorted by smallest path, paths sorted; decode rejects invalid major/minor/duplicates/missing parents/limits.
- `MemFs::add_default_devices(&mut self)`: adds missing `/dev` dir (0:0 0755), char nodes `null 1:3, zero 1:5, full 1:7, random 1:8, urandom 1:9, tty 5:0` (0:0 0666), symlinks `fd -> /proc/self/fd`, `stdin -> /proc/self/fd/0`, `stdout -> /proc/self/fd/1`, `stderr -> /proc/self/fd/2` (0:0 0777), never overwriting existing entries. `MemFs::with_default_devices()` = new + defaults.

- [x] Step 1: Add ABI errno/sysno tests and fail; implement constants + ABI pin updates.
- [x] Step 2: Write failing VFS tests: char inode stat device, hardlink/replace/unlink/DAC metadata, invalid major/minor rejected, default devices seeded with root:root metadata and preserved entries, `MemFs::new()` unchanged.
- [x] Step 3: Implement DeviceId/Node::CharDevice/FileKind changes across vfs.rs, fix all exhaustive matches, validate device ids.
- [x] Step 4: Add failing DINOEFS v3 tests: char encode/decode deterministic/hardlink group/meta, v2 decode compatibility, malformed char group cases, `FilesystemImage::new()` defaults. Implement v3 encoder/decoder + APIs.
- [x] Step 5: Run `cargo test -p dinoe-abi -p dinoe-kernel -p dinoe-core fsimage_contract`, update affected tests, fmt/clippy.

### Task 2: Process metadata, VmRegion tracking, kernel path resolver, procfs core

**Files:**
- Create: `crates/dinoe-kernel/src/procfs.rs` (synthetic entry lookup/stat/list/readlink/content).
- Create: `crates/dinoe-kernel/src/path.rs` or add resolver in `sys.rs`/`lib.rs` (kernel path walker across MemFs/procfs).
- Modify: `crates/dinoe-kernel/src/process.rs` (`Process` exec metadata, `VmRegion`, validation helpers, `Process::new` defaults, thread count helpers), `crates/dinoe-kernel/src/lib.rs` (new constructors/initial metadata API, FdEntry variants `CharDevice(OpenDevice)`, `ProcFile { path, offset }`, release/clone/validation hooks, `finalize_process_zombie` metadata clearing), `crates/dinoe-kernel/src/sys_process.rs` (clone copies metadata, exec reset/commit), `crates/dinoe-kernel/src/sys.rs` (path resolver integration + basic proc/device VFS branches), `crates/dinoe-kernel/src/sys_poll.rs`/`sys_event.rs`.
- Tests: kernel contract tests new `crates/dinoe-kernel/tests/proc_device_contract.rs` (or add to kernel_contract) covering resolver/stat/readdir/readlink/DAC.

**Interfaces:**
- Constants: `MAX_PROC_CMDLINE_BYTES = 64 * 1024`, `MAX_PROC_ENVIRON_BYTES = 64 * 1024`, `MAX_PROC_FILE_BYTES = 1024 * 1024`, `MAX_VM_REGIONS = 16384`, `DEFAULT_MEMFD_EXE = "/memfd:dinoe"`.
- `pub struct VmRegion { pub start: u64, pub end: u64, pub prot: Prot, pub offset: u64, pub name: String }` with `is_valid` (page aligned, `start < end`, end <= 1<<48, prot bits valid, name len <= PATH_MAX/no NUL/newline); `pub struct ProcessInit<'a> { pub exe_path: Option<String>, pub argv: &'a [Vec<u8>], pub envp: &'a [Vec<u8>], pub vm_regions: Vec<VmRegion> }`; `Kernel::new_with_initial(fs, stdin, heap_start, limits, seed, credentials, ProcessInit)`; `Kernel::set_process_exec_metadata(tgid, ExecMeta)`; `ExecMeta { exe_path, argv, envp, vm_regions }` passed to `on_exec_success_with_metadata(...)`, old `on_exec_success_with_credentials` delegates with default metadata.
- `Process` fields: `exe_path: Option<String>`, `comm: String`, `cmdline: Vec<u8>`, `environ: Vec<u8>`, `start_time_ns: u64`, `vm_regions: Vec<VmRegion>`; helpers `derive_comm` (basename, <=15 bytes, sanitize control chars), `join_nul_strings` truncating to cap; validation `validate_process_metadata`.
- Kernel path resolver signature: `resolve_at_with_context(dirfd, raw, follow_final, real_access) -> Result<String, Errno>` preserving MemFs semantics and resolving procfs symlinks/magic links (`/proc/self`, `/proc/thread-self`, `/proc/mounts`, `exe`, `cwd`, `root`, `fd/N` path-backed expand; non-path fd links preserved for open/fstat special handling). `is_proc_path` / `parse_proc_fd_link`.
- `procfs` methods on `Kernel`: `proc_lookup(path) -> Result<Option<ProcEntry>, Errno>`, `proc_read_link(path) -> Result<String, Errno>`, `proc_list_dir(path) -> Result<Option<Vec<(String, FileKind, u64)>>, Errno>`, `proc_read_file(path) -> Result<Vec<u8>, Errno>`; `ProcEntry { kind, permission_mode, uid, gid, ino, size }`; `proc_can_inspect(tgid) -> bool`; `path_node_info(path) -> Result<Option<NodeInfo>, Errno>` (proc vs fs regular).
- Syscalls path/stat/read/getdents/readlink/open/chdir/access/mutator routes must use `path_node_info` and reject proc mutation (`EACCES`, `XDev` for link/rename cross-fs).

- [x] Step 1: Write failing kernel tests for Process metadata validation/clone/exec clearing, kernel path resolution through `/proc` and `/dev/fd`, proc lookup modes/ownership/ino determinism, proc getdents/stat/readlink, cross-uid ptrace policy.
- [x] Step 2: Implement Process fields/VmRegion/FdEntry variants and kernel constructors/lifecycle; compile fixes across kernel/core.
- [x] Step 3: Implement kernel path walker and procfs skeleton entries (`/proc`, `/proc/self`, `/proc/thread-self`, `/proc/mounts`, global files, `/proc/<pid>`, `fd`, `fdinfo`, `task`), stat/readlink/list/content helpers.
- [x] Step 4: Integrate basic syscall operations (open/stat/fstat/getdents/readlink/chdir/faccessat + mutation rejections) and poll/epoll handling; write failing tests per behavior then pass.
- [x] Step 5: Run kernel tests and fmt/clippy.

### Task 3: Device I/O, proc file I/O, lseek/fcntl/mmap/sendfile/mknodat

**Files:**
- Modify: `crates/dinoe-kernel/src/sys.rs` (openat char/proc branches, do_read/do_write devices/proc, readv/writev, fstat, lseek, fcntl, ftruncate, ioctl, mmap, sendfile, mknodat, access/chmod/chown/utimens), `sys_poll.rs`, `sys_event.rs`, `lib.rs` dispatch.
- Tests: kernel contract tests for every device behavior/errno and mknodat/DAC.

**Interfaces:**
- `CharDeviceKind` dispatch from `DeviceId`: `Null`, `Zero`, `Full`, `Random`, `Urandom`, `Tty` (open ENXIO), unknown (open ENXIO).
- `mknodat` (Sysno 33): `S_IFCHR` requires `credentials.is_privileged()`, `S_IFREG` creates regular file, `S_IFBLK/S_IFIFO/S_IFSOCK` -> `NotSup`, unknown type -> `Inval`, dev arg > u32 -> `Inval`; mode/umask/setgid rules reuse `new_child_meta`; creates `Node::CharDevice(DeviceId::decode_rdev(dev))`; proc paths rejected `EACCES`; build limit max_files counted.
- Device behavior per research §2.2; proc file FdEntry offset/lseek (SET/CUR, END EINVAL), read dynamic content, write opens EACCES, ftruncate EINVAL, mmap ENODEV, F_GETFL/F_SETFL, bind `O_CREAT|O_EXCL`/`O_DIRECTORY` ordering; `/proc/self/fd/N` open clones non-path descriptors and path-backed resolves target (new offset 0).
- `mmap` on `/dev/zero` creates zero private mapping and registers `VmRegion`; `mmap`/`munmap`/`mprotect`/`brk` update active process `vm_regions`; reject W+X as before; page/region budget unchanged.

- [x] Step 1: Write failing kernel tests for all char devices, open flags, bad pointers, mmap `/dev/zero` vs others, lseek, ftruncate, poll, mknodat privileges/types, unknown device ENXIO, proc write/mutation/truncate errors, `/dev/fd` open/readlink.
- [x] Step 2: Implement device branches, FdEntry CharDevice/ProcFile I/O, fstat encoder rdev, F_GETFL/F_SETFL, lseek, mmap/region tracking, poll readiness, fd-open cloning.
- [x] Step 3: Add syscall 33 ABI/dispatch + MemFs creation and tests; update `sysno` pinned data.
- [x] Step 4: Run kernel tests; fix exhaustive matches/clippy.

### Task 4: Core integration — initial/exec metadata, VM regions, snapshot v9 validation

**Files:**
- Modify: `crates/dinoe-mem/src/lib.rs` (add `Prot::is_valid`/`bits`, `GuestMemory::regions()` coalesced page intervals or page accessor).
- Modify: `crates/dinoe-core/src/lib.rs` (builder defaults/initial ProcessInit, load_image region collection with `[stack]` label, exec metadata `PreparedProgram.exe_path`, `handle_execve`, snapshot version 9, validate_machine process/vm/device/fd checks, `SandboxBuilder::char_device/char_device_with_mode`, `files` device support, `FILESYSTEM_IMAGE` v9).
- Tests: `crates/dinoe-core/tests/proc_device_contract.rs`, update `core_contract.rs`, `credential_contract.rs`, `timer_contract.rs`, structural/fsimage tests for defaults/v9.

**Interfaces:**
- `SandboxBuilder` devices: `pub fn char_device(self, path, major, minor)`, `char_device_with_mode(self, path, major, minor, mode)`, validating `DeviceId`/mode; applied in dirs/files/devices/symlinks order with defaults seeding only when `filesystem_image` absent (`MemFs::with_default_devices()` base) or image has defaults.
- Core coalescing: `initial_vm_regions(memory, stack_range, heap? )`; `PreparedProgram` includes `exe_path` = canonical `req.path` for ELF or `interp_path` for shebang; builder initial exe = canonical guest path if `program_name` resolves to an existing regular file else `/memfd:dinoe`; initial `argv`/`envp` passed to `Kernel::new_with_initial`.
- Snapshot v9 validation: process metadata validity; live process `exe_path Some`, zombie `None` and empty cmdline/environ/vm_regions; `start_time_ns <= clock_ns`; `vm_regions` valid/non-overlapping/sorted and exactly match the process's address-space page protections (`GuestMemory::regions()`); FdEntry ProcFile path `/proc...` length-bound; CharDevice path bounds; `MemFs` char nodes validated.
- Snapshot restore rejects v8; fork/staged snapshot restore preserves metadata and `/proc` output; exec failed rollback metadata/RNG; shebang exec exe path/cmdline.

- [x] Step 1: Write failing core tests: builder default devices & char_device extras, `procdev.elf` output, `/proc/self/exe` & cmdline for builder/exec/shebang, snapshot v9 roundtrip + corrupt metadata/vm-region rejection + v8 rejection + staged split-run snapshot determinism.
- [x] Step 2: Add dinoe-mem helpers, core initial/exec metadata and region sync, builder device APIs.
- [x] Step 3: Bump snapshot v9 and implement validation; update existing tests for v9 and default image devices.
- [x] Step 4: Run core tests; fmt/clippy.

### Task 5: OCI layers, host rootfs, control extras, CLI/MCP

**Files:**
- Modify: `crates/dinoe-oci/src/layer.rs` (accept `EntryType::Char`, device major/minor parsing/validation, apply char node, whiteout/hardlink handling; keep block/fifo/socket rejection).
- Modify: `crates/dinoe-control/src/hostfs.rs` (`HostTree` devices + modes, host major/minor cfg decoding, build_image_with_modes devices, new extras-with-devices API preserving old signatures; reject non-char specials).
- Modify: `crates/dinoe-cli/src/main.rs` (`--device` for run/create, pass extras, version/count output).
- Modify: `crates/dinoe-mcp` only if version/help tests require; no new MCP device args beyond rootfs/OCI (document).
- Tests: `crates/dinoe-oci/tests/layer_contract.rs`, `crates/dinoe-control/tests/control_contract.rs`, `crates/dinoe-cli/tests/{cli.rs,control.rs,oci.rs}`, update pinned versions.

**Interfaces:**
- OCI: parse tar device major/minor (bounds 12/20-bit via `DeviceId`), size must be 0, reject root char device, existing replacement via remove/add; layer validation atomic; `EntryBody::CharDevice(DeviceId)`.
- HostTree: `pub devices: Vec<(String, u32, u32)>`, `pub device_modes: BTreeMap<String, u32>`; Linux dev_t and macOS dev_t decoding; tests for host modes on regular files still pass; TS mirror exact sort/order.
- `apply_image_extras_full(image, files, dirs, devices, symlinks, limits)` with mode variants; old `apply_image_extras_with_modes` wrapper passes empty devices; build dirs -> files -> devices -> symlinks.
- CLI device spec `GUEST=MAJOR:MINOR[:OCTAL_MODE]` (default 0666), validation error before any store write.

- [x] Step 1: Add failing OCI tests (char accept, major/minor bounds, invalid size/type, whiteouts/hardlinks, block/fifo/socket still reject) and implement.
- [x] Step 2: Add failing hostfs/control tests for device collection/application and extra devices; implement.
- [x] Step 3: Add CLI `--device` tests (run/create/extras order/errors/JSON), implement; update MCP version pins/docs.
- [x] Step 4: Run affected tests; fmt/clippy.

### Task 6: WASM ABI 5 + TypeScript SDK parity

**Files:**
- Modify: `crates/dinoe-wasm/src/lib.rs` (ABI 5, BuildSpec devices, exports `dinoe_sandbox_add_char_device[_with_mode]`, `dinoe_fsimage_add_char_device[_with_mode]`, build_from_spec; tests).
- Modify: `sdk/typescript/src/index.ts` (EXPECTED_ABI=5, `DinoeExports`, SandboxBuilder.charDevice, SandboxRunOptions.devices, FilesystemImage.addCharDevice, rootfs walker char devices and ordering, types/exports).
- Modify: `sdk/typescript/README.md`, `sdk/typescript/package.json` version `0.10.0`.
- Tests: `sdk/typescript/test/sdk.test.ts`, `control.test.ts` (device builder/image parity, CLI↔SDK byte-identical rootfs with device? builder API; OCI char layer; ABI).
- Modify `sdk/typescript/scripts/build.ts` only if embed/ABI references.

**Interfaces:**
- New exports (C ABI): `dinoe_sandbox_add_char_device(handle, path_ptr, path_len, major, minor) -> i32`, `dinoe_sandbox_add_char_device_with_mode(..., major, minor, mode) -> i32`, `dinoe_fsimage_add_char_device(handle, path_ptr, path_len, major, minor) -> i32`, `dinoe_fsimage_add_char_device_with_mode(..., mode) -> i32`.
- TS methods: `SandboxBuilder.charDevice(path, major, minor, mode?)`, `SandboxRunOptions.devices?: Array<{path,major,minor,mode?}> | Record<string, ...>`? Choose explicit `devices?: Array<{ path: string; major: number; minor: number; mode?: number }>` (simple, typed); `FilesystemImage.addCharDevice(path, major, minor, mode?)`; validate u32 major/minor bounds (major<=0xfff, minor<=0xfffff) and mode before FFI; rootfs walker uses `lstatSync(..., {bigint:true})`/`rdev`, platform-specific decoding matching Rust Rust hostfs for Linux/macOS; order dirs/files/devices/symlinks.

- [x] Step 1: Add failing WASM unit tests (ABI 5, new exports valid/invalid bounds/phase errors) and implement exports.
- [x] Step 2: Rebuild WASM and embed; add failing TS SDK tests for builder char devices, FilesystemImage addCharDevice roundtrip, rootfs/OCI parity; implement TS changes.
- [x] Step 3: Run Bun typecheck/tests; zero-import WASM check; fmt/clippy.

### Task 7: Guest fixture + real-world smoke + docs/version/format updates

**Files:**
- Create: `guest/programs/procdev.c` (freestanding raw-syscall fixture with modes: default comprehensive proc/dev checks; `staged` snapshot split; `exec-script` shebang/proc metadata; `exec` maybe), build `guest/fixtures/procdev.elf` via `sh guest/build.sh`.
- Modify/Add docs: `docs/superpowers/specs/2026-12-23-dinoe-design.md` §17 M3e addendum + roadmap/status updates, `README.md` features/limitations/verification/version/syscalls/snapshot v9/DINOEFS v3/ABI 5, `sdk/typescript/README.md`, maybe `docs/superpowers/plans/...` checkboxes.
- Tests: new fixture referenced in core/CLI/SDK tests; real Alpine smoke not committed.

**Interfaces:**
- Fixture prints deterministic lines `key=value` (or exact expected snippets) for: default `/dev` stat/list, device I/O semantics, `/proc` stat/readlink/getdents/content, `/proc/self/maps` ranges/prots change after mmap/mprotect/munmap, `/proc/self/fd` links and open via `/dev/fd/1`/regular file offset reset, mknodat root/unprivileged/unknown/tty, fork/exec/cmdline/exe metadata, DAC read/write denials, proc mutation denials. Provide `staged` mode with a deterministic busy loop/sleep split across snapshot restore (e.g., count iterations in registers/memory; output before/after snapshot; use `max_steps` boundary).
- Update all pinned version strings (`0.10.0`), CLI `--version`/MCP serverInfo, syscall count 113, snapshot v9, ABI 5, DINOEFS v3.

- [x] Step 1: Write fixture in stages alongside kernel/core implementation; rebuild fixture; add core/CLI/SDK tests and adjust expected defaults (`/dev` entries change image sizes/counts; DINOEFS v3; snapshot v9).
- [x] Step 2: Run full native workspace tests + fmt/clippy; fix all existing test assumptions.
- [x] Step 3: Update README/spec/SDK README with M3e delivered features, deviations, verification counts.
- [x] Step 4: Full gates: fmt/clippy native+wasm, workspace tests, release WASM build zero imports, SDK embed/typecheck/bun tests, release CLI version/fixture smoke, Alpine 3.22 OCI smoke (`ls -l /dev`, `/proc/version`, `uptime`, `ps`, `mount`, `cat /proc/self/{status,maps,cmdline,comm}`, `stat /dev/null`, redirections, `dd`, `ls -l /proc/self/fd`), verify no unexpected unsupported syscalls.
- [x] Step 5: Independent whole-diff review, fix findings with RED->GREEN regressions, re-run gates, commit and push, watch CI.

---

## Self-review notes

- Spec coverage: device inode/VFS/DAC/stat/getdents/hardlinks (T1/T2/T3), procfs synthesis/content/maps (T2/T3/T4), exec/cmdline/exe/comm (T2/T4/T7), snapshot v9 validation (T4), DINOEFS v3 (T1), host/OCI/CLI/control (T5), WASM/TS parity (T6), docs/version/tests/smoke/review (T7).
- Malformed input review: proc path traversal/`self`/`fd` links, oversized proc reads, invalid DeviceId bounds, malformed v3 image char groups, snapshot metadata/VM mismatch, OCI device bounds/type, host special files, mknodat types/privileges, bad-pointer device I/O.
- Type consistency: `DeviceId`, `VmRegion`, `ProcessInit`/`ExecMeta`, `ProcEntry`, `OpenDevice`, `apply_image_extras_full`, WASM export names and TS method names fixed above.
- Note: existing docs/tests were written for snapshot v8/DINOEFS v2/112 syscalls/root+`/tmp`; Task 4/7 explicitly update them.
