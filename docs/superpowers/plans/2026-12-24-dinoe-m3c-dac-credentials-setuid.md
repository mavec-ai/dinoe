# M3c — DAC permissions, credentials and setuid/setgid Implementation Plan

> **For agentic workers:** follow task-by-task with tests-first where practical. Steps use
> checkbox (`- [x]`) syntax for tracking.

**Goal:** Enforce stored mode/uid/gid metadata as Linux DAC permissions, implement per-thread
Linux credentials and credential syscalls (`set*uid/gid`, `setfs*`, `getres*`, groups),
setuid/setgid execution with transactional `execve`, configurable initial identities across
core/CLI/SDK/MCP/store manifests, and host preload mode preservation.

**Architecture:** New `dinoe-kernel::credentials` module owns `Credentials`, access checks,
credential transition rules and exec credential computation; `Thread` stores per-task
credentials, snapshot bumps 6 -> 7, and kernel path resolution gains a directory-search
permission callback (`MemFs::resolve_path_with`) so all DAC checks are centralized. Core
builder/exec/snapshot exposes credentials and computes initial/exec auxv (`AT_UID/EUID/GID/
EGID/AT_SECURE`) and exec transitions; `dinoe-control` adds manifest format 2 and identity/
override APIs; CLI/MCP/TS control expose `uid/gid/groups`; WASM ABI bumps 3 -> 4 with additive
credential and preload-mode exports; host rootfs/`--file` preserve permission bits.

**Tech Stack:** Rust 1.96.1 workspace (serde/postcard/thiserror/clap), TypeScript/Bun over
zero-import `wasm32-unknown-unknown`, freestanding zig AArch64 guest fixture.

**Spec:** `docs/superpowers/specs/2026-12-23-dinoe-design.md` §8 and §15; research in
`docs/research/2026-12-24-m3c-dac-credentials-setuid.md`.

## Global Constraints

- Apache-2.0 clean-room; no upstream code copied; all crates except the `dinoe-wasm` FFI
  boundary stay `#![forbid(unsafe_code)]`.
- Deterministic plain serializable state; bounded allocations/groups (max 64 supplementary
  groups); explicit typed errors; no panics on malformed/untrusted input; documented
  deviations; no silent gaps.
- Simplified root-capabilities model: effective uid 0 has the listed DAC/set/chown/fsetid/
  kill privileges; non-root has none; no capget/capset/file caps/user namespaces/LSM/ACLs/
  xattrs/device nodes/`/proc`.
- Credentials are per-thread; host-side initial program launch (`run`/store `exec`/builder
  bytes) is trusted host preload (no guest exec bit/setuid check); guest `execve(2)` enforces
  all DAC/setuid rules. Host preloads preserve permission bits but not host uid/gid/times.
- Snapshot v7 (rejects v6 and earlier); manifest format 2 (reads format 1 defaults);
  `DINOEFS` v2 unchanged; WASM ABI 4 additive; version `0.8.0`; store layout unchanged.
- Zero fmt/clippy warnings native+wasm; all Rust/Bun tests pass; release CLI/WASM/SDK/MCP
  smoke and CI green; docs counts/sizes only after final rebuild.

## Review Focus

- Credential transition matrix: setuid/setgid privileges and unprivileged allowed targets;
  saved-ID update rules; fsuid/fsgid synchronization when euid/egid argument vs all `-1`;
  setfsuid/setfsgid silent failures/return old; getgroups size/EFAULT ordering; setgroups
  bounds/root-only; clone per-thread copy; snapshot validation.
- Permission enforcement matrix: owner/group/other/supplementary groups; root read/write vs
  execute-bit rule; path traversal for parent/symlink/`.`/`..`; open/create/trunc/mkdir/
  unlink/rename/link/symlink; sticky bit; chmod owner/setgid-clearing; chown owner/group/
  privilege/clearing bits; utimensat explicit vs current vs both-OMIT; access real vs
  AT_EACCESS vs AT_SYMLINK_NOFOLLOW/AT_EMPTY_PATH; chdir/fchdir; fd I/O and write/truncate
  bit clearing; protected hardlink; kill permission.
- Exec safety: execute permission on program/interpreter; script bits ignored, interpreter
  bits honored; setgid requires group-execute; saved IDs/fsuid/fsgid transition; AT_SECURE;
  failed exec rolls back credentials/state; initial builder auxv; snapshot restore rejects
  invalid credentials.
- Config/compat: manifest v2 exact canonical JSON and v1 backward decode; corrupt v2
  rejection Rust/TS parity; CLI/MCP flags/schema; WASM ABI 4 exports/error codes; TS builder/
  image/control parity; host rootfs/`--file` mode bits CLI↔SDK; existing tests adjusted for
  enforced DAC/root-required metadata; docs accurate deviations.

---

### Task 1: Credentials module, kernel state, credential syscalls and snapshot v7

**Files:**
- Create: `crates/dinoe-kernel/src/credentials.rs`
- Modify: `crates/dinoe-kernel/src/{lib.rs,process.rs,sys.rs,sys_process.rs}`
- Modify: `crates/dinoe-abi/src/sysno.rs` (`Getresuid=148`, `Getresgid=150`, docs)
- Modify: `crates/dinoe-core/src/lib.rs` (`Credentials` re-export, snapshot v7,
  `Kernel::new_with_credentials`, `on_exec_success_with_credentials`, validation)
- Test: `crates/dinoe-kernel/tests/kernel_contract.rs`, `crates/dinoe-core/tests/fsimage_contract.rs`

**Interfaces:**
- `Credentials { pub uid:u32, pub euid:u32, pub suid:u32, pub fsuid:u32, pub gid:u32,
  pub egid:u32, pub sgid:u32, pub fsgid:u32, pub groups:Vec<u32> }` with `Default`
  (1000/1000/empty), `new(uid,gid,groups)`, `is_valid()`, `is_secure()`,
  `effective_access()`, `real_access()`, `in_group_fs(gid)`, `set_uid/set_gid/setreuid/
  setregid/setresuid/setresgid/setfsuid/setfsgid`, `strip_privilege_bits(mode)`,
  `chmod_mode(requested, inode_gid)`, `exec_transition(&NodeInfo) -> Credentials`.
- `MAX_SUPPLEMENTARY_GROUPS = 64`; `AccessContext<'a>`; `may_access(&NodeInfo, &AccessContext,
  mask)` with `MAY_EXEC/MAY_WRITE/MAY_READ`.
- `Thread.credentials`, `Thread::new_with_credentials`, `Kernel::new_with_credentials`,
  `Kernel::thread_credentials`, `Kernel::active_credentials`.
- `Sysno::Getresuid`/`Getresgid`; credential handlers in kernel; clone copies credentials.

- [x] Step 1: Add failing kernel tests for set*/getres/fsuid/groups/getgroups/clone/snapshot
  validation and default identity.
- [x] Step 2: Implement `credentials.rs`, Thread/Kernel plumbing, syscalls, snapshot v7
  validation; update ABI constants.
- [x] Step 3: Run kernel/core tests, fmt, clippy.

### Task 2: VFS permission-aware resolution and filesystem DAC enforcement

**Files:**
- Modify: `crates/dinoe-kernel/src/vfs.rs` (`FsError::Access`, `resolve_path_with`,
  `node_info_by_id`; mode/owner helpers if needed)
- Modify: `crates/dinoe-kernel/src/sys.rs` (all path/file syscalls, helpers for access checks,
  parent modify/sticky, creation metadata, setgid inheritance, bit clearing, access/faccessat,
  chmod/chown/utimensat permission rules, fd write/truncate clearing, kill permission in
  `sys_signal.rs`)
- Modify: `crates/dinoe-kernel/src/sys_signal.rs` (kill/tkill/tgkill permission)
- Test: `crates/dinoe-kernel/tests/credential_contract.rs` (new DAC/permission suite) and
  existing contract tests updated for enforced DAC.

**Interfaces:**
- `MemFs::resolve_path_with(cwd, raw, follow, check_dir)` calling `check_dir(&NodeInfo)` for
  every searched directory (including root and current directory for `.`/`..`).
- `Kernel` helpers use `may_access` with effective access context for normal syscalls and
  real access context for default `faccessat`; `FsError::Access -> Errno::Acces`.

- [x] Step 1: Write failing tests covering permission bits/root rules/directory traversal/
  open-create-mkdir-unlink-rename-link-symlink/sticky/chmod/chown/utimensat/faccessat/chdir/
  write-truncate clearing/setgid dir inheritance/protected hardlink/kill permission.
- [x] Step 2: Implement permission-aware resolution and syscall checks; update existing tests
  whose assumptions changed (`faccessat` mode 7 on 0644, root-required metadata ops, preload
  executable modes).
- [x] Step 3: Run kernel contract tests, fmt, clippy.

### Task 3: Core builder credentials, exec transition/auxv, snapshot validation and preload modes

**Files:**
- Modify: `crates/dinoe-core/src/{lib.rs,fsimage.rs}` (builder `.credentials/.uid/.gid/
  .groups/.file_with_mode/.dir_with_mode`; load_image auxv credentials/AT_SECURE;
  exec transition/interpreter permissions/commit; snapshot validation; tests)
- Modify: `crates/dinoe-core/tests/{process_contract.rs,thread_event_contract.rs,
  fsimage_contract.rs,core_contract.rs}` and `crates/dinoe-control/src/hostfs.rs`
  (host rootfs/`--file` mode preservation + new extras mode helper)
- Create: `guest/programs/cred.c` + `guest/fixtures/cred.elf` (report/exec modes)

**Interfaces:**
- `SandboxBuilder::credentials(Credentials)`, `.uid(u32)`, `.gid(u32)`,
  `.groups(impl IntoIterator<Item=u32>)`, `.file_with_mode(path,data,mode)`,
  `.dir_with_mode(path,mode)`; validate mode <=07777 and groups <= max.
- Exec: kernel `sys_execve` checks program execute permission; core `prepare_exec_program`
  checks interpreter execute permission, computes `exec_transition` from final executed ELF
  info, passes credentials to `load_image` auxv (`AT_UID/EUID/GID/EGID/AT_SECURE`), commits
  only on successful load via `Kernel::on_exec_success_with_credentials`; script setuid bits
  ignored, interpreter bits honored.
- `HostTree` mode maps; `apply_image_extras_with_modes`/`build_image_with_modes`; host rootfs/
  `--file` preserve `mode & 07777` with deterministic owner/times; TS parity via Task 5.

- [x] Step 1: Write failing tests for builder creds/auxv/preload modes, guest exec
  permission/setuid/setgid/shebang interpreter/AT_SECURE/transactional rollback, snapshot
  credential validation, hostfs mode preservation.
- [x] Step 2: Implement builder/exec/snapshot/hostfs mode changes; add `cred.elf` fixture
  (`report` and `exec` modes) and update existing executable-preload tests to use executable
  modes; update meta tests to root identity where chown success is asserted.
- [x] Step 3: Run core/control/CLI tests, fmt, clippy.

### Task 4: Store manifest v2, identity APIs, CLI and MCP configuration

**Files:**
- Modify: `crates/dinoe-control/src/{lib.rs,store.rs}` (`SandboxIdentity`, `IdentityOverrides`,
  `create_with_identity`, `exec_with_identity`, manifest v2 parse/encode with v1 compat,
  `ControlError::InvalidIdentity`, fork identity copy)
- Modify: `crates/dinoe-cli/src/main.rs` (`--uid/--gid/--group` on run/create/exec, use
  build_image_with_modes/apply_image_extras_with_modes, exec identity overrides)
- Modify: `crates/dinoe-mcp/src/lib.rs` (create/exec schema + args + preflight validation)
- Test: `crates/dinoe-control/tests/control_contract.rs`, `crates/dinoe-cli/tests/{control.rs,
  cli.rs,oci.rs}`, `crates/dinoe-mcp/tests/mcp_contract.rs`

**Interfaces:**
- Manifest v2 bytes: `{"format":2,"name":"<name>","seed":"<u64>","uid":<u32>,"gid":<u32>,
  "groups":[<u32>,...]}`; parser accepts v1 exact keys with defaults and v2 exact keys/ranges/
  group bound; unknown fields/types reject.
- `SandboxIdentity { uid, gid, groups }` Default 1000/1000/empty, validate/to_credentials;
  `IdentityOverrides { uid:Option<u32>, gid:Option<u32>, groups:Option<Vec<u32>> }` apply.
- CLI defaults uid/gid 1000, groups empty; `exec` optional overrides; MCP optional fields;
  host preload modes preserved; `--json`/info shape unchanged.

- [x] Step 1: Write failing tests for manifest v2/v1, identity/override validation, store
  create/exec/fork with identities, CLI/MCP flags/schema, host `--file`/rootfs mode bits.
- [x] Step 2: Implement control/CLI/MCP changes; update existing tests for manifest v2
  canonical bytes and meta fixture root identity.
- [x] Step 3: Run control/CLI/MCP tests, fmt, clippy.

### Task 5: WASM ABI v4 and TypeScript SDK/control parity

**Files:**
- Modify: `crates/dinoe-wasm/src/lib.rs` (ABI 4; additive credential + preload mode exports;
  validate phases/args/errors)
- Modify: `sdk/typescript/src/index.ts` (`EXPECTED_ABI=4`, builder `.uid/.gid/.groups`,
  optional file/dir mode args, `SandboxRunOptions`, `FilesystemImage.addFile/addDir` mode
  args, error handling)
- Modify: `sdk/typescript/src/control.ts` (manifest v2 parse/write, create `uid/gid/groups`,
  exec overrides, host rootfs mode collection, builder calls)
- Test: `sdk/typescript/test/{sdk.test.ts,control.test.ts}`

**Exports:**
`dinoe_sandbox_set_uid`, `dinoe_sandbox_set_gid`, `dinoe_sandbox_add_group`,
`dinoe_sandbox_add_file_with_mode`, `dinoe_sandbox_add_dir_with_mode`,
`dinoe_fsimage_add_file_with_mode`, `dinoe_fsimage_add_dir_with_mode`.

- [x] Step 1: Add failing TS tests for credentials/defaults/overrides/groups/modes/exec
  setuid behavior via `cred.elf`, manifest v2 parity/corrupt cases, CLI↔SDK byte-identical
  rootfs/create with identities.
- [x] Step 2: Implement WASM exports + TS wrappers/control; update existing meta tests to
  root identity and manifest format 2; keep main entry Node-free and WASM zero-import.
- [x] Step 3: Build WASM release, embed, typecheck, Bun tests.

### Task 6: Docs, version 0.8.0, full gates, real smoke, independent review, commit/push

**Files:**
- Create: research/plan docs (this slice), `docs/superpowers/specs/...` §15 addendum
- Modify: `README.md`, `sdk/typescript/README.md`, `Cargo.toml`/`Cargo.lock`,
  `sdk/typescript/package.json`, MCP version tests, `guest/build.sh` if needed

- [x] Step 1: Bump version 0.8.0, snapshot v7, manifest format 2, WASM ABI 4; document
  delivered behavior, verified Linux facts, deviations/limits, syscall count (102).
- [x] Step 2: Run fmt, native+wasm clippy, workspace tests, WASM release size/imports, SDK
  embed/typecheck/Bun tests, release CLI/OCI/real Alpine smoke, `git diff --check`.
- [x] Step 3: Independent review of full diff; fix all findings and re-run gates.
- [x] Step 4: Commit/push; watch CI green.

---

## Verification Record

- `cargo fmt --all -- --check` clean.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy -p dinoe-wasm --target wasm32-unknown-unknown -- -D warnings` clean.
- `cargo test --workspace`: **237 tests pass** — 4 ABI, 10 memory, 12 ELF, 28 CPU
  interpreter, 72 kernel (11 credential/DAC contract + 25 syscall/VFS/inode-metadata + 18
  process/signal/pipe + 13 thread/futex/event/epoll + 5 unit), 57 core (7 credential/exec/
  snapshot contract + 18 M0/M1 + 7 filesystem-image + 6 process + 6 thread/event + 2
  structural-image + 11 unit), 20 CLI (11 run + 6 control/MCP/identity + 2 OCI + 1 unit),
  8 control-plane store tests (manifest v2/identity/overrides/v1 compat/host modes), 11 MCP
  (8 contract + 3 unit), 14 `dinoe-oci` (10 layer + 4 layout), and 1 WASM ABI v4 unit test
  (export error/phases/handle validation).
- WASM release: **1,019,751 bytes**, zero imports, ABI version 4.
- SDK: `bun run scripts/build.ts --skip-cargo` embed succeeded, `bun run typecheck` clean,
  `bun test`: **28 tests pass** (19 engine SDK including credentials/auxv/modes/setuid-
  shebang exec/PT_INTERP denial/rollback/OCI/layers/browser-safe entry, 9 control-plane
  including manifest v2 identities/overrides/v1 compat/corrupt numeric+duplicate fields,
  host rootfs mode parity, CLI↔SDK shared-store interop, OCI byte-identical parity and
  byte-identical CLI/SDK rootfs+identity creation).
- Release CLI: version `0.8.0`, 102 syscalls; `dinoe run guest/fixtures/hello.elf` →
  `hello from dinoe`; committed CLI/control/MCP/OCI tests pass; release CLI `run`/`exec`
  identity flags and host `--file`/rootfs mode preservation verified.
- Real-world smoke (not committed): Alpine 3.22 OCI local layout imported via release CLI
  with root (`--uid 0 --gid 0`) and default (`1000/1000`) identities. Root BusyBox read/wrote
  `/etc` and `/tmp`; default BusyBox `id` reported `uid=1000 gid=1000`, `/etc` write and
  `/etc/shadow` read failed with permission denied, `/tmp` write succeeded, `exec --uid 0
  --gid 0` override worked, and manifests contained canonical format-2 identity JSON.
- Independent review fixes (Linux 6.12 source + Alpine 3.22 re-probes): enforce
  `mode_strip_sgid` for file creation in setgid parents; match chown non-directory
  privilege-bit rules (directories preserve bits, `(-1,-1)` still clears, non-member
  mandatory SGID cleared); exact `setresuid`/`setresgid` no-op/fsync and
  `setreuid`/`setregid` saved-ID rules; retain exit credentials so zombies/leaderless
  groups keep correct `kill` permission; preserve existing directory metadata for CLI/SDK
  `--dir` extras and preserve rootfs root directory mode; require write permission on a
  directory moved across parents; sort/reject reserved supplementary groups, allow
  zero-group NULL `getgroups`, write `getresuid`/`getresgid` sequentially; support
  `O_RDONLY|O_TRUNC` on writable files; refresh stale ABI comments; add regression tests for
  every case (including CLI/SDK `--dir` collision parity and root-mode bytes).
- CI: fmt/clippy/tests/WASM/CLI/SDK gates run on pushed `main`.
