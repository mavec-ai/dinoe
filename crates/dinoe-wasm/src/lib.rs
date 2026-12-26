//! WebAssembly C-ABI surface for the Dinoe engine.
//!
//! The module is deliberately free of `wasm-bindgen`: it exports a small,
//! versioned C ABI that any JavaScript runtime can call after
//! `WebAssembly.instantiate`. All handles are validated; every pointer/length
//! pair is treated as a byte region in this module's linear memory owned by the
//! trusted JS host. Guests never execute inside this module's address space
//! with native pointers: they only exist as interpreted AArch64 state and
//! checked guest-memory pages inside `dinoe-core`.
//!
//! # Safety contract for the JS host
//!
//! * Buffers passed to `*_set_*`/`*_add_*`/`*_copy` functions must be valid
//!   regions of this module's memory (normally from [`dinoe_alloc`]).
//! * A buffer allocated with `dinoe_alloc(len)` must be released exactly once
//!   with `dinoe_free(ptr, len)` using the same length.
//! * Handles returned by `dinoe_sandbox_new`/`dinoe_sandbox_fork` must be
//!   closed once. Using a closed handle returns an error code rather than
//!   touching freed state.
//!
//! The `unsafe` blocks in this file are limited to that FFI boundary; the whole
//! sandbox engine underneath forbids unsafe code.

#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use std::net::IpAddr;

use dinoe_artifact::{MAX_ARTIFACT_BYTES, encode, restore};
use dinoe_core::{
    Credentials, DeviceId, FaultKind, FilesystemImage, Limits, MAX_SUPPLEMENTARY_GROUPS,
    NetworkPolicy, RunStatus, Sandbox, SandboxBuilder,
};

/// C ABI version implemented by this module.
pub const DINOE_WASM_ABI_VERSION: u32 = 11;

const OK: i32 = 0;
const ERR_INVALID_HANDLE: i32 = -1;
const ERR_WRONG_PHASE: i32 = -2;
const ERR_INVALID_ARGUMENT: i32 = -3;
const ERR_NULL_POINTER: i32 = -4;
const ERR_NETWORK: i32 = -5;
const ERR_TTY: i32 = -6;
const ERR_SNAPSHOT: i32 = -7;

const STATUS_EXITED: i32 = 0;
const STATUS_STEP_LIMIT: i32 = 1;
const STATUS_FAULT: i32 = 2;
const STATUS_DEADLOCK: i32 = 3;
const STATUS_NETWORK_WAIT: i32 = 4;
const STATUS_PTY_WAIT: i32 = 5;

#[derive(Default, PartialEq)]
struct BuildSpec {
    program: Option<Vec<u8>>,
    program_name: Option<String>,
    args: Vec<String>,
    env: Vec<(String, String)>,
    stdin: Vec<u8>,
    files: Vec<(String, Vec<u8>, Option<u32>)>,
    dirs: Vec<(String, Option<u32>)>,
    devices: Vec<(String, u32, u32, Option<u32>)>,
    symlinks: Vec<(String, String)>,
    filesystem: Option<FilesystemImage>,
    credentials: Credentials,
    seed: Option<u64>,
    max_steps: Option<u32>,
    max_output_bytes: Option<usize>,
    network_policy: NetworkPolicy,
    tty: Option<(u16, u16)>,
}

enum Phase {
    Building(Box<BuildSpec>),
    Built(Box<Sandbox>),
    Image(Box<FilesystemImage>),
}

struct Slot {
    phase: Phase,
    error: Option<String>,
    last_steps: u64,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            phase: Phase::Building(Box::default()),
            error: None,
            last_steps: 0,
        }
    }
}

#[derive(Default)]
struct State {
    next_handle: u32,
    slots: BTreeMap<u32, Slot>,
}

impl State {
    fn insert(&mut self, slot: Slot) -> u32 {
        // Handles start at 1; 0 is reserved for "no handle".
        loop {
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.next_handle == 0 {
                continue;
            }
            if !self.slots.contains_key(&self.next_handle) {
                self.slots.insert(self.next_handle, slot);
                return self.next_handle;
            }
        }
    }

    fn get(&self, handle: u32) -> Option<&Slot> {
        self.slots.get(&handle)
    }

    fn get_mut(&mut self, handle: u32) -> Option<&mut Slot> {
        self.slots.get_mut(&handle)
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|cell| f(&mut cell.borrow_mut()))
}

/// Copy a JS-owned byte range out of linear memory.
///
/// # Safety
///
/// The caller must pass a pointer/length pair that is valid for reads in the
/// module's linear memory (as guaranteed by the JS host contract).
unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: u32) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(ERR_NULL_POINTER);
    }
    // SAFETY: guaranteed by the FFI contract documented at module level.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len as usize) })
}

fn sandbox_building_precheck(handle: u32) -> i32 {
    with_state(|state| match state.get(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match slot.phase {
            Phase::Building(_) => OK,
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

fn sandbox_built_precheck(handle: u32) -> i32 {
    with_state(|state| match state.get(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match slot.phase {
            Phase::Built(_) => OK,
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

fn sandbox_stdin_precheck(handle: u32) -> i32 {
    with_state(|state| match state.get(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match slot.phase {
            Phase::Building(_) | Phase::Built(_) => OK,
            Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

fn image_precheck(handle: u32) -> i32 {
    with_state(|state| match state.get(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match slot.phase {
            Phase::Image(_) => OK,
            Phase::Building(_) | Phase::Built(_) => ERR_WRONG_PHASE,
        },
    })
}

fn utf8_from_raw(ptr: *const u8, len: u32) -> Result<String, i32> {
    // SAFETY: the caller upholds the FFI pointer contract.
    let bytes = unsafe { bytes_from_raw(ptr, len) }?;
    String::from_utf8(bytes.to_vec()).map_err(|_| ERR_INVALID_ARGUMENT)
}

/// Allocate `len` zeroed bytes in the module's linear memory and return a
/// pointer. Release with `dinoe_free(ptr, len)`.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_alloc(len: u32) -> *mut u8 {
    let mut buffer = vec![0u8; len as usize];
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr
}

/// Free a buffer previously returned by `dinoe_alloc` with the same length.
///
/// # Safety
///
/// `ptr` must come from `dinoe_alloc(len)` and must not have been freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_free(ptr: *mut u8, len: u32) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller guarantees ptr came from vec![0u8; len].into_raw parts.
    drop(unsafe { Vec::from_raw_parts(ptr, len as usize, len as usize) });
}

/// ABI version of this module (currently 11).
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_abi_version() -> u32 {
    DINOE_WASM_ABI_VERSION
}

/// Create a new sandbox builder handle. Returns 0 only if handles are exhausted.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_new() -> u32 {
    with_state(|state| state.insert(Slot::default()))
}

/// Close a sandbox, builder, or filesystem-image handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_close(handle: u32) -> i32 {
    with_state(|state| {
        if state.slots.remove(&handle).is_some() {
            OK
        } else {
            ERR_INVALID_HANDLE
        }
    })
}

/// Set the guest ELF program bytes. Only valid before `dinoe_sandbox_build`.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_set_program(handle: u32, ptr: *const u8, len: u32) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let bytes = match unsafe { bytes_from_raw(ptr, len) } {
        Ok(bytes) => bytes.to_vec(),
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.program = Some(bytes);
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Append one guest argument (after argv[0]).
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_arg(handle: u32, ptr: *const u8, len: u32) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let arg = match unsafe { bytes_from_raw(ptr, len) }.and_then(|b| {
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|_| ERR_INVALID_ARGUMENT)
    }) {
        Ok(arg) => arg,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.args.push(arg);
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Replace guest stdin. Works both while building and on a built/forked sandbox.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_set_stdin(handle: u32, ptr: *const u8, len: u32) -> i32 {
    let precheck = sandbox_stdin_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let bytes = match unsafe { bytes_from_raw(ptr, len) } {
        Ok(bytes) => bytes.to_vec(),
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.stdin = bytes;
                slot.error = None;
                OK
            }
            Phase::Built(sandbox) => {
                sandbox.replace_stdin(bytes);
                slot.error = None;
                OK
            }
            Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Set the initial guest user ID (real/effective/saved/filesystem).
/// Only valid while building.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_set_uid(handle: u32, uid: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.credentials.uid = uid;
                spec.credentials.euid = uid;
                spec.credentials.suid = uid;
                spec.credentials.fsuid = uid;
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Set the initial guest group ID (real/effective/saved/filesystem).
/// Only valid while building.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_set_gid(handle: u32, gid: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.credentials.gid = gid;
                spec.credentials.egid = gid;
                spec.credentials.sgid = gid;
                spec.credentials.fsgid = gid;
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Append one supplementary group ID (bounded by `MAX_SUPPLEMENTARY_GROUPS`).
/// Only valid while building.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_add_group(handle: u32, gid: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                if gid == u32::MAX {
                    slot.error = Some(
                        "supplementary group IDs must be between 0 and 4294967294".to_string(),
                    );
                    return ERR_INVALID_ARGUMENT;
                }
                if spec.credentials.groups.len() >= MAX_SUPPLEMENTARY_GROUPS {
                    slot.error = Some(format!(
                        "supplementary group count exceeds maximum of {MAX_SUPPLEMENTARY_GROUPS}"
                    ));
                    return ERR_INVALID_ARGUMENT;
                }
                spec.credentials.groups.push(gid);
                spec.credentials.groups.sort_unstable();
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Preload a file at `path` with `data` bytes. Only valid while building.
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_file(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    data_ptr: *const u8,
    data_len: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    // SAFETY: caller upholds the pointer contract.
    let data = match unsafe { bytes_from_raw(data_ptr, data_len) } {
        Ok(data) => data.to_vec(),
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.files.push((path, data, None));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Preload a file with explicit permission/special bits (`mode <= 07777`).
/// Only valid while building.
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_file_with_mode(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    data_ptr: *const u8,
    data_len: u32,
    mode: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    // SAFETY: caller upholds the pointer contract.
    let data = match unsafe { bytes_from_raw(data_ptr, data_len) } {
        Ok(data) => data.to_vec(),
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                if mode > 0o7777 {
                    slot.error = Some(format!("file mode for {path} must be at most 07777"));
                    return ERR_INVALID_ARGUMENT;
                }
                spec.files.push((path, data, Some(mode)));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Preload an empty directory at `path`. Only valid while building.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_dir(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.dirs.push((path, None));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Preload a directory with explicit permission/special bits
/// (`mode <= 07777`). Only valid while building.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_dir_with_mode(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    mode: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                if mode > 0o7777 {
                    slot.error = Some(format!("directory mode for {path} must be at most 07777"));
                    return ERR_INVALID_ARGUMENT;
                }
                spec.dirs.push((path, Some(mode)));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Preload a character device at `path` with default mode 0666.
/// Only valid while building.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_char_device(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    major: u32,
    minor: u32,
) -> i32 {
    add_sandbox_char_device(handle, path_ptr, path_len, major, minor, None)
}

/// Preload a character device with explicit permission bits (`mode <= 07777`).
/// Only valid while building.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_char_device_with_mode(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    major: u32,
    minor: u32,
    mode: u32,
) -> i32 {
    add_sandbox_char_device(handle, path_ptr, path_len, major, minor, Some(mode))
}

fn add_sandbox_char_device(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    major: u32,
    minor: u32,
    mode: Option<u32>,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                if DeviceId::new(major, minor).is_none() {
                    slot.error = Some(format!(
                        "character device for {path}: major {major} / minor {minor} out of range"
                    ));
                    return ERR_INVALID_ARGUMENT;
                }
                if let Some(mode) = mode {
                    if mode > 0o7777 {
                        slot.error = Some(format!(
                            "character device mode for {path} must be at most 07777"
                        ));
                        return ERR_INVALID_ARGUMENT;
                    }
                }
                spec.devices.push((path, major, minor, mode));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Preload a symbolic link at `path` with `target`. Only valid while building.
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_symlink(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    target_ptr: *const u8,
    target_len: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let target = match utf8_from_raw(target_ptr, target_len) {
        Ok(target) => target,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.symlinks.push((path, target));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Override the instruction budget used by `dinoe_sandbox_run`.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_set_max_steps(handle: u32, steps: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.max_steps = Some(steps);
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Set argv[0] for the guest program. Only valid while building.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_set_program_name(
    handle: u32,
    ptr: *const u8,
    len: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let name = match utf8_from_raw(ptr, len) {
        Ok(name) => name,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.program_name = Some(name);
                slot.error = None;
                OK
            }
            _ => ERR_WRONG_PHASE,
        },
    })
}

/// Append one `KEY=VALUE` environment entry. Only valid while building.
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_env(
    handle: u32,
    key_ptr: *const u8,
    key_len: u32,
    value_ptr: *const u8,
    value_len: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let key = match utf8_from_raw(key_ptr, key_len) {
        Ok(key) => key,
        Err(code) => return code,
    };
    let value = match utf8_from_raw(value_ptr, value_len) {
        Ok(value) => value,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.env.push((key, value));
                slot.error = None;
                OK
            }
            _ => ERR_WRONG_PHASE,
        },
    })
}

/// Set the deterministic guest RNG seed (low and high 32-bit halves).
/// Only valid while building.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_set_seed(handle: u32, lo: u32, hi: u32) -> i32 {
    let seed = (u64::from(hi) << 32) | u64::from(lo);
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.seed = Some(seed);
                slot.error = None;
                OK
            }
            _ => ERR_WRONG_PHASE,
        },
    })
}

/// Override the combined stdout+stderr capture budget. Only valid while building.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_set_max_output_bytes(handle: u32, limit: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.max_output_bytes = Some(limit as usize);
                slot.error = None;
                OK
            }
            _ => ERR_WRONG_PHASE,
        },
    })
}

/// Preload a filesystem image from [`dinoe_sandbox_filesystem_copy`] bytes.
/// Only valid while building.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_set_filesystem(
    handle: u32,
    ptr: *const u8,
    len: u32,
) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let bytes = match unsafe { bytes_from_raw(ptr, len) } {
        Ok(bytes) => bytes.to_vec(),
        Err(code) => return code,
    };
    let decoded = FilesystemImage::decode(&bytes);
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => match decoded {
                Ok(image) => {
                    spec.filesystem = Some(image);
                    slot.error = None;
                    OK
                }
                Err(err) => {
                    slot.error = Some(err.to_string());
                    ERR_INVALID_ARGUMENT
                }
            },
            _ => ERR_WRONG_PHASE,
        },
    })
}

/// Allow one exact literal TCP destination (`IP` plus `port`) for sandboxes
/// built from this handle. Only valid while building. The policy remains
/// default-deny unless entries are added; hostnames/ports 0 are rejected.
///
/// # Safety
///
/// `host_ptr..host_ptr+host_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_net_allow(
    handle: u32,
    host_ptr: *const u8,
    host_len: u32,
    port: u32,
) -> i32 {
    // SAFETY: caller upholds the pointer/length contract.
    unsafe { add_net_allow_common(handle, host_ptr, host_len, port, NetAllowKind::Tcp) }
}

/// Allow one exact literal UDP destination (`IP` plus `port`) for sandboxes
/// built from this handle. Only valid while building. Shares the combined
/// TCP+UDP policy rule limit with [`dinoe_sandbox_add_net_allow`]; hostnames
/// and port 0 are rejected.
///
/// # Safety
///
/// `host_ptr..host_ptr+host_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_net_allow_udp(
    handle: u32,
    host_ptr: *const u8,
    host_len: u32,
    port: u32,
) -> i32 {
    // SAFETY: caller upholds the pointer/length contract.
    unsafe { add_net_allow_common(handle, host_ptr, host_len, port, NetAllowKind::Udp) }
}

/// Allow one exact literal TCP inbound listener endpoint (`IP` plus `port`)
/// for sandboxes built from this handle. Only valid while building. Shares the
/// combined 64-rule policy limit with outbound TCP/UDP rules; hostnames,
/// wildcards and port 0 are rejected.
///
/// # Safety
///
/// `host_ptr..host_ptr+host_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_net_allow_tcp_inbound(
    handle: u32,
    host_ptr: *const u8,
    host_len: u32,
    port: u32,
) -> i32 {
    // SAFETY: caller upholds the pointer/length contract.
    unsafe { add_net_allow_common(handle, host_ptr, host_len, port, NetAllowKind::TcpInbound) }
}

/// Allow one exact literal UDP inbound server endpoint (`IP` plus `port`)
/// for sandboxes built from this handle. Only valid while building. Shares the
/// combined 64-rule policy limit with outbound TCP/UDP and inbound TCP rules;
/// hostnames, wildcards, multicast/broadcast/link-local and port 0 are
/// rejected. IPv4-mapped IPv6 policy literals canonicalize to IPv4 like the
/// other network allow helpers (guest UDP bind endpoints still reject mapped
/// literals).
///
/// # Safety
///
/// `host_ptr..host_ptr+host_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_add_net_allow_udp_inbound(
    handle: u32,
    host_ptr: *const u8,
    host_len: u32,
    port: u32,
) -> i32 {
    // SAFETY: caller upholds the pointer/length contract.
    unsafe { add_net_allow_common(handle, host_ptr, host_len, port, NetAllowKind::UdpInbound) }
}

#[derive(Clone, Copy)]
enum NetAllowKind {
    Tcp,
    Udp,
    TcpInbound,
    UdpInbound,
}

unsafe fn add_net_allow_common(
    handle: u32,
    host_ptr: *const u8,
    host_len: u32,
    port: u32,
    kind: NetAllowKind,
) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        // Phase precedence: never read/validate caller memory or overwrite
        // slot error state once the builder has left the Building phase.
        if !matches!(slot.phase, Phase::Building(_)) {
            return ERR_WRONG_PHASE;
        }
        let host = match utf8_from_raw(host_ptr, host_len) {
            Ok(host) => host,
            Err(code) => {
                slot.error = Some(if code == ERR_NULL_POINTER {
                    "network allow host pointer must not be null".to_string()
                } else {
                    "network allow host must be valid UTF-8".to_string()
                });
                return code;
            }
        };
        let Ok(port) = u16::try_from(port) else {
            slot.error = Some(format!("network port {port} must be 1..65535"));
            return ERR_INVALID_ARGUMENT;
        };
        pending_net_allow(slot, &host, port, kind)
    })
}

fn pending_net_allow(slot: &mut Slot, host: &str, port: u16, kind: NetAllowKind) -> i32 {
    let ip: IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(_) => {
            slot.error = Some(format!(
                "network allow host {host:?} must be a literal IP address"
            ));
            return ERR_INVALID_ARGUMENT;
        }
    };
    let Phase::Building(spec) = &mut slot.phase else {
        return ERR_WRONG_PHASE;
    };
    let result = match kind {
        NetAllowKind::Udp => spec.network_policy.clone().allow_udp(ip, port),
        NetAllowKind::Tcp => spec.network_policy.clone().allow_tcp(ip, port),
        NetAllowKind::TcpInbound => spec.network_policy.clone().allow_tcp_inbound(ip, port),
        NetAllowKind::UdpInbound => spec.network_policy.clone().allow_udp_inbound(ip, port),
    };
    match result {
        Ok(policy) => {
            spec.network_policy = policy;
            slot.error = None;
            OK
        }
        Err(err) => {
            slot.error = Some(format!("network allow {host}:{port}: {err}"));
            ERR_INVALID_ARGUMENT
        }
    }
}

/// Length of the encoded pending host network requests, or a negative error.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_network_pending_len(handle: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => match sandbox.pending_network_bytes() {
                Ok(bytes) => match i32::try_from(bytes.len()) {
                    Ok(len) => {
                        slot.error = None;
                        len
                    }
                    Err(_) => {
                        slot.error = Some("pending network request encoding too large".to_string());
                        ERR_NETWORK
                    }
                },
                Err(err) => {
                    slot.error = Some(err.to_string());
                    ERR_NETWORK
                }
            },
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Copy the encoded pending host network requests into `dst` (capacity `cap`).
/// Returns bytes copied or a negative error code.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_network_pending_copy(
    handle: u32,
    dst: *mut u8,
    cap: u32,
) -> i32 {
    let bytes = with_state(|state| match state.get_mut(handle) {
        None => Err(ERR_INVALID_HANDLE),
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => match sandbox.pending_network_bytes() {
                Ok(bytes) => Ok(bytes),
                Err(err) => {
                    slot.error = Some(err.to_string());
                    Err(ERR_NETWORK)
                }
            },
            Phase::Building(_) | Phase::Image(_) => Err(ERR_WRONG_PHASE),
        },
    });
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    // SAFETY: caller upholds the FFI pointer contract.
    let copied = unsafe { copy_bytes_out(dst, cap, &bytes) };
    if copied >= 0 {
        with_state(|state| {
            if let Some(slot) = state.get_mut(handle) {
                slot.error = None;
            }
        });
    }
    copied
}

/// Decode and apply one binary [`dinoe_core::NetworkCompletion`] blob.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_network_complete(
    handle: u32,
    ptr: *const u8,
    len: u32,
) -> i32 {
    let precheck = sandbox_built_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let bytes = match unsafe { bytes_from_raw(ptr, len) } {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => match sandbox.complete_network_bytes(bytes) {
                Ok(()) => {
                    slot.error = None;
                    OK
                }
                Err(err) => {
                    slot.error = Some(err.to_string());
                    ERR_NETWORK
                }
            },
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Attach a host-controlled pseudo-terminal to the initial process while
/// building a sandbox. Returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_attach_tty(handle: u32, rows: u32, cols: u32) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let (Ok(rows), Ok(cols)) = (u16::try_from(rows), u16::try_from(cols)) else {
        return ERR_INVALID_ARGUMENT;
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Building(spec) => {
                spec.tty = Some((rows, cols));
                slot.error = None;
                OK
            }
            Phase::Built(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Feed bytes into the host-attached terminal input. Returns the number of
/// bytes accepted (a bounded prefix; `0` means the input buffer is full) or a
/// negative error code.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_tty_write(handle: u32, ptr: *const u8, len: u32) -> i32 {
    let precheck = sandbox_built_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    // SAFETY: caller upholds the pointer contract.
    let bytes = match unsafe { bytes_from_raw(ptr, len) } {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => match sandbox.write_tty(bytes) {
                Ok(accepted) => {
                    slot.error = None;
                    i32::try_from(accepted).unwrap_or(i32::MAX)
                }
                Err(err) => {
                    slot.error = Some(err.to_string());
                    ERR_TTY
                }
            },
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Drain up to `cap` bytes of host-attached terminal output into `dst`.
/// Returns the byte count drained (`0` when empty) or a negative error code.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_tty_read(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    let precheck = sandbox_built_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    if cap != 0 && dst.is_null() {
        return ERR_NULL_POINTER;
    }
    let bytes = with_state(|state| match state.get_mut(handle) {
        None => Err(ERR_INVALID_HANDLE),
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => {
                if !sandbox.has_tty() {
                    slot.error = Some("terminal session error: no attached tty".to_string());
                    return Err(ERR_TTY);
                }
                slot.error = None;
                if cap == 0 {
                    Ok(Vec::new())
                } else {
                    Ok(sandbox.read_tty_output(cap as usize))
                }
            }
            Phase::Building(_) | Phase::Image(_) => Err(ERR_WRONG_PHASE),
        },
    });
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    // SAFETY: caller upholds the writable buffer contract.
    unsafe { copy_bytes_out(dst, cap, &bytes) }
}

/// Close the host-attached terminal input (stdin EOF). Returns 0 on success
/// or a negative error code.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_tty_close_input(handle: u32) -> i32 {
    let precheck = sandbox_built_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => match sandbox.close_tty_input() {
                Ok(()) => {
                    slot.error = None;
                    OK
                }
                Err(err) => {
                    slot.error = Some(err.to_string());
                    ERR_TTY
                }
            },
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Resize the host-attached terminal and raise SIGWINCH when dimensions
/// change. Returns 0 on success or a negative error code.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_tty_resize(handle: u32, rows: u32, cols: u32) -> i32 {
    let precheck = sandbox_built_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let (Ok(rows), Ok(cols)) = (u16::try_from(rows), u16::try_from(cols)) else {
        return ERR_INVALID_ARGUMENT;
    };
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => match sandbox.resize_tty(rows, cols) {
                Ok(()) => {
                    slot.error = None;
                    OK
                }
                Err(err) => {
                    slot.error = Some(err.to_string());
                    ERR_TTY
                }
            },
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Run a built sandbox for at most `max_steps` guest instructions. Returns
/// `0` exited, `1` step limit, `2` fault, `3` deadlock, `4` network wait, or
/// a negative error code.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_run_steps(handle: u32, max_steps: u32) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let Slot {
            phase,
            error,
            last_steps,
        } = slot;
        let Phase::Built(sandbox) = phase else {
            return ERR_WRONG_PHASE;
        };
        let result = sandbox.run_steps(u64::from(max_steps));
        *last_steps = result.steps;
        *error = None;
        match result.status {
            RunStatus::Exited(_) => STATUS_EXITED,
            RunStatus::StepLimit => STATUS_STEP_LIMIT,
            RunStatus::Fault(_) => STATUS_FAULT,
            RunStatus::Deadlock => STATUS_DEADLOCK,
            RunStatus::NetworkWait => STATUS_NETWORK_WAIT,
            RunStatus::PtyWait => STATUS_PTY_WAIT,
        }
    })
}

/// Remaining virtual nanoseconds until the earliest pending wake deadline, or
/// `-1` when there is no pending deadline/invalid handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_next_wait_timeout_ns(handle: u32) -> f64 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => match sandbox.next_wait_deadline_ns() {
            Some(deadline) => deadline.saturating_sub(sandbox.virtual_time_ns()) as f64,
            None => -1.0,
        },
        _ => -1.0,
    })
}

/// Advance the virtual clock to the earliest pending wake deadline. Returns
/// `1` when a deadline was applied, `0` when none existed, or a negative error.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_expire_next_deadline(handle: u32) -> i32 {
    with_state(|state| match state.get_mut(handle) {
        None => ERR_INVALID_HANDLE,
        Some(slot) => match &mut slot.phase {
            Phase::Built(sandbox) => {
                let applied = if sandbox.expire_next_deadline() { 1 } else { 0 };
                slot.error = None;
                applied
            }
            Phase::Building(_) | Phase::Image(_) => ERR_WRONG_PHASE,
        },
    })
}

/// Finalize a builder into a ready-to-run sandbox. Returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_build(handle: u32) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let spec = match &mut slot.phase {
            Phase::Building(spec) => std::mem::take(spec),
            Phase::Built(_) | Phase::Image(_) => return ERR_WRONG_PHASE,
        };
        let result = build_from_spec(*spec);
        match result {
            Ok(sandbox) => {
                slot.phase = Phase::Built(Box::new(sandbox));
                slot.error = None;
                OK
            }
            Err(message) => {
                slot.phase = Phase::Building(Box::default());
                slot.error = Some(message);
                ERR_INVALID_ARGUMENT
            }
        }
    })
}

fn build_from_spec(spec: BuildSpec) -> Result<Sandbox, String> {
    let program = spec
        .program
        .ok_or_else(|| "no guest program was supplied".to_string())?;
    let mut limits = Limits::default();
    if let Some(max_output_bytes) = spec.max_output_bytes {
        limits.max_output_bytes = max_output_bytes;
    }
    let mut builder = SandboxBuilder::new()
        .program(program)
        .stdin(spec.stdin)
        .limits(limits)
        .credentials(spec.credentials);
    if let Some(name) = spec.program_name {
        builder = builder.program_name(name);
    }
    for (key, value) in spec.env {
        builder = builder.env(key, value);
    }
    if let Some(seed) = spec.seed {
        builder = builder.seed(seed);
    }
    if let Some(image) = spec.filesystem {
        builder = builder.filesystem_image(image);
    }
    for arg in spec.args {
        builder = builder.arg(arg);
    }
    for (path, data, mode) in spec.files {
        builder = match mode {
            Some(mode) => builder.file_with_mode(path, data, mode),
            None => builder.file(path, data),
        };
    }
    for (dir, mode) in spec.dirs {
        builder = match mode {
            Some(mode) => builder.dir_with_mode(dir, mode),
            None => builder.dir(dir),
        };
    }
    for (path, major, minor, mode) in spec.devices {
        builder = match mode {
            Some(mode) => builder.char_device_with_mode(path, major, minor, mode),
            None => builder.char_device(path, major, minor),
        };
    }
    for (path, target) in spec.symlinks {
        builder = builder.symlink(path, target);
    }
    if let Some(steps) = spec.max_steps {
        builder = builder.max_steps(u64::from(steps));
    }
    if let Some((rows, cols)) = spec.tty {
        builder = builder.attach_tty(rows, cols);
    }
    builder = builder.network_policy(spec.network_policy);
    builder.build().map_err(|err| err.to_string())
}

/// Run a built sandbox. Returns `0` exited, `1` step limit, `2` fault,
/// or a negative error code.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_run(handle: u32) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let Slot {
            phase,
            error,
            last_steps,
        } = slot;
        let Phase::Built(sandbox) = phase else {
            return ERR_WRONG_PHASE;
        };
        let result = sandbox.run();
        *last_steps = result.steps;
        *error = None;
        match result.status {
            RunStatus::Exited(_) => STATUS_EXITED,
            RunStatus::StepLimit => STATUS_STEP_LIMIT,
            RunStatus::Fault(_) => STATUS_FAULT,
            RunStatus::Deadlock => STATUS_DEADLOCK,
            RunStatus::NetworkWait => STATUS_NETWORK_WAIT,
            RunStatus::PtyWait => STATUS_PTY_WAIT,
        }
    })
}

/// Fork a built sandbox, returning a new handle (0 on error).
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_fork(handle: u32) -> u32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return 0;
        };
        let Phase::Built(sandbox) = &slot.phase else {
            return 0;
        };
        match sandbox.fork() {
            Ok(sandbox) => {
                slot.error = None;
                let child = Slot {
                    phase: Phase::Built(Box::new(sandbox)),
                    error: None,
                    last_steps: 0,
                };
                state.insert(child)
            }
            Err(err) => {
                slot.error = Some(err.to_string());
                0
            }
        }
    })
}

/// Instructions retired by the most recent `run`/`run_steps` call.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_steps(handle: u32) -> f64 {
    with_state(|state| {
        state
            .get(handle)
            .map_or(-1.0, |slot| slot.last_steps as f64)
    })
}

/// Length in bytes of the canonical `.dinoesnap` artifact for a built sandbox,
/// or a negative error code. Live host-mediated network state makes encoding
/// fail with `ERR_SNAPSHOT` and stores the reason in the handle error slot;
/// success clears the error slot.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_snapshot_len(handle: u32) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let encoded = match &slot.phase {
            Phase::Built(sandbox) => encode(sandbox),
            Phase::Building(_) | Phase::Image(_) => return ERR_WRONG_PHASE,
        };
        match encoded {
            Ok(bytes) => {
                slot.error = None;
                i32::try_from(bytes.len()).unwrap_or(i32::MAX)
            }
            Err(err) => {
                slot.error = Some(err.to_string());
                ERR_SNAPSHOT
            }
        }
    })
}

/// Copy the canonical `.dinoesnap` artifact into `dst` (capacity `cap`).
/// Returns the number of bytes copied (`min(len, cap)`), or a negative error
/// code. Handle and phase are validated first; a null `dst` with `cap > 0`
/// returns `ERR_NULL_POINTER` before encoding. Encoding errors set the error
/// slot and return `ERR_SNAPSHOT`; success clears the error slot.
///
/// # Safety
///
/// `dst..dst+min(artifact_len, cap)` must be a writable region of this
/// module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_snapshot_copy(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    let precheck = sandbox_built_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    if cap > 0 && dst.is_null() {
        return ERR_NULL_POINTER;
    }
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let encoded = match &slot.phase {
            Phase::Built(sandbox) => encode(sandbox),
            Phase::Building(_) | Phase::Image(_) => return ERR_WRONG_PHASE,
        };
        match encoded {
            Ok(bytes) => {
                let take = bytes.len().min(cap as usize);
                if take > 0 {
                    // SAFETY: caller guarantees dst..dst+take is writable and
                    // dst is non-null; the source is an owned vector.
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, take);
                    }
                }
                slot.error = None;
                i32::try_from(take).unwrap_or(i32::MAX)
            }
            Err(err) => {
                slot.error = Some(err.to_string());
                ERR_SNAPSHOT
            }
        }
    })
}

/// Restore a `.dinoesnap` artifact into a fresh, unmodified builder handle,
/// replacing its phase with `Built` and resetting step accounting.
///
/// Validation order: handle/building phase, fresh-builder requirement (a
/// non-default build spec stores an error mentioning "fresh"), artifact size
/// cap (`MAX_ARTIFACT_BYTES`), null pointer, then artifact decode/restore.
/// Decode/restore errors store a message in the error slot and return
/// `ERR_INVALID_ARGUMENT`; success clears the error slot.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory
/// when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_load_snapshot(handle: u32, ptr: *const u8, len: u32) -> i32 {
    let precheck = sandbox_building_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let fresh = match &slot.phase {
            Phase::Building(spec) => **spec == BuildSpec::default(),
            Phase::Built(_) | Phase::Image(_) => return ERR_WRONG_PHASE,
        };
        if !fresh {
            slot.error = Some("snapshot load requires a fresh, unmodified builder".to_string());
            return ERR_INVALID_ARGUMENT;
        }
        if len as usize > MAX_ARTIFACT_BYTES {
            return ERR_INVALID_ARGUMENT;
        }
        if len != 0 && ptr.is_null() {
            return ERR_NULL_POINTER;
        }
        // SAFETY: caller upholds the FFI pointer contract; size and null
        // checks above ran before this read.
        let bytes = match unsafe { bytes_from_raw(ptr, len) } {
            Ok(bytes) => bytes,
            Err(code) => return code,
        };
        match restore(bytes) {
            Ok(sandbox) => {
                slot.phase = Phase::Built(Box::new(sandbox));
                slot.error = None;
                slot.last_steps = 0;
                OK
            }
            Err(err) => {
                slot.error = Some(err.to_string());
                ERR_INVALID_ARGUMENT
            }
        }
    })
}

/// Instruction budget stored with a built sandbox (including restored
/// snapshots), or `-1.0` for invalid or non-built handles.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_step_limit(handle: u32) -> f64 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => sandbox.step_limit() as f64,
        _ => -1.0,
    })
}

/// Guest exit code, or -1 if the sandbox has not exited.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_exit_code(handle: u32) -> i32 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => sandbox.exit_code().unwrap_or(-1),
        _ => -1,
    })
}

/// Fault kind code: 0 none, 1 illegal instruction, 2 unaligned pc,
/// 3 instruction fetch, 4 memory access, 5 breakpoint.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_fault_kind(handle: u32) -> i32 {
    with_state(|state| {
        fault_of(state, handle).map_or(0, |fault| match fault.kind {
            FaultKind::IllegalInstruction => 1,
            FaultKind::UnalignedPc => 2,
            FaultKind::InstructionFetch => 3,
            FaultKind::MemoryAccess => 4,
            FaultKind::Breakpoint => 5,
        })
    })
}

/// Faulting program counter, or 0 when there is no fault.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_fault_pc(handle: u32) -> f64 {
    with_state(|state| fault_of(state, handle).map_or(0.0, |fault| fault.pc as f64))
}

/// Linux signal for the fault, or 0 when there is no fault.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_fault_signal(handle: u32) -> i32 {
    with_state(|state| fault_of(state, handle).map_or(0, |fault| fault.signal))
}

/// Faulting data address, or -1 when there is no fault / no address.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_fault_address(handle: u32) -> f64 {
    with_state(|state| {
        fault_of(state, handle).map_or(-1.0, |fault| fault.address.map_or(-1.0, |addr| addr as f64))
    })
}

fn fault_of(state: &State, handle: u32) -> Option<dinoe_core::Fault> {
    let slot = state.get(handle)?;
    let Phase::Built(sandbox) = &slot.phase else {
        return None;
    };
    match sandbox.status() {
        Some(RunStatus::Fault(fault)) => Some(fault.clone()),
        _ => None,
    }
}

fn byte_len(handle: u32, selector: fn(&Slot) -> Option<&[u8]>) -> i32 {
    with_state(|state| match state.get(handle).and_then(selector) {
        Some(bytes) => i32::try_from(bytes.len()).unwrap_or(i32::MAX),
        None => -1,
    })
}

/// Length of captured stdout, or -1 for an invalid/non-built handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_stdout_len(handle: u32) -> i32 {
    byte_len(handle, |slot| match &slot.phase {
        Phase::Built(sandbox) => Some(sandbox.stdout()),
        Phase::Building(_) | Phase::Image(_) => None,
    })
}

/// Length of captured stderr, or -1 for an invalid/non-built handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_stderr_len(handle: u32) -> i32 {
    byte_len(handle, |slot| match &slot.phase {
        Phase::Built(sandbox) => Some(sandbox.stderr()),
        Phase::Building(_) | Phase::Image(_) => None,
    })
}

/// Length of the last build/runtime error message, or -1 for an invalid handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_error_len(handle: u32) -> i32 {
    byte_len(handle, |slot| slot.error.as_deref().map(str::as_bytes))
}

/// Copy stdout bytes into `dst` (capacity `cap`). Returns bytes copied, or a
/// negative error code.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_stdout_copy(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    // SAFETY: caller upholds the pointer contract.
    unsafe {
        copy_out(handle, dst, cap, |slot| match &slot.phase {
            Phase::Built(sandbox) => Some(sandbox.stdout()),
            Phase::Building(_) | Phase::Image(_) => None,
        })
    }
}

/// Copy stderr bytes into `dst` (capacity `cap`). Returns bytes copied, or a
/// negative error code.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_stderr_copy(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    // SAFETY: caller upholds the pointer contract.
    unsafe {
        copy_out(handle, dst, cap, |slot| match &slot.phase {
            Phase::Built(sandbox) => Some(sandbox.stderr()),
            Phase::Building(_) | Phase::Image(_) => None,
        })
    }
}

/// Copy the last error message into `dst` (capacity `cap`). Returns bytes
/// copied, or a negative error code.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_error_copy(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    // SAFETY: caller upholds the pointer contract.
    unsafe {
        copy_out(handle, dst, cap, |slot| {
            slot.error.as_deref().map(str::as_bytes)
        })
    }
}

/// # Safety
///
/// Callers must guarantee `dst..dst+cap` is writable in linear memory.
unsafe fn copy_out(
    handle: u32,
    dst: *mut u8,
    cap: u32,
    selector: fn(&Slot) -> Option<&[u8]>,
) -> i32 {
    let result = with_state(|state| {
        let bytes = state.get(handle).and_then(selector).map(<[u8]>::to_vec);
        match bytes {
            None => None,
            Some(bytes) => {
                let take = bytes.len().min(cap as usize);
                if take > 0 {
                    if dst.is_null() {
                        return Some(Err(ERR_NULL_POINTER));
                    }
                    // SAFETY: caller guarantees dst..dst+take is writable. The
                    // source vector is owned, so there is no aliasing with it.
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, take);
                    }
                }
                Some(Ok(i32::try_from(take).unwrap_or(i32::MAX)))
            }
        }
    });
    match result {
        None => -1,
        Some(Ok(n)) => n,
        Some(Err(code)) => code,
    }
}

/// Number of distinct unsupported syscalls recorded by the sandbox.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_unsupported_count(handle: u32) -> i32 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => {
            i32::try_from(sandbox.unsupported_syscalls().len()).unwrap_or(i32::MAX)
        }
        _ => -1,
    })
}

/// The `index`-th unsupported syscall number, or -1 if out of range/invalid.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_unsupported_at(handle: u32, index: u32) -> f64 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => sandbox
            .unsupported_syscalls()
            .get(index as usize)
            .map_or(-1.0, |nr| *nr as f64),
        _ => -1.0,
    })
}

/// Length of the sandbox's encoded filesystem image, or -1 on error.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_sandbox_filesystem_len(handle: u32) -> i32 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => sandbox
            .filesystem_image()
            .encode()
            .ok()
            .and_then(|bytes| i32::try_from(bytes.len()).ok())
            .unwrap_or(-1),
        _ => -1,
    })
}

/// Copy the sandbox's encoded filesystem image into `dst`.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_sandbox_filesystem_copy(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    let bytes = with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Built(sandbox)) => sandbox.filesystem_image().encode().ok(),
        _ => None,
    });
    let Some(bytes) = bytes else {
        return -1;
    };
    // SAFETY: caller upholds the pointer contract.
    unsafe { copy_bytes_out(dst, cap, &bytes) }
}

/// Create a new empty filesystem-image handle. Returns 0 if handles are exhausted.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_fsimage_new() -> u32 {
    with_state(|state| {
        state.insert(Slot {
            phase: Phase::Image(Box::new(FilesystemImage::new())),
            error: None,
            last_steps: 0,
        })
    })
}

/// Create a new empty filesystem-image handle without standard `/dev` defaults.
/// Returns 0 only if handles are exhausted.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_fsimage_new_empty() -> u32 {
    with_state(|state| {
        state.insert(Slot {
            phase: Phase::Image(Box::new(FilesystemImage::new_empty())),
            error: None,
            last_steps: 0,
        })
    })
}

/// Add missing standard `/dev` entries to a filesystem-image handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_fsimage_add_default_devices(handle: u32) -> i32 {
    with_image_mut(handle, |image| {
        image.add_default_devices();
        Ok(())
    })
}

/// Load a filesystem image from encoded bytes. Returns 0 on invalid data.
///
/// # Safety
///
/// `ptr..ptr+len` must be a readable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_load(ptr: *const u8, len: u32) -> u32 {
    // SAFETY: caller upholds the pointer contract.
    let bytes = match unsafe { bytes_from_raw(ptr, len) } {
        Ok(bytes) => bytes,
        Err(_) => return 0,
    };
    let Ok(image) = FilesystemImage::decode(bytes) else {
        return 0;
    };
    with_state(|state| {
        state.insert(Slot {
            phase: Phase::Image(Box::new(image)),
            error: None,
            last_steps: 0,
        })
    })
}

fn with_image_mut(handle: u32, f: impl FnOnce(&mut FilesystemImage) -> Result<(), String>) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let result = match &mut slot.phase {
            Phase::Image(image) => f(image),
            _ => return ERR_WRONG_PHASE,
        };
        match result {
            Ok(()) => {
                slot.error = None;
                OK
            }
            Err(message) => {
                slot.error = Some(message);
                ERR_INVALID_ARGUMENT
            }
        }
    })
}

/// Add or replace a file in a filesystem-image handle.
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_file(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    data_ptr: *const u8,
    data_len: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    // SAFETY: caller upholds the pointer contract.
    let data = match unsafe { bytes_from_raw(data_ptr, data_len) } {
        Ok(data) => data.to_vec(),
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        image.add_file(&path, &data).map_err(|err| err.to_string())
    })
}

/// Add or replace a file in a filesystem-image handle with explicit permission
/// bits (`mode <= 07777`).
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_file_with_mode(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    data_ptr: *const u8,
    data_len: u32,
    mode: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    // SAFETY: caller upholds the pointer contract.
    let data = match unsafe { bytes_from_raw(data_ptr, data_len) } {
        Ok(data) => data.to_vec(),
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        image
            .add_file_with_mode(&path, &data, mode)
            .map_err(|err| err.to_string())
    })
}

/// Add an empty directory to a filesystem-image handle.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_dir(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        image.add_dir(&path).map_err(|err| err.to_string())
    })
}

/// Add or update a directory in a filesystem-image handle with explicit
/// permission bits (`mode <= 07777`).
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_dir_with_mode(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    mode: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        image
            .add_dir_with_mode(&path, mode)
            .map_err(|err| err.to_string())
    })
}

/// Add or replace a character device in a filesystem-image handle with default
/// mode 0666.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_char_device(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    major: u32,
    minor: u32,
) -> i32 {
    add_image_char_device(handle, path_ptr, path_len, major, minor, None)
}

/// Add or replace a character device in a filesystem-image handle with explicit
/// permission bits (`mode <= 07777`).
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_char_device_with_mode(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    major: u32,
    minor: u32,
    mode: u32,
) -> i32 {
    add_image_char_device(handle, path_ptr, path_len, major, minor, Some(mode))
}

fn add_image_char_device(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    major: u32,
    minor: u32,
    mode: Option<u32>,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        match mode {
            Some(mode) => image.add_char_device_with_mode(&path, major, minor, mode),
            None => image.add_char_device(&path, major, minor),
        }
        .map_err(|err| err.to_string())
    })
}

/// Add a symbolic link to a filesystem-image handle.
///
/// # Safety
///
/// Both pointer/length pairs must be readable regions of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_add_symlink(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    target_ptr: *const u8,
    target_len: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let target = match utf8_from_raw(target_ptr, target_len) {
        Ok(target) => target,
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        image
            .add_symlink(&path, &target)
            .map_err(|err| err.to_string())
    })
}

/// Apply one OCI filesystem layer blob to a filesystem-image handle.
///
/// `media_type` is one of the OCI tar/tar+gzip/tar+zstd layer media types and
/// `diff_id` is the uncompressed tar SHA-256 digest (`sha256:<64 hex>`). The
/// layer is validated and applied atomically against default sandbox limits.
/// Handle and phase are validated first. Pointer, UTF-8 and oversized-length
/// checks then return their negative codes without updating the error slot;
/// engine layer/argument validation errors are stored in the handle's error slot.
///
/// # Safety
///
/// All pointer/length pairs must be readable regions of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_apply_oci_layer(
    handle: u32,
    media_type_ptr: *const u8,
    media_type_len: u32,
    blob_ptr: *const u8,
    blob_len: u32,
    diff_id_ptr: *const u8,
    diff_id_len: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let media_type = match utf8_from_raw(media_type_ptr, media_type_len) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let diff_id = match utf8_from_raw(diff_id_ptr, diff_id_len) {
        Ok(value) => value,
        Err(code) => return code,
    };
    if blob_len as usize > dinoe_oci::MAX_OCI_BLOB_BYTES {
        return ERR_INVALID_ARGUMENT;
    }
    // SAFETY: caller upholds the FFI pointer contract. Copy before mutating
    // engine state because layer application may allocate and grow memory.
    let blob = match unsafe { bytes_from_raw(blob_ptr, blob_len) } {
        Ok(bytes) => bytes.to_vec(),
        Err(code) => return code,
    };
    with_image_mut(handle, |image| {
        dinoe_oci::apply_oci_layer(image, &media_type, &blob, &diff_id, &Limits::default())
            .map_err(|err| err.to_string())
    })
}

/// Length of a regular file inside a filesystem image, or -1 when missing.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be a readable region of linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_file_len(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Image(image)) => image
            .read_file(&path)
            .map_or(-1, |bytes| i32::try_from(bytes.len()).unwrap_or(i32::MAX)),
        _ => -1,
    })
}

/// Copy a regular file inside a filesystem image into `dst`.
///
/// # Safety
///
/// `path_ptr..path_ptr+path_len` must be readable and `dst..dst+cap` writable
/// in this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_file_copy(
    handle: u32,
    path_ptr: *const u8,
    path_len: u32,
    dst: *mut u8,
    cap: u32,
) -> i32 {
    let precheck = image_precheck(handle);
    if precheck != OK {
        return precheck;
    }
    let path = match utf8_from_raw(path_ptr, path_len) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let bytes = with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Image(image)) => image.read_file(&path),
        _ => None,
    });
    let Some(bytes) = bytes else {
        return -1;
    };
    // SAFETY: caller upholds the pointer contract.
    unsafe { copy_bytes_out(dst, cap, &bytes) }
}

/// Validate a filesystem-image handle against default sandbox limits.
/// Returns 0 on success or a negative error code with details on the handle.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_fsimage_validate(handle: u32) -> i32 {
    with_state(|state| {
        let Some(slot) = state.get_mut(handle) else {
            return ERR_INVALID_HANDLE;
        };
        let result = match &slot.phase {
            Phase::Image(image) => image
                .validate(&Limits::default())
                .map_err(|err| err.to_string()),
            _ => return ERR_WRONG_PHASE,
        };
        match result {
            Ok(()) => {
                slot.error = None;
                OK
            }
            Err(message) => {
                slot.error = Some(message);
                ERR_INVALID_ARGUMENT
            }
        }
    })
}

/// Length of the encoded bytes of a filesystem-image handle, or -1 on error.
#[unsafe(no_mangle)]
pub extern "C" fn dinoe_fsimage_encoded_len(handle: u32) -> i32 {
    with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Image(image)) => image
            .encode()
            .ok()
            .and_then(|bytes| i32::try_from(bytes.len()).ok())
            .unwrap_or(-1),
        _ => -1,
    })
}

/// Copy the encoded bytes of a filesystem-image handle into `dst`.
///
/// # Safety
///
/// `dst..dst+cap` must be a writable region of this module's linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoe_fsimage_encoded_copy(handle: u32, dst: *mut u8, cap: u32) -> i32 {
    let bytes = with_state(|state| match state.get(handle).map(|slot| &slot.phase) {
        Some(Phase::Image(image)) => image.encode().ok(),
        _ => None,
    });
    let Some(bytes) = bytes else {
        return -1;
    };
    // SAFETY: caller upholds the pointer contract.
    unsafe { copy_bytes_out(dst, cap, &bytes) }
}

/// # Safety
///
/// Callers must guarantee `dst..dst+take` is writable in linear memory when
/// `take > 0`.
unsafe fn copy_bytes_out(dst: *mut u8, cap: u32, bytes: &[u8]) -> i32 {
    let take = bytes.len().min(cap as usize);
    if take > 0 {
        if dst.is_null() {
            return ERR_NULL_POINTER;
        }
        // SAFETY: caller guarantees dst..dst+take is writable.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, take);
        }
    }
    i32::try_from(take).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod audit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn add_file_mode(handle: u32, path: &[u8], data: &[u8], mode: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe {
            dinoe_sandbox_add_file_with_mode(
                handle,
                path.as_ptr(),
                path.len() as u32,
                data.as_ptr(),
                data.len() as u32,
                mode,
            )
        }
    }

    fn add_dir_mode(handle: u32, path: &[u8], mode: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe { dinoe_sandbox_add_dir_with_mode(handle, path.as_ptr(), path.len() as u32, mode) }
    }

    fn image_file_mode(handle: u32, path: &[u8], data: &[u8], mode: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe {
            dinoe_fsimage_add_file_with_mode(
                handle,
                path.as_ptr(),
                path.len() as u32,
                data.as_ptr(),
                data.len() as u32,
                mode,
            )
        }
    }

    fn image_dir_mode(handle: u32, path: &[u8], mode: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe { dinoe_fsimage_add_dir_with_mode(handle, path.as_ptr(), path.len() as u32, mode) }
    }

    fn add_char(handle: u32, path: &[u8], major: u32, minor: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe {
            dinoe_sandbox_add_char_device(handle, path.as_ptr(), path.len() as u32, major, minor)
        }
    }

    fn add_char_mode(handle: u32, path: &[u8], major: u32, minor: u32, mode: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe {
            dinoe_sandbox_add_char_device_with_mode(
                handle,
                path.as_ptr(),
                path.len() as u32,
                major,
                minor,
                mode,
            )
        }
    }

    fn image_char(handle: u32, path: &[u8], major: u32, minor: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe {
            dinoe_fsimage_add_char_device(handle, path.as_ptr(), path.len() as u32, major, minor)
        }
    }

    fn image_char_mode(handle: u32, path: &[u8], major: u32, minor: u32, mode: u32) -> i32 {
        // SAFETY: test slices are valid readable native memory for the call.
        unsafe {
            dinoe_fsimage_add_char_device_with_mode(
                handle,
                path.as_ptr(),
                path.len() as u32,
                major,
                minor,
                mode,
            )
        }
    }

    fn slot_error(handle: u32) -> Option<String> {
        with_state(|state| state.get(handle).and_then(|slot| slot.error.clone()))
    }

    const HELLO: &[u8] = include_bytes!("../../../guest/fixtures/hello.elf");

    #[test]
    fn abi_credential_mode_and_device_exports_validate_errors_and_phases() {
        assert_eq!(dinoe_abi_version(), DINOE_WASM_ABI_VERSION);
        assert_eq!(DINOE_WASM_ABI_VERSION, 11);

        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        assert_eq!(dinoe_sandbox_set_uid(builder, 1234), OK);
        assert_eq!(dinoe_sandbox_set_gid(builder, 2345), OK);
        for gid in 0..MAX_SUPPLEMENTARY_GROUPS as u32 {
            assert_eq!(dinoe_sandbox_add_group(builder, gid), OK);
        }
        assert_eq!(dinoe_sandbox_add_group(builder, 999), ERR_INVALID_ARGUMENT);
        assert!(slot_error(builder).unwrap().contains("supplementary group"));
        // Ignore the failed add; valid mode preloads build successfully.
        assert_eq!(add_file_mode(builder, b"/bin/x", b"x", 0o755), OK);
        assert_eq!(add_dir_mode(builder, b"/private", 0o700), OK);
        assert_eq!(
            add_file_mode(builder, b"/bad", b"x", 0o10000),
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("mode"));
        assert_eq!(
            add_dir_mode(builder, b"/bad", 0o10000),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(add_char(builder, b"/extra/null", 1, 3), OK);
        assert_eq!(add_char_mode(builder, b"/extra/zero", 1, 5, 0o600), OK);
        assert_eq!(add_char(builder, b"/bad", 0x1000, 0), ERR_INVALID_ARGUMENT);
        assert!(slot_error(builder).unwrap().contains("character device"));
        assert_eq!(
            add_char(builder, b"/bad", 1, 0x10_0000),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            add_char_mode(builder, b"/bad", 1, 3, 0o10000),
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("mode"));
        // SAFETY: HELLO is a valid readable native slice for the call.
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder, HELLO.as_ptr(), HELLO.len() as u32) },
            OK
        );
        let build = dinoe_sandbox_build(builder);
        assert_eq!(build, OK);
        // New builder-only exports reject built and image phases likewise.
        assert_eq!(dinoe_sandbox_set_uid(builder, 1), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_set_gid(builder, 1), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_add_group(builder, 1), ERR_WRONG_PHASE);
        assert_eq!(add_file_mode(builder, b"/x", b"x", 0o644), ERR_WRONG_PHASE);
        assert_eq!(add_dir_mode(builder, b"/d", 0o755), ERR_WRONG_PHASE);
        assert_eq!(add_char(builder, b"/extra/x", 1, 3), ERR_WRONG_PHASE);
        assert_eq!(
            add_char_mode(builder, b"/extra/y", 1, 3, 0o600),
            ERR_WRONG_PHASE
        );
        assert_eq!(dinoe_sandbox_close(builder), OK);
        assert_eq!(dinoe_sandbox_set_uid(builder, 1), ERR_INVALID_HANDLE);

        let image = dinoe_fsimage_new();
        assert_eq!(dinoe_sandbox_set_uid(image, 1), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_set_gid(image, 1), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_add_group(image, 1), ERR_WRONG_PHASE);
        assert_eq!(
            image_file_mode(image, b"/x", b"x", 0o10000),
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(image).unwrap().contains("mode"));
        assert_eq!(image_dir_mode(image, b"/d", 0o10000), ERR_INVALID_ARGUMENT);
        assert_eq!(image_file_mode(image, b"/bin/x", b"x", 0o750), OK);
        assert_eq!(image_dir_mode(image, b"/d", 0o700), OK);
        assert_eq!(image_char(image, b"/extra/null", 1, 3), OK);
        assert_eq!(image_char_mode(image, b"/extra/zero", 1, 5, 0o600), OK);
        assert_eq!(
            image_char(image, b"/extra/bad", 0x1000, 0),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            image_char_mode(image, b"/extra/bad", 1, 3, 0o10000),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(dinoe_fsimage_add_default_devices(image), OK);
        assert_eq!(dinoe_fsimage_validate(image), OK);
        let empty = dinoe_fsimage_new_empty();
        assert_ne!(empty, 0);
        assert_eq!(dinoe_fsimage_add_default_devices(empty), OK);
        assert_eq!(dinoe_fsimage_add_default_devices(empty), OK);
        assert_eq!(dinoe_fsimage_validate(empty), OK);
        assert_eq!(dinoe_sandbox_close(empty), OK);
        assert_eq!(dinoe_fsimage_add_default_devices(empty), ERR_INVALID_HANDLE);
        assert_eq!(
            dinoe_fsimage_add_default_devices(builder),
            ERR_INVALID_HANDLE
        );
        assert_eq!(dinoe_fsimage_add_default_devices(image), OK);
        assert_eq!(dinoe_sandbox_close(image), OK);
        assert_eq!(
            image_file_mode(image, b"/x", b"x", 0o644),
            ERR_INVALID_HANDLE
        );
        assert_eq!(image_dir_mode(image, b"/d", 0o755), ERR_INVALID_HANDLE);
        assert_eq!(image_char(image, b"/extra/x", 1, 3), ERR_INVALID_HANDLE);
        assert_eq!(
            image_char_mode(image, b"/extra/y", 1, 3, 0o600),
            ERR_INVALID_HANDLE
        );

        // Null pointers with nonzero lengths are rejected.
        let fresh = dinoe_sandbox_new();
        assert_eq!(
            dinoe_sandbox_add_group(fresh, u32::MAX),
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(fresh).unwrap().contains("group IDs"));
        // SAFETY: passing a null pointer with len>0 must return an error.
        let null_file = unsafe {
            dinoe_sandbox_add_file_with_mode(fresh, std::ptr::null(), 2, b"x".as_ptr(), 1, 0o644)
        };
        assert_eq!(null_file, ERR_NULL_POINTER);
        assert_eq!(dinoe_sandbox_close(fresh), OK);
    }
    #[test]
    fn abi_tcp_network_policy_pump_codec_and_wait_exports() {
        const NETWAIT: &[u8] = include_bytes!("../../../guest/fixtures/netwait.elf");
        let mut host = b"127.0.0.1".to_vec();
        let mut port = 8080u32;
        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        // SAFETY: test slices/pointers are valid native memory for FFI calls.
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder, NETWAIT.as_ptr(), NETWAIT.len() as u32) },
            OK
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, host.as_ptr(), host.len() as u32, port) },
            OK
        );
        // Invalid hostname/port/phase are rejected with an error message.
        let mut bad_host = b"localhost".to_vec();
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow(builder, bad_host.as_ptr(), bad_host.len() as u32, port)
            },
            ERR_INVALID_ARGUMENT
        );
        bad_host.clear();
        assert!(slot_error(builder).unwrap().contains("IP address"));
        let bad_utf8 = [0xffu8];
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, bad_utf8.as_ptr(), 1, port) },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("UTF-8"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, std::ptr::null(), 1, port) },
            ERR_NULL_POINTER
        );
        assert!(slot_error(builder).unwrap().contains("null"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, host.as_ptr(), host.len() as u32, 0,) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, std::ptr::null(), 0, port,) },
            ERR_INVALID_ARGUMENT
        );
        // Re-add valid rule after the transient errors because the builder keeps
        // its previous policy and clears the error on success.
        host.truncate(9);
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, host.as_ptr(), host.len() as u32, port) },
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        let error_before = slot_error(builder);
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, host.as_ptr(), host.len() as u32, port) },
            ERR_WRONG_PHASE
        );
        // Phase errors take precedence over argument validation and leave the
        // slot's error state untouched.
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, bad_utf8.as_ptr(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow(builder, std::ptr::null(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(slot_error(builder), error_before);

        // Blocking connect yields network_wait (status code 4).
        assert_eq!(dinoe_sandbox_run(builder), STATUS_NETWORK_WAIT);
        let len = dinoe_sandbox_network_pending_len(builder);
        assert!(len > 0);
        let mut encoded = vec![0u8; len as usize];
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_pending_copy(builder, encoded.as_mut_ptr(), len as u32)
            },
            len
        );
        let requests = dinoe_core::decode_requests(&encoded).unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert!(matches!(
            request,
            dinoe_core::NetworkRequest::Connect { endpoint, .. }
                if *endpoint == dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080)
        ));
        // Partial copy cap and null destination error handling.
        let mut small = vec![0u8; 4];
        assert_eq!(
            unsafe { dinoe_sandbox_network_pending_copy(builder, small.as_mut_ptr(), 4) },
            4
        );
        assert_eq!(
            unsafe { dinoe_sandbox_network_pending_copy(builder, std::ptr::null_mut(), 4) },
            ERR_NULL_POINTER
        );

        // Invalid completion bytes are rejected.
        assert_eq!(
            unsafe { dinoe_sandbox_network_complete(builder, b"x".as_ptr(), 1) },
            ERR_NETWORK
        );
        assert!(slot_error(builder).is_some());
        // Valid connect completion resumes the guest to exit 0.
        let completion = dinoe_core::encode_completion(&dinoe_core::NetworkCompletion::Connect {
            request_id: request.request_id(),
            result: Ok(dinoe_core::NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                40000,
            )),
        })
        .unwrap();
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_complete(
                    builder,
                    completion.as_ptr(),
                    completion.len() as u32,
                )
            },
            OK
        );
        assert_eq!(dinoe_sandbox_run_steps(builder, 100_000), STATUS_EXITED);
        assert_eq!(dinoe_sandbox_exit_code(builder), 0);
        // Guest close leaves one host Close request to drain.
        let close_len = dinoe_sandbox_network_pending_len(builder);
        assert!(close_len > 0);
        let mut close_encoded = vec![0u8; close_len as usize];
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_pending_copy(
                    builder,
                    close_encoded.as_mut_ptr(),
                    close_len as u32,
                )
            },
            close_len
        );
        let close_requests = dinoe_core::decode_requests(&close_encoded).unwrap();
        let close_id = match &close_requests[..] {
            [dinoe_core::NetworkRequest::Close { request_id, .. }] => *request_id,
            other => panic!("unexpected close requests: {other:?}"),
        };
        let close_completion =
            dinoe_core::encode_completion(&dinoe_core::NetworkCompletion::Close {
                request_id: close_id,
            })
            .unwrap();
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_complete(
                    builder,
                    close_completion.as_ptr(),
                    close_completion.len() as u32,
                )
            },
            OK
        );
        let empty_len = dinoe_sandbox_network_pending_len(builder);
        assert!(empty_len >= 4);
        let mut empty = vec![0u8; empty_len as usize];
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_pending_copy(builder, empty.as_mut_ptr(), empty_len as u32)
            },
            empty_len
        );
        assert!(dinoe_core::decode_requests(&empty).unwrap().is_empty());
        assert_eq!(dinoe_sandbox_next_wait_timeout_ns(builder), -1.0);
        assert_eq!(dinoe_sandbox_expire_next_deadline(builder), 0);
        assert_eq!(dinoe_sandbox_close(builder), OK);

        // Live network wait makes fork fail with a descriptive error.
        let builder2 = dinoe_sandbox_new();
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder2, NETWAIT.as_ptr(), NETWAIT.len() as u32) },
            OK
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow(builder2, host.as_ptr(), host.len() as u32, port)
            },
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder2), OK);
        assert_eq!(dinoe_sandbox_run(builder2), STATUS_NETWORK_WAIT);
        assert_eq!(dinoe_sandbox_fork(builder2), 0);
        assert!(
            slot_error(builder2)
                .unwrap()
                .to_ascii_lowercase()
                .contains("network")
        );
        assert_eq!(dinoe_sandbox_close(builder2), OK);
        let _ = &mut port;
    }

    #[test]
    fn abi_v8_inbound_allow_export_validates_phases_limits_and_builds() {
        let host = b"127.0.0.1".to_vec();
        let port = 8080u32;
        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        let bad_host = b"localhost".to_vec();
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    bad_host.as_ptr(),
                    bad_host.len() as u32,
                    port,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("IP address"));
        let bad_utf8 = [0xffu8];
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_tcp_inbound(builder, bad_utf8.as_ptr(), 1, port) },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("UTF-8"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_tcp_inbound(builder, std::ptr::null(), 1, port) },
            ERR_NULL_POINTER
        );
        assert!(slot_error(builder).unwrap().contains("null"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_tcp_inbound(builder, std::ptr::null(), 0, port) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    0,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        let wildcard = b"0.0.0.0".to_vec();
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    wildcard.as_ptr(),
                    wildcard.len() as u32,
                    port,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("unspecified"));
        // Valid rule and duplicate clear error state.
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            OK
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            OK
        );
        assert!(slot_error(builder).is_none());
        // Add one inbound rule for each port until the combined 64 cap, then overflow.
        for port in 1..=63u32 {
            assert_eq!(
                unsafe {
                    dinoe_sandbox_add_net_allow_tcp_inbound(
                        builder,
                        host.as_ptr(),
                        host.len() as u32,
                        9000 + port,
                    )
                },
                OK
            );
        }
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    9999,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("exceeds"));
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder, HELLO.as_ptr(), HELLO.len() as u32) },
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        let error_before = slot_error(builder);
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_tcp_inbound(builder, bad_utf8.as_ptr(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_tcp_inbound(builder, std::ptr::null(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(slot_error(builder), error_before);
        assert_eq!(dinoe_sandbox_close(builder), OK);
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_tcp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            ERR_INVALID_HANDLE
        );
    }

    #[test]
    fn abi_v9_udp_inbound_allow_export_validates_phases_limits_and_builds() {
        let host = b"127.0.0.1".to_vec();
        let port = 5353u32;
        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        let bad_host = b"localhost".to_vec();
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    bad_host.as_ptr(),
                    bad_host.len() as u32,
                    port,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("IP address"));
        let bad_utf8 = [0xffu8];
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp_inbound(builder, bad_utf8.as_ptr(), 1, port) },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("UTF-8"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp_inbound(builder, std::ptr::null(), 1, port) },
            ERR_NULL_POINTER
        );
        assert!(slot_error(builder).unwrap().contains("null"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp_inbound(builder, std::ptr::null(), 0, port) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    0,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        for bad in [&b"0.0.0.0"[..], &b"224.0.0.1"[..], &b"255.255.255.255"[..]] {
            assert_eq!(
                unsafe {
                    dinoe_sandbox_add_net_allow_udp_inbound(
                        builder,
                        bad.as_ptr(),
                        bad.len() as u32,
                        port,
                    )
                },
                ERR_INVALID_ARGUMENT
            );
        }
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            OK
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            OK
        );
        // IPv4-mapped IPv6 policy literals canonicalize to the same IPv4 rule.
        let mapped = b"::ffff:127.0.0.1".to_vec();
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    mapped.as_ptr(),
                    mapped.len() as u32,
                    port,
                )
            },
            OK
        );
        assert!(slot_error(builder).is_none());
        for extra in 1..=63u32 {
            assert_eq!(
                unsafe {
                    dinoe_sandbox_add_net_allow_udp_inbound(
                        builder,
                        host.as_ptr(),
                        host.len() as u32,
                        9000 + extra,
                    )
                },
                OK
            );
        }
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    9999,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("exceeds"));
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder, HELLO.as_ptr(), HELLO.len() as u32) },
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        let error_before = slot_error(builder);
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp_inbound(builder, bad_utf8.as_ptr(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp_inbound(builder, std::ptr::null(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(slot_error(builder), error_before);
        assert_eq!(dinoe_sandbox_close(builder), OK);
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp_inbound(
                    builder,
                    host.as_ptr(),
                    host.len() as u32,
                    port,
                )
            },
            ERR_INVALID_HANDLE
        );
    }

    #[test]
    fn abi_v7_udp_allow_export_validates_phases_and_pumps_udp_fixture() {
        const NETUDPWAIT: &[u8] = include_bytes!("../../../guest/fixtures/netudpwait.elf");
        let host = b"127.0.0.1".to_vec();
        let port = 8080u32;
        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        // SAFETY: test slices/pointers are valid native memory for FFI calls.
        assert_eq!(
            unsafe {
                dinoe_sandbox_set_program(builder, NETUDPWAIT.as_ptr(), NETUDPWAIT.len() as u32)
            },
            OK
        );
        // Invalid hostname/UTF-8/null/port are rejected with error details.
        let bad_host = b"localhost".to_vec();
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp(
                    builder,
                    bad_host.as_ptr(),
                    bad_host.len() as u32,
                    port,
                )
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("IP address"));
        let bad_utf8 = [0xffu8];
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp(builder, bad_utf8.as_ptr(), 1, port) },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(builder).unwrap().contains("UTF-8"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp(builder, std::ptr::null(), 1, port) },
            ERR_NULL_POINTER
        );
        assert!(slot_error(builder).unwrap().contains("null"));
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp(builder, std::ptr::null(), 0, port) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp(builder, host.as_ptr(), host.len() as u32, 0)
            },
            ERR_INVALID_ARGUMENT
        );
        // Valid UDP rule (and a duplicate) clears the error slot.
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp(builder, host.as_ptr(), host.len() as u32, port)
            },
            OK
        );
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp(builder, host.as_ptr(), host.len() as u32, port)
            },
            OK
        );
        assert!(slot_error(builder).is_none());
        assert_eq!(dinoe_sandbox_build(builder), OK);
        let error_before = slot_error(builder);
        assert_eq!(
            unsafe {
                dinoe_sandbox_add_net_allow_udp(builder, host.as_ptr(), host.len() as u32, port)
            },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp(builder, bad_utf8.as_ptr(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(
            unsafe { dinoe_sandbox_add_net_allow_udp(builder, std::ptr::null(), 1, 0) },
            ERR_WRONG_PHASE
        );
        assert_eq!(slot_error(builder), error_before);

        // Guest UDP connect+recv blocks on UdpOpen first.
        assert_eq!(dinoe_sandbox_run(builder), STATUS_NETWORK_WAIT);
        let len = dinoe_sandbox_network_pending_len(builder);
        assert!(len > 0);
        let mut encoded = vec![0u8; len as usize];
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_pending_copy(builder, encoded.as_mut_ptr(), len as u32)
            },
            len
        );
        let requests = dinoe_core::decode_requests(&encoded).unwrap();
        let open_id = match &requests[..] {
            [
                dinoe_core::NetworkRequest::UdpOpen {
                    request_id,
                    family: dinoe_core::NetDomain::Ipv4,
                    v6only: false,
                    ..
                },
            ] => *request_id,
            other => panic!("unexpected UDP requests: {other:?}"),
        };
        let open_completion =
            dinoe_core::encode_completion(&dinoe_core::NetworkCompletion::UdpOpen {
                request_id: open_id,
                result: Ok(dinoe_core::NetworkEndpoint::from_ip(
                    "0.0.0.0".parse().unwrap(),
                    40000,
                )),
            })
            .unwrap();
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_complete(
                    builder,
                    open_completion.as_ptr(),
                    open_completion.len() as u32,
                )
            },
            OK
        );
        assert_eq!(
            dinoe_sandbox_run_steps(builder, 100_000),
            STATUS_NETWORK_WAIT
        );
        let len = dinoe_sandbox_network_pending_len(builder);
        let mut encoded = vec![0u8; len as usize];
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_pending_copy(builder, encoded.as_mut_ptr(), len as u32)
            },
            len
        );
        let requests = dinoe_core::decode_requests(&encoded).unwrap();
        let recv_id = match &requests[..] {
            [dinoe_core::NetworkRequest::UdpRecv { request_id, .. }] => *request_id,
            other => panic!("unexpected UDP requests: {other:?}"),
        };
        let recv_completion =
            dinoe_core::encode_completion(&dinoe_core::NetworkCompletion::UdpRecv {
                request_id: recv_id,
                result: Ok(dinoe_core::UdpDatagram {
                    source: dinoe_core::NetworkEndpoint::from_ip(
                        "127.0.0.1".parse().unwrap(),
                        8080,
                    ),
                    data: b"hi".to_vec(),
                }),
            })
            .unwrap();
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_complete(
                    builder,
                    recv_completion.as_ptr(),
                    recv_completion.len() as u32,
                )
            },
            OK
        );
        assert_eq!(dinoe_sandbox_run_steps(builder, 1_000_000), STATUS_EXITED);
        assert_eq!(dinoe_sandbox_exit_code(builder), 0);
        // Guest close queues UdpClose (CloseDone ack).
        let len = dinoe_sandbox_network_pending_len(builder);
        let mut encoded = vec![0u8; len as usize];
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_pending_copy(builder, encoded.as_mut_ptr(), len as u32)
            },
            len
        );
        let requests = dinoe_core::decode_requests(&encoded).unwrap();
        let close_id = match &requests[..] {
            [dinoe_core::NetworkRequest::UdpClose { request_id, .. }] => *request_id,
            other => panic!("unexpected UDP close requests: {other:?}"),
        };
        let close_completion =
            dinoe_core::encode_completion(&dinoe_core::NetworkCompletion::Close {
                request_id: close_id,
            })
            .unwrap();
        assert_eq!(
            unsafe {
                dinoe_sandbox_network_complete(
                    builder,
                    close_completion.as_ptr(),
                    close_completion.len() as u32,
                )
            },
            OK
        );
        assert_eq!(dinoe_sandbox_close(builder), OK);
    }

    #[test]
    fn snapshot_artifact_exports_validate_abi_phases_pointers() {
        assert_eq!(DINOE_WASM_ABI_VERSION, 11);

        // A built handle stays usable for phase/pointer prechecks without
        // encoding a 1 MiB snapshot artifact.
        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        // SAFETY: HELLO is a valid readable native slice for the call.
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder, HELLO.as_ptr(), HELLO.len() as u32) },
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        assert_eq!(dinoe_sandbox_step_limit(builder), 10_000_000.0);
        assert_eq!(slot_error(builder), None);
        let garbage = b"not a snapshot artifact";
        // SAFETY: all calls below either pass valid buffers or are rejected by prechecks.
        unsafe {
            assert_eq!(
                dinoe_sandbox_load_snapshot(builder, garbage.as_ptr(), garbage.len() as u32),
                ERR_WRONG_PHASE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(builder, std::ptr::null(), 1),
                ERR_WRONG_PHASE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(u32::MAX, garbage.as_ptr(), garbage.len() as u32),
                ERR_INVALID_HANDLE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(u32::MAX, std::ptr::null(), 1),
                ERR_INVALID_HANDLE
            );
            assert_eq!(
                dinoe_sandbox_snapshot_copy(builder, std::ptr::null_mut(), 1),
                ERR_NULL_POINTER
            );
            assert_eq!(
                dinoe_sandbox_snapshot_copy(u32::MAX, std::ptr::null_mut(), 1),
                ERR_INVALID_HANDLE
            );
        }
        assert_eq!(slot_error(builder), None);

        let image = dinoe_fsimage_new();
        assert_ne!(image, 0);
        let mut buffer = [0u8; 8];
        assert_eq!(dinoe_sandbox_snapshot_len(image), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_step_limit(image), -1.0);
        assert_eq!(dinoe_sandbox_snapshot_len(u32::MAX), ERR_INVALID_HANDLE);
        assert_eq!(dinoe_sandbox_step_limit(u32::MAX), -1.0);
        // SAFETY: wrong-phase image handle rejected before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(image, std::ptr::null_mut(), 1) },
            ERR_WRONG_PHASE
        );
        // SAFETY: wrong-phase image handle rejected before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(image, buffer.as_mut_ptr(), 1) },
            ERR_WRONG_PHASE
        );

        let empty_builder = dinoe_sandbox_new();
        assert_ne!(empty_builder, 0);
        assert_eq!(dinoe_sandbox_step_limit(empty_builder), -1.0);
        assert_eq!(dinoe_sandbox_snapshot_len(empty_builder), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_close(empty_builder), OK);

        // Fresh-handle requirement and pointer/length precedence.
        let non_fresh = dinoe_sandbox_new();
        assert_ne!(non_fresh, 0);
        assert_eq!(dinoe_sandbox_set_uid(non_fresh, 1), OK);
        // SAFETY: garbage is a valid readable slice.
        assert_eq!(
            unsafe {
                dinoe_sandbox_load_snapshot(non_fresh, garbage.as_ptr(), garbage.len() as u32)
            },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(non_fresh).unwrap().contains("fresh"));
        // SAFETY: null with nonzero length is rejected before dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(non_fresh, std::ptr::null(), 1) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(dinoe_sandbox_close(non_fresh), OK);
        // SAFETY: closed handle rejected before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(non_fresh, std::ptr::null(), 1) },
            ERR_INVALID_HANDLE
        );

        let fresh = dinoe_sandbox_new();
        assert_ne!(fresh, 0);
        // SAFETY: null with nonzero length must be rejected before dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, std::ptr::null(), 1) },
            ERR_NULL_POINTER
        );
        // Oversize input is rejected before any pointer read (oversize beats null).
        // SAFETY: rejected by length check before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, std::ptr::null(), u32::MAX) },
            ERR_INVALID_ARGUMENT
        );
        // Malformed artifact bytes fail closed without consuming freshness and
        // store a stable error in the slot.
        // SAFETY: garbage is a valid readable slice.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, garbage.as_ptr(), garbage.len() as u32) },
            ERR_INVALID_ARGUMENT
        );
        let first_error = slot_error(fresh).expect("corrupt load stores an error");
        assert_eq!(dinoe_sandbox_step_limit(fresh), -1.0);
        // SAFETY: garbage is a valid readable slice.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, garbage.as_ptr(), garbage.len() as u32) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(slot_error(fresh).as_deref(), Some(first_error.as_str()));
        // Wrong-phase reads do not clear the stored error.
        assert_eq!(dinoe_sandbox_snapshot_len(fresh), ERR_WRONG_PHASE);
        assert_eq!(slot_error(fresh).as_deref(), Some(first_error.as_str()));
        assert_eq!(dinoe_sandbox_close(fresh), OK);

        // Live network state makes snapshot encoding fail with ERR_SNAPSHOT and
        // stores the artifact error in the slot.
        const NETWAIT: &[u8] = include_bytes!("../../../guest/fixtures/netwait.elf");
        let net = dinoe_sandbox_new();
        assert_ne!(net, 0);
        let host = b"127.0.0.1";
        // SAFETY: valid slices for the calls below.
        unsafe {
            assert_eq!(
                dinoe_sandbox_set_program(net, NETWAIT.as_ptr(), NETWAIT.len() as u32),
                OK
            );
            assert_eq!(
                dinoe_sandbox_add_net_allow(net, host.as_ptr(), host.len() as u32, 8080),
                OK
            );
        }
        assert_eq!(dinoe_sandbox_build(net), OK);
        assert_eq!(dinoe_sandbox_run(net), STATUS_NETWORK_WAIT);
        assert_eq!(dinoe_sandbox_snapshot_len(net), ERR_SNAPSHOT);
        assert!(
            slot_error(net)
                .unwrap()
                .to_ascii_lowercase()
                .contains("network")
        );
        let mut dst = vec![0u8; 64];
        // SAFETY: dst is writable for 64 bytes.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(net, dst.as_mut_ptr(), 64) },
            ERR_SNAPSHOT
        );
        assert!(slot_error(net).is_some());
        assert_eq!(dinoe_sandbox_close(net), OK);

        assert_eq!(dinoe_sandbox_close(builder), OK);
        assert_eq!(dinoe_sandbox_close(image), OK);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "1 MiB artifact encode/restore exceeds Miri budget; phases/pointers run in snapshot_artifact_exports_validate_abi_phases_pointers"
    )]
    fn snapshot_artifact_exports_validate_abi_phases_pointers_and_roundtrip() {
        assert_eq!(DINOE_WASM_ABI_VERSION, 11);

        // Build HELLO and export its canonical artifact.
        let builder = dinoe_sandbox_new();
        assert_ne!(builder, 0);
        // SAFETY: HELLO is a valid readable native slice for the call.
        assert_eq!(
            unsafe { dinoe_sandbox_set_program(builder, HELLO.as_ptr(), HELLO.len() as u32) },
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        assert_eq!(dinoe_sandbox_step_limit(builder), 10_000_000.0);
        let len = dinoe_sandbox_snapshot_len(builder);
        assert!(len > 0);
        let mut bytes = vec![0u8; len as usize];
        // SAFETY: bytes is a writable buffer of `len` bytes.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(builder, bytes.as_mut_ptr(), len as u32) },
            len
        );
        assert!(bytes.starts_with(b"DINOSNAP"));
        assert_eq!(slot_error(builder), None);

        // Partial copies return cap and write only that prefix.
        let mut prefix = vec![0u8; 16];
        // SAFETY: prefix is writable for 16 bytes.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(builder, prefix.as_mut_ptr(), 16) },
            16
        );
        assert_eq!(&prefix[..], &bytes[..16]);
        // Zero-capacity copy copies nothing and succeeds for a valid built handle.
        // SAFETY: cap 0 means dst is never dereferenced.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(builder, std::ptr::null_mut(), 0) },
            0
        );

        // Load into a fresh builder; restored state snapshots identically.
        let restored = dinoe_sandbox_new();
        assert_ne!(restored, 0);
        // SAFETY: bytes is a readable native slice.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(restored, bytes.as_ptr(), bytes.len() as u32) },
            OK
        );
        assert_eq!(dinoe_sandbox_step_limit(restored), 10_000_000.0);
        assert_eq!(slot_error(restored), None);
        let restored_len = dinoe_sandbox_snapshot_len(restored);
        assert_eq!(restored_len, len);
        let mut restored_bytes = vec![0u8; restored_len as usize];
        // SAFETY: writable buffer of exact length.
        assert_eq!(
            unsafe {
                dinoe_sandbox_snapshot_copy(
                    restored,
                    restored_bytes.as_mut_ptr(),
                    restored_len as u32,
                )
            },
            restored_len
        );
        assert_eq!(restored_bytes, bytes);

        // Loaded sandboxes run like originally built ones.
        assert_eq!(dinoe_sandbox_run(restored), STATUS_EXITED);
        assert_eq!(dinoe_sandbox_exit_code(restored), 0);

        // Wrong phases and invalid handles are rejected without touching pointers.
        let error_before = slot_error(builder);
        // SAFETY: all calls below either pass valid buffers or are rejected by prechecks.
        unsafe {
            assert_eq!(
                dinoe_sandbox_load_snapshot(builder, bytes.as_ptr(), bytes.len() as u32),
                ERR_WRONG_PHASE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(builder, std::ptr::null(), 1),
                ERR_WRONG_PHASE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(u32::MAX, bytes.as_ptr(), bytes.len() as u32),
                ERR_INVALID_HANDLE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(u32::MAX, std::ptr::null(), 1),
                ERR_INVALID_HANDLE
            );
            assert_eq!(
                dinoe_sandbox_snapshot_copy(builder, std::ptr::null_mut(), 1),
                ERR_NULL_POINTER
            );
            assert_eq!(
                dinoe_sandbox_snapshot_copy(u32::MAX, std::ptr::null_mut(), 1),
                ERR_INVALID_HANDLE
            );
        }
        assert_eq!(slot_error(builder), error_before);

        let image = dinoe_fsimage_new();
        assert_ne!(image, 0);
        assert_eq!(dinoe_sandbox_snapshot_len(image), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_step_limit(image), -1.0);
        assert_eq!(dinoe_sandbox_snapshot_len(u32::MAX), ERR_INVALID_HANDLE);
        assert_eq!(dinoe_sandbox_step_limit(u32::MAX), -1.0);
        // SAFETY: wrong-phase image handle rejected before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(image, std::ptr::null_mut(), 1) },
            ERR_WRONG_PHASE
        );
        // SAFETY: wrong-phase image handle rejected before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(image, bytes.as_mut_ptr(), 1) },
            ERR_WRONG_PHASE
        );

        let empty_builder = dinoe_sandbox_new();
        assert_ne!(empty_builder, 0);
        assert_eq!(dinoe_sandbox_step_limit(empty_builder), -1.0);
        assert_eq!(dinoe_sandbox_snapshot_len(empty_builder), ERR_WRONG_PHASE);
        assert_eq!(dinoe_sandbox_close(empty_builder), OK);

        // Fresh-handle requirement and pointer validation precedence.
        let non_fresh = dinoe_sandbox_new();
        assert_ne!(non_fresh, 0);
        assert_eq!(dinoe_sandbox_set_uid(non_fresh, 1), OK);
        // SAFETY: bytes is valid readable memory for the call.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(non_fresh, bytes.as_ptr(), bytes.len() as u32) },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(non_fresh).unwrap().contains("fresh"));
        // Fresh check takes precedence over null and oversize checks.
        // SAFETY: null with nonzero length is rejected before dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(non_fresh, std::ptr::null(), 1) },
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(dinoe_sandbox_close(non_fresh), OK);
        // SAFETY: closed handle rejected before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(non_fresh, std::ptr::null(), 1) },
            ERR_INVALID_HANDLE
        );

        let fresh = dinoe_sandbox_new();
        assert_ne!(fresh, 0);
        // Null pointer with nonzero length returns ERR_NULL_POINTER.
        // SAFETY: null with nonzero length must be rejected before dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, std::ptr::null(), 1) },
            ERR_NULL_POINTER
        );
        // Oversize input is rejected before any pointer read (oversize beats null).
        // SAFETY: rejected by length check before pointer dereference.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, std::ptr::null(), u32::MAX) },
            ERR_INVALID_ARGUMENT
        );
        // Corrupt bytes fail with a descriptive error slot; the builder stays
        // fresh and a retry with valid bytes succeeds and clears the error.
        let mut corrupt = bytes.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        // SAFETY: corrupt is a valid readable slice.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, corrupt.as_ptr(), corrupt.len() as u32) },
            ERR_INVALID_ARGUMENT
        );
        assert!(slot_error(fresh).is_some());
        assert_eq!(dinoe_sandbox_step_limit(fresh), -1.0);
        // SAFETY: bytes is a valid readable slice.
        assert_eq!(
            unsafe { dinoe_sandbox_load_snapshot(fresh, bytes.as_ptr(), bytes.len() as u32) },
            OK
        );
        assert_eq!(slot_error(fresh), None);
        assert_eq!(dinoe_sandbox_step_limit(fresh), 10_000_000.0);
        assert_eq!(dinoe_sandbox_close(fresh), OK);

        // Live network state makes snapshot encoding fail with ERR_SNAPSHOT and
        // stores the artifact error in the slot.
        const NETWAIT: &[u8] = include_bytes!("../../../guest/fixtures/netwait.elf");
        let net = dinoe_sandbox_new();
        assert_ne!(net, 0);
        let host = b"127.0.0.1";
        // SAFETY: valid slices for the calls below.
        unsafe {
            assert_eq!(
                dinoe_sandbox_set_program(net, NETWAIT.as_ptr(), NETWAIT.len() as u32),
                OK
            );
            assert_eq!(
                dinoe_sandbox_add_net_allow(net, host.as_ptr(), host.len() as u32, 8080),
                OK
            );
        }
        assert_eq!(dinoe_sandbox_build(net), OK);
        assert_eq!(dinoe_sandbox_run(net), STATUS_NETWORK_WAIT);
        assert_eq!(dinoe_sandbox_snapshot_len(net), ERR_SNAPSHOT);
        assert!(
            slot_error(net)
                .unwrap()
                .to_ascii_lowercase()
                .contains("network")
        );
        let mut dst = vec![0u8; 64];
        // SAFETY: dst is writable for 64 bytes.
        assert_eq!(
            unsafe { dinoe_sandbox_snapshot_copy(net, dst.as_mut_ptr(), 64) },
            ERR_SNAPSHOT
        );
        assert!(slot_error(net).is_some());
        assert_eq!(dinoe_sandbox_close(net), OK);

        assert_eq!(dinoe_sandbox_close(builder), OK);
        assert_eq!(dinoe_sandbox_close(restored), OK);
        assert_eq!(dinoe_sandbox_close(image), OK);
    }
}
