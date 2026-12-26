//! Phase 0 deterministic hostile-call corpus for the WASM C ABI.
//!
//! These tests stay within the documented host safety contract: slices passed
//! to pointer-taking entrypoints are always valid native allocations unless the
//! test is explicitly checking the null-pointer guard (where len > 0 and the
//! implementation must reject before dereferencing). They assert invalid or
//! closed handles fail closed, null pointers are rejected, invalid UTF-8 is
//! rejected, and no entrypoint panics on hostile scalar arguments.

use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }
}

fn no_panic<T>(label: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".to_string());
        format!("{label}: {message}")
    })
}

#[test]
fn ffi_null_pointers_invalid_handles_and_lifecycle_fail_closed() {
    assert_eq!(dinoe_abi_version(), DINOE_WASM_ABI_VERSION);

    // Allocation/free edges (zero length and nontrivial buffer round-trip).
    let zero = dinoe_alloc(0);
    // SAFETY: zero-length allocation must be freed with the same length.
    unsafe { dinoe_free(zero, 0) };
    let ptr = dinoe_alloc(64);
    assert!(!ptr.is_null());
    // SAFETY: memory was initialized zeroed by dinoe_alloc(64).
    let slice = unsafe { std::slice::from_raw_parts(ptr, 64) };
    assert!(slice.iter().all(|b| *b == 0));
    // SAFETY: pointer/length pair matches dinoe_alloc(64).
    unsafe { dinoe_free(ptr, 64) };

    let hello = include_bytes!("../../../guest/fixtures/hello.elf");
    let valid = b"valid";

    // Invalid handles on scalar-only entrypoints.
    assert_eq!(dinoe_sandbox_set_uid(u32::MAX, 0), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_set_gid(u32::MAX, 0), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_add_group(u32::MAX, 0), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_build(u32::MAX), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_run(u32::MAX), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_close(u32::MAX), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_close(0), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_set_max_steps(u32::MAX, 1), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_set_seed(u32::MAX, 1, 2), ERR_INVALID_HANDLE);
    assert_eq!(
        dinoe_sandbox_set_max_output_bytes(u32::MAX, 1),
        ERR_INVALID_HANDLE
    );
    assert_eq!(dinoe_sandbox_stdout_len(u32::MAX), -1);
    assert_eq!(dinoe_sandbox_stderr_len(u32::MAX), -1);
    assert_eq!(dinoe_sandbox_error_len(u32::MAX), -1);
    assert_eq!(dinoe_sandbox_network_pending_len(u32::MAX), -1);
    assert_eq!(dinoe_sandbox_run_steps(u32::MAX, 1), ERR_INVALID_HANDLE);
    assert_eq!(
        dinoe_sandbox_attach_tty(u32::MAX, 24, 80),
        ERR_INVALID_HANDLE
    );
    assert_eq!(dinoe_sandbox_tty_close_input(u32::MAX), ERR_INVALID_HANDLE);
    assert_eq!(
        dinoe_sandbox_tty_resize(u32::MAX, 24, 80),
        ERR_INVALID_HANDLE
    );
    // SAFETY: null with len 0 / invalid handle is rejected before dereference.
    unsafe {
        assert_eq!(
            dinoe_sandbox_tty_read(u32::MAX, std::ptr::null_mut(), 1),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_tty_write(u32::MAX, valid.as_ptr(), 5),
            ERR_INVALID_HANDLE
        );
    }
    // SAFETY: all pointers below are either null with len > 0 (must be rejected
    // before dereference) or valid slices; handles are invalid.
    let null = std::ptr::null::<u8>();
    // SAFETY: null with nonzero length must be rejected.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(u32::MAX, valid.as_ptr(), 5),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_add_arg(u32::MAX, valid.as_ptr(), 5),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_set_program(u32::MAX, null, 1),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_network_complete(u32::MAX, valid.as_ptr(), 5),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_network_pending_copy(u32::MAX, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(
            dinoe_sandbox_stdout_copy(u32::MAX, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(
            dinoe_sandbox_stderr_copy(u32::MAX, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(
            dinoe_sandbox_error_copy(u32::MAX, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(
            dinoe_sandbox_filesystem_copy(u32::MAX, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(dinoe_fsimage_load(null, 1), 0);
        assert_eq!(dinoe_fsimage_load(valid.as_ptr(), 5), 0);
        assert_eq!(
            dinoe_fsimage_encoded_copy(u32::MAX, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(dinoe_fsimage_file_len(u32::MAX, valid.as_ptr(), 5), -1);
        assert_eq!(
            dinoe_fsimage_file_copy(u32::MAX, valid.as_ptr(), 5, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(
            dinoe_fsimage_add_file(u32::MAX, valid.as_ptr(), 5, valid.as_ptr(), 5),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_fsimage_add_dir(u32::MAX, valid.as_ptr(), 5),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_fsimage_add_default_devices(u32::MAX),
            ERR_INVALID_HANDLE
        );
    }

    let builder = dinoe_sandbox_new();
    assert_ne!(builder, 0);
    assert_eq!(dinoe_sandbox_error_len(builder), -1);
    assert_eq!(dinoe_sandbox_stdout_len(builder), -1);

    // Wrong-phase calls on a builder handle fail with ERR_WRONG_PHASE instead of panicking.
    // SAFETY: valid pointers for the duration of the call.
    unsafe {
        assert_eq!(
            dinoe_fsimage_add_file(builder, valid.as_ptr(), 5, valid.as_ptr(), 5),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_fsimage_add_dir(builder, valid.as_ptr(), 5),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_fsimage_file_len(builder, valid.as_ptr(), 5),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_fsimage_encoded_copy(builder, std::ptr::null_mut(), 1),
            -1
        );
        assert_eq!(dinoe_fsimage_add_default_devices(builder), ERR_WRONG_PHASE);
        assert_eq!(
            dinoe_sandbox_filesystem_copy(builder, std::ptr::null_mut(), 1),
            -1
        );
    }

    // Null-pointer rejection on every builder setter that takes a buffer.
    // SAFETY: null with len > 0 must be rejected before dereference; valid
    // buffers are used for the paired argument where required.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(builder, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(dinoe_sandbox_add_arg(builder, null, 1), ERR_NULL_POINTER);
        assert_eq!(dinoe_sandbox_set_stdin(builder, null, 1), ERR_NULL_POINTER);
        assert_eq!(
            dinoe_sandbox_add_file(builder, null, 1, valid.as_ptr(), 5),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_file(builder, valid.as_ptr(), 5, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_file_with_mode(builder, null, 1, valid.as_ptr(), 5, 0o644),
            ERR_NULL_POINTER
        );
        assert_eq!(dinoe_sandbox_add_dir(builder, null, 1), ERR_NULL_POINTER);
        assert_eq!(
            dinoe_sandbox_add_dir_with_mode(builder, null, 1, 0o755),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_char_device(builder, null, 1, 1, 3),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_char_device_with_mode(builder, null, 1, 1, 3, 0o666),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_symlink(builder, null, 1, valid.as_ptr(), 5),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_symlink(builder, valid.as_ptr(), 5, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_set_program_name(builder, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_env(builder, null, 1, valid.as_ptr(), 5),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_env(builder, valid.as_ptr(), 5, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_set_filesystem(builder, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_net_allow(builder, null, 1, 80),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_net_allow_udp(builder, null, 1, 53),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_net_allow_tcp_inbound(builder, null, 1, 8080),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_add_net_allow_udp_inbound(builder, null, 1, 8080),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_network_complete(builder, null, 1),
            ERR_WRONG_PHASE
        );
    }

    // Invalid UTF-8 is rejected (not panicked/UB) for string arguments.
    // SAFETY: pointer/length pairs reference live local arrays.
    unsafe {
        let bad = [0xffu8, 0xfe];
        assert_eq!(
            dinoe_sandbox_add_arg(builder, bad.as_ptr(), 2),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            dinoe_sandbox_set_program_name(builder, bad.as_ptr(), 2),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            dinoe_sandbox_add_env(builder, bad.as_ptr(), 2, valid.as_ptr(), 5),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            dinoe_sandbox_add_env(builder, valid.as_ptr(), 5, bad.as_ptr(), 2),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            dinoe_sandbox_add_file(builder, bad.as_ptr(), 2, valid.as_ptr(), 5),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            dinoe_sandbox_add_net_allow(builder, bad.as_ptr(), 2, 80),
            ERR_INVALID_ARGUMENT
        );
    }

    // A normal build/run reaches exit 0; output copy guards then see nonempty output.
    // SAFETY: valid pointers and live valid slice for the call.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(builder, hello.as_ptr(), hello.len() as u32),
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        assert_eq!(
            dinoe_sandbox_network_complete(builder, null, 1),
            ERR_NULL_POINTER
        );
        assert_eq!(dinoe_sandbox_run(builder), STATUS_EXITED);
        assert_eq!(dinoe_sandbox_exit_code(builder), 0);
        let len = dinoe_sandbox_stdout_len(builder);
        assert_eq!(len, b"hello from dinoe\n".len() as i32);
        assert_eq!(
            dinoe_sandbox_stdout_copy(builder, std::ptr::null_mut(), 1),
            ERR_NULL_POINTER
        );
        let mut out = [0u8; 6];
        assert_eq!(
            dinoe_sandbox_stdout_copy(builder, out.as_mut_ptr(), out.len() as u32),
            6
        );
        assert_eq!(&out, b"hello ");
        // Builder-phase mutations after build are wrong phase.
        assert_eq!(
            dinoe_sandbox_add_arg(builder, valid.as_ptr(), 5),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_sandbox_set_program(builder, hello.as_ptr(), hello.len() as u32),
            ERR_WRONG_PHASE
        );
    }
    // Fork returns a new independent handle; closing both independently is idempotent-safe.
    let forked = dinoe_sandbox_fork(builder);
    assert_ne!(forked, 0);
    assert_eq!(dinoe_sandbox_close(forked), OK);
    assert_eq!(dinoe_sandbox_close(forked), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_close(builder), OK);
    assert_eq!(dinoe_sandbox_close(builder), ERR_INVALID_HANDLE);
    // SAFETY: closed handle with valid pointer must be rejected.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(builder, hello.as_ptr(), hello.len() as u32),
            ERR_INVALID_HANDLE
        );
    }
}

#[test]
fn ffi_random_hostile_scalar_calls_never_panic() {
    let mut rng = Rng::new(0x0ff1_2026_1225);
    let mut failures = Vec::new();
    let valid = b"127.0.0.1";
    let empty: &[u8] = &[];
    for case in 0..800usize {
        let raw_handle = rng.next_u64() as u32;
        // Keep random calls away from active handles created by concurrently
        // running unit tests; every other value is an invalid/exhausted handle.
        let handle = if raw_handle <= 4096 {
            0xdead_beef
        } else {
            raw_handle
        };
        let a = rng.next_u64() as u32;
        let b = rng.next_u64() as u32;
        let c = rng.next_u64() as u32;
        let outcome = no_panic(&format!("ffi random case {case}"), || {
            match rng.below(28) {
                0 => {
                    let _ = dinoe_sandbox_close(handle);
                }
                1 => {
                    let _ = dinoe_sandbox_set_uid(handle, a);
                }
                2 => {
                    let _ = dinoe_sandbox_set_gid(handle, a);
                }
                3 => {
                    let _ = dinoe_sandbox_add_group(handle, a);
                }
                4 => {
                    let _ = dinoe_sandbox_set_max_steps(handle, a);
                }
                5 => {
                    let _ = dinoe_sandbox_set_seed(handle, a, b);
                }
                6 => {
                    let _ = dinoe_sandbox_set_max_output_bytes(handle, a);
                }
                7 => {
                    let _ = dinoe_sandbox_build(handle);
                }
                8 => {
                    let _ = dinoe_sandbox_run(handle);
                }
                9 => {
                    let _ = dinoe_sandbox_run_steps(handle, a);
                }
                10 => {
                    let _ = dinoe_sandbox_fork(handle);
                }
                11 => {
                    let _ = dinoe_sandbox_next_wait_timeout_ns(handle);
                }
                12 => {
                    let _ = dinoe_sandbox_expire_next_deadline(handle);
                }
                13 => {
                    let _ = dinoe_sandbox_steps(handle);
                }
                14 => {
                    let _ = dinoe_sandbox_exit_code(handle);
                }
                15 => {
                    let _ = dinoe_sandbox_fault_kind(handle);
                }
                16 => {
                    let _ = dinoe_sandbox_fault_pc(handle);
                }
                17 => {
                    let _ = dinoe_sandbox_fault_signal(handle);
                }
                18 => {
                    let _ = dinoe_sandbox_fault_address(handle);
                }
                19 => {
                    let _ = dinoe_sandbox_stdout_len(handle);
                }
                20 => {
                    let _ = dinoe_sandbox_unsupported_count(handle);
                }
                21 => {
                    // SAFETY: `valid`/`empty` are live slices; `a`/`b` are scalars
                    // and null/zero combinations stay inside the host contract.
                    unsafe {
                        let _ =
                            dinoe_sandbox_set_program(handle, valid.as_ptr(), valid.len() as u32);
                        let _ = dinoe_sandbox_add_arg(handle, empty.as_ptr(), 0);
                        let _ = dinoe_sandbox_add_net_allow(
                            handle,
                            valid.as_ptr(),
                            valid.len() as u32,
                            a,
                        );
                    }
                }
                22 => {
                    // SAFETY: null with len == 0 is explicitly accepted by the ABI.
                    unsafe {
                        let _ = dinoe_sandbox_set_stdin(handle, std::ptr::null(), 0);
                        let _ = dinoe_sandbox_network_complete(handle, std::ptr::null(), 0);
                    }
                }
                23 => {
                    // SAFETY: `c` is a scalar device mode/spec; null path with 0 len is accepted.
                    unsafe {
                        if handle == 0 {
                            let _ =
                                dinoe_sandbox_add_char_device(handle, std::ptr::null(), 0, a, b);
                        } else {
                            let _ = dinoe_sandbox_add_char_device_with_mode(
                                handle,
                                std::ptr::null(),
                                0,
                                a,
                                b,
                                c,
                            );
                        }
                    }
                }
                24 => {
                    let _ = dinoe_sandbox_snapshot_len(handle);
                }
                25 => {
                    // SAFETY: random handles are invalid/exhausted, so the
                    // snapshot copy precheck rejects before any pointer read.
                    unsafe {
                        let _ = dinoe_sandbox_snapshot_copy(handle, std::ptr::null_mut(), a);
                    }
                }
                26 => {
                    // SAFETY: random handles are invalid/exhausted, so the
                    // snapshot load precheck rejects before any pointer read.
                    unsafe {
                        let _ = dinoe_sandbox_load_snapshot(handle, std::ptr::null(), a);
                    }
                }
                _ => {
                    let _ = dinoe_sandbox_step_limit(handle);
                }
            }
        });
        if let Err(message) = outcome {
            failures.push(message);
        }
    }
    assert!(
        failures.is_empty(),
        "FFI random-call panics:\n{}",
        failures.join("\n")
    );
}

#[test]
fn ffi_prechecks_handle_phase_before_pointer_reads_and_clears_stale_errors() {
    let hello = include_bytes!("../../../guest/fixtures/hello.elf");
    let valid = b"x";

    // Wrong-phase / invalid-handle checks take precedence over pointer validity
    // and must not read or validate caller buffers.
    let builder = dinoe_sandbox_new();
    let image = dinoe_fsimage_new();
    assert_ne!(builder, 0);
    assert_ne!(image, 0);
    // SAFETY: null with len 1 would be rejected if read; phase/handle must win.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(u32::MAX, std::ptr::null(), 1),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_set_filesystem(u32::MAX, std::ptr::null(), u32::MAX),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_fsimage_add_file(image, std::ptr::null(), 1, std::ptr::null(), 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_fsimage_add_file(builder, std::ptr::null(), 1, std::ptr::null(), 1),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_sandbox_add_file(builder, std::ptr::null(), 1, std::ptr::null(), 1),
            ERR_NULL_POINTER
        );
        // Oversized OCI layer length on a wrong-phase handle reports phase.
        let media = b"application/vnd.oci.image.layer.v1.tar";
        let diff = b"sha256:0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(
            dinoe_fsimage_apply_oci_layer(
                builder,
                std::ptr::null(),
                1,
                std::ptr::null(),
                u32::MAX,
                std::ptr::null(),
                1
            ),
            ERR_WRONG_PHASE
        );
        // Valid image handle: media/diff are read, oversized length returns
        // ERR_INVALID_ARGUMENT without touching the error slot.
        assert_eq!(
            dinoe_fsimage_apply_oci_layer(
                image,
                media.as_ptr(),
                media.len() as u32,
                std::ptr::null(),
                u32::MAX,
                diff.as_ptr(),
                diff.len() as u32,
            ),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(dinoe_sandbox_error_len(image), -1);
        // Trigger an engine error in the slot, then confirm oversized-length
        // precheck leaves the existing slot untouched.
        let bogus = b"not-a-tar";
        assert_eq!(
            dinoe_fsimage_apply_oci_layer(
                image,
                media.as_ptr(),
                media.len() as u32,
                bogus.as_ptr(),
                bogus.len() as u32,
                diff.as_ptr(),
                diff.len() as u32,
            ),
            ERR_INVALID_ARGUMENT
        );
        let error_len = dinoe_sandbox_error_len(image);
        assert!(error_len > 0);
        assert_eq!(
            dinoe_fsimage_apply_oci_layer(
                image,
                media.as_ptr(),
                media.len() as u32,
                std::ptr::null(),
                u32::MAX,
                diff.as_ptr(),
                diff.len() as u32,
            ),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(dinoe_sandbox_error_len(image), error_len);
    }
    assert_eq!(dinoe_sandbox_close(image), OK);

    // Built sandbox error-slot clearing on later successful calls.
    // SAFETY: valid pointer/length pairs for the calls below.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(builder, hello.as_ptr(), hello.len() as u32),
            OK
        );
        assert_eq!(dinoe_sandbox_build(builder), OK);
        // Invalid completion sets the error slot.
        assert_eq!(
            dinoe_sandbox_network_complete(builder, valid.as_ptr(), valid.len() as u32),
            ERR_NETWORK
        );
        assert!(dinoe_sandbox_error_len(builder) > 0);
        // Successful set_stdin clears the stale error.
        assert_eq!(
            dinoe_sandbox_set_stdin(builder, valid.as_ptr(), valid.len() as u32),
            OK
        );
        assert_eq!(dinoe_sandbox_error_len(builder), -1);
        // Trigger again, then expire_next_deadline success also clears it.
        assert_eq!(
            dinoe_sandbox_network_complete(builder, valid.as_ptr(), valid.len() as u32),
            ERR_NETWORK
        );
        assert!(dinoe_sandbox_error_len(builder) > 0);
        let expired = dinoe_sandbox_expire_next_deadline(builder);
        assert!(expired == 0 || expired == 1);
        assert_eq!(dinoe_sandbox_error_len(builder), -1);
        // network_pending_len success clears the slot too.
        assert_eq!(
            dinoe_sandbox_network_complete(builder, valid.as_ptr(), valid.len() as u32),
            ERR_NETWORK
        );
        assert!(dinoe_sandbox_error_len(builder) > 0);
        let len = dinoe_sandbox_network_pending_len(builder);
        assert!(len >= 0);
        assert_eq!(dinoe_sandbox_error_len(builder), -1);
    }
    assert_eq!(dinoe_sandbox_close(builder), OK);
}

#[test]
fn ffi_snapshot_exports_fail_closed_on_handles_pointers_phases_and_non_fresh_builders() {
    let hello = include_bytes!("../../../guest/fixtures/hello.elf");
    let builder = dinoe_sandbox_new();
    let image = dinoe_fsimage_new();
    assert_ne!(builder, 0);
    assert_ne!(image, 0);

    // Invalid handles on every new snapshot entrypoint.
    for handle in [0, u32::MAX] {
        assert_eq!(dinoe_sandbox_snapshot_len(handle), ERR_INVALID_HANDLE);
        assert_eq!(dinoe_sandbox_step_limit(handle), -1.0);
        // SAFETY: invalid handle is rejected before any pointer access.
        unsafe {
            assert_eq!(
                dinoe_sandbox_snapshot_copy(handle, std::ptr::null_mut(), 1),
                ERR_INVALID_HANDLE
            );
            assert_eq!(
                dinoe_sandbox_load_snapshot(handle, std::ptr::null(), 1),
                ERR_INVALID_HANDLE
            );
        }
    }

    // Wrong-phase builder/image calls reject pointer inputs and report no budget.
    assert_eq!(dinoe_sandbox_snapshot_len(builder), ERR_WRONG_PHASE);
    assert_eq!(dinoe_sandbox_step_limit(builder), -1.0);
    assert_eq!(dinoe_sandbox_snapshot_len(image), ERR_WRONG_PHASE);
    assert_eq!(dinoe_sandbox_step_limit(image), -1.0);
    // SAFETY: wrong-phase handles are rejected before any pointer access.
    unsafe {
        assert_eq!(
            dinoe_sandbox_snapshot_copy(builder, std::ptr::null_mut(), 1),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_sandbox_snapshot_copy(image, std::ptr::null_mut(), 1),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_sandbox_load_snapshot(image, std::ptr::null(), 1),
            ERR_WRONG_PHASE
        );
    }
    assert_eq!(dinoe_sandbox_error_len(builder), -1);
    assert_eq!(dinoe_sandbox_error_len(image), -1);

    // Non-fresh builder is rejected before pointer and oversize checks.
    assert_eq!(dinoe_sandbox_set_uid(builder, 7), OK);
    // SAFETY: null with nonzero length is never dereferenced on rejection.
    unsafe {
        assert_eq!(
            dinoe_sandbox_load_snapshot(builder, std::ptr::null(), 1),
            ERR_INVALID_ARGUMENT
        );
    }
    let error_len = dinoe_sandbox_error_len(builder);
    assert!(error_len > 0);
    let mut message = vec![0u8; error_len as usize];
    // SAFETY: message is writable for error_len bytes.
    assert_eq!(
        unsafe { dinoe_sandbox_error_copy(builder, message.as_mut_ptr(), error_len as u32) },
        error_len
    );
    let message = String::from_utf8(message).unwrap();
    assert!(message.contains("fresh"), "{message}");
    // SAFETY: null with oversize length would trip the size precheck if the
    // fresh precheck did not win first; either way it fails closed.
    assert_eq!(
        unsafe { dinoe_sandbox_load_snapshot(builder, std::ptr::null(), u32::MAX) },
        ERR_INVALID_ARGUMENT
    );
    // Wrong-phase snapshot queries leave the stored fresh-builder error intact.
    let stale_len = dinoe_sandbox_error_len(builder);
    assert_eq!(dinoe_sandbox_snapshot_len(builder), ERR_WRONG_PHASE);
    assert_eq!(dinoe_sandbox_error_len(builder), stale_len);
    assert_eq!(dinoe_sandbox_close(builder), OK);
    // Closed handles fail closed on every new entrypoint.
    assert_eq!(dinoe_sandbox_snapshot_len(builder), ERR_INVALID_HANDLE);
    assert_eq!(dinoe_sandbox_step_limit(builder), -1.0);
    // SAFETY: closed handle rejected before pointer access.
    unsafe {
        assert_eq!(
            dinoe_sandbox_snapshot_copy(builder, std::ptr::null_mut(), 1),
            ERR_INVALID_HANDLE
        );
        assert_eq!(
            dinoe_sandbox_load_snapshot(builder, hello.as_ptr(), hello.len() as u32),
            ERR_INVALID_HANDLE
        );
    }
    // Trigger an image error, then confirm wrong-phase snapshot entrypoints do
    // not read pointers or overwrite the stored error slot.
    // SAFETY: valid slices and an image handle; mode 0o10000 is rejected.
    assert_eq!(
        unsafe {
            dinoe_fsimage_add_file_with_mode(image, b"/bad".as_ptr(), 4, b"x".as_ptr(), 1, 0o10000)
        },
        ERR_INVALID_ARGUMENT
    );
    let image_error_len = dinoe_sandbox_error_len(image);
    assert!(image_error_len > 0);
    assert_eq!(dinoe_sandbox_snapshot_len(image), ERR_WRONG_PHASE);
    // SAFETY: wrong-phase image is rejected before any pointer access.
    unsafe {
        assert_eq!(
            dinoe_sandbox_snapshot_copy(image, std::ptr::null_mut(), 1),
            ERR_WRONG_PHASE
        );
        assert_eq!(
            dinoe_sandbox_load_snapshot(image, std::ptr::null(), 1),
            ERR_WRONG_PHASE
        );
    }
    assert_eq!(dinoe_sandbox_error_len(image), image_error_len);
    assert_eq!(dinoe_sandbox_close(image), OK);

    // Fresh builder: null pointer / oversize checks fail closed and a built
    // sandbox rejects null copy destinations without corrupting its error slot.
    let fresh = dinoe_sandbox_new();
    assert_ne!(fresh, 0);
    assert_eq!(dinoe_sandbox_snapshot_len(fresh), ERR_WRONG_PHASE);
    // SAFETY: null with nonzero length must be rejected before dereference.
    unsafe {
        assert_eq!(
            dinoe_sandbox_load_snapshot(fresh, std::ptr::null(), 1),
            ERR_NULL_POINTER
        );
        assert_eq!(
            dinoe_sandbox_load_snapshot(fresh, std::ptr::null(), u32::MAX),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            dinoe_sandbox_set_program(fresh, hello.as_ptr(), hello.len() as u32),
            OK
        );
    }
    assert_eq!(dinoe_sandbox_build(fresh), OK);
    // Trigger a stale error; pointer/wrong-phase rejections on the built handle
    // must fail closed without clearing or overwriting the stored error.
    // SAFETY: valid one-byte slice on a built handle.
    assert_eq!(
        unsafe { dinoe_sandbox_network_complete(fresh, b"x".as_ptr(), 1) },
        ERR_NETWORK
    );
    let stale_len = dinoe_sandbox_error_len(fresh);
    assert!(stale_len > 0);
    // SAFETY: null destination with nonzero cap fails closed before any copy.
    assert_eq!(
        unsafe { dinoe_sandbox_snapshot_copy(fresh, std::ptr::null_mut(), 1) },
        ERR_NULL_POINTER
    );
    assert_eq!(dinoe_sandbox_error_len(fresh), stale_len);
    // SAFETY: malformed artifact bytes on a built handle report wrong phase
    // before any pointer read or artifact decoding.
    assert_eq!(
        unsafe { dinoe_sandbox_load_snapshot(fresh, b"x".as_ptr(), 1) },
        ERR_WRONG_PHASE
    );
    assert_eq!(dinoe_sandbox_error_len(fresh), stale_len);
    assert_eq!(dinoe_sandbox_close(fresh), OK);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "1 MiB artifact encode/restore exceeds Miri budget; pointer/phase/error checks run in ffi_snapshot_exports_fail_closed_on_handles_pointers_phases_and_non_fresh_builders"
)]
fn ffi_snapshot_export_success_roundtrip() {
    let hello = include_bytes!("../../../guest/fixtures/hello.elf");
    let fresh = dinoe_sandbox_new();
    assert_ne!(fresh, 0);
    // SAFETY: valid slice and fresh builder handle.
    assert_eq!(
        unsafe { dinoe_sandbox_set_program(fresh, hello.as_ptr(), hello.len() as u32) },
        OK
    );
    assert_eq!(dinoe_sandbox_build(fresh), OK);
    // Trigger a stale error, then confirm snapshot length success clears it.
    // SAFETY: valid one-byte slice on a built handle.
    assert_eq!(
        unsafe { dinoe_sandbox_network_complete(fresh, b"x".as_ptr(), 1) },
        ERR_NETWORK
    );
    assert!(dinoe_sandbox_error_len(fresh) > 0);
    let len = dinoe_sandbox_snapshot_len(fresh);
    assert!(len > 0);
    assert_eq!(dinoe_sandbox_error_len(fresh), -1);
    // SAFETY: null destination with nonzero cap fails closed before any copy.
    assert_eq!(
        unsafe { dinoe_sandbox_snapshot_copy(fresh, std::ptr::null_mut(), 1) },
        ERR_NULL_POINTER
    );
    let mut artifact = vec![0u8; len as usize];
    // SAFETY: artifact is writable for `len` bytes.
    assert_eq!(
        unsafe { dinoe_sandbox_snapshot_copy(fresh, artifact.as_mut_ptr(), len as u32) },
        len
    );
    assert!(artifact.starts_with(b"DINOSNAP"));
    assert_eq!(dinoe_sandbox_error_len(fresh), -1);
    assert_eq!(dinoe_sandbox_close(fresh), OK);

    let restored = dinoe_sandbox_new();
    assert_ne!(restored, 0);
    // SAFETY: artifact is a valid readable slice and restored is a fresh builder.
    assert_eq!(
        unsafe { dinoe_sandbox_load_snapshot(restored, artifact.as_ptr(), artifact.len() as u32) },
        OK
    );
    assert_eq!(dinoe_sandbox_step_limit(restored), 10_000_000.0);
    // SAFETY: valid artifact bytes on a built handle report wrong phase.
    assert_eq!(
        unsafe { dinoe_sandbox_load_snapshot(restored, artifact.as_ptr(), artifact.len() as u32) },
        ERR_WRONG_PHASE
    );
    assert_eq!(dinoe_sandbox_close(restored), OK);
}

#[test]
fn tty_abi_session_roundtrip_status_resize_and_errors() {
    let ptytool = include_bytes!("../../../guest/fixtures/ptytool.elf");
    let builder = dinoe_sandbox_new();
    assert_ne!(builder, 0);
    // SAFETY: valid slices and live builder handle.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(builder, ptytool.as_ptr(), ptytool.len() as u32),
            OK
        );
        assert_eq!(dinoe_sandbox_add_arg(builder, b"host".as_ptr(), 4), OK);
    }
    assert_eq!(dinoe_sandbox_attach_tty(builder, 24, 80), OK);
    // SAFETY: valid pointer/length and live builder handle.
    assert_eq!(
        unsafe { dinoe_sandbox_tty_write(builder, ptytool.as_ptr(), 1) },
        ERR_WRONG_PHASE
    );
    assert_eq!(dinoe_sandbox_tty_close_input(builder), ERR_WRONG_PHASE);
    assert_eq!(dinoe_sandbox_tty_resize(builder, 24, 80), ERR_WRONG_PHASE);
    assert_eq!(dinoe_sandbox_build(builder), OK);
    assert_eq!(dinoe_sandbox_attach_tty(builder, 24, 80), ERR_WRONG_PHASE);

    let run_until_wait = |handle: u32, out: &mut Vec<u8>| -> i32 {
        loop {
            let status = dinoe_sandbox_run_steps(handle, 100_000);
            let mut buffer = [0u8; 4096];
            loop {
                // SAFETY: buffer is valid for its full length.
                let read = unsafe {
                    dinoe_sandbox_tty_read(handle, buffer.as_mut_ptr(), buffer.len() as u32)
                };
                if read <= 0 {
                    assert_eq!(read, 0, "tty read error {read}");
                    break;
                }
                out.extend_from_slice(&buffer[..read as usize]);
            }
            if status != 1 {
                return status;
            }
        }
    };
    let mut out = Vec::new();
    assert_eq!(run_until_wait(builder, &mut out), STATUS_PTY_WAIT);
    assert_eq!(
        String::from_utf8(out.clone()).unwrap(),
        "ready tty=1 rows=24 cols=80\r\n> "
    );

    out.clear();
    // SAFETY: valid input slice and live sandbox handle.
    let accepted = unsafe { dinoe_sandbox_tty_write(builder, b"hello\n".as_ptr(), 6) };
    assert_eq!(accepted, 6);
    assert_eq!(run_until_wait(builder, &mut out), STATUS_PTY_WAIT);
    assert_eq!(
        String::from_utf8(out.clone()).unwrap(),
        "hello\r\nline:hello\r\n> "
    );

    assert_eq!(dinoe_sandbox_tty_resize(builder, 40, 100), OK);
    out.clear();
    assert_eq!(run_until_wait(builder, &mut out), STATUS_PTY_WAIT);
    let text = String::from_utf8(out.clone()).unwrap();
    assert!(text.contains("winch rows=40 cols=100\r\n"), "{text:?}");

    out.clear();
    // SAFETY: valid input slice and live handle.
    assert_eq!(
        unsafe { dinoe_sandbox_tty_write(builder, b"\x03".as_ptr(), 1) },
        1
    );
    assert_eq!(run_until_wait(builder, &mut out), STATUS_PTY_WAIT);
    let text = String::from_utf8(out.clone()).unwrap();
    assert!(text.contains("sigint\r\n"), "{text:?}");

    assert_eq!(dinoe_sandbox_tty_close_input(builder), OK);
    loop {
        let status = dinoe_sandbox_run_steps(builder, 100_000);
        if status == STATUS_EXITED {
            break;
        }
        assert_eq!(status, 1, "expected step limit then exit, got {status}");
    }
    assert_eq!(dinoe_sandbox_exit_code(builder), 0);
    // SAFETY: live handle; null destination with nonzero cap fails closed.
    unsafe {
        assert_eq!(
            dinoe_sandbox_tty_read(builder, std::ptr::null_mut(), 8),
            ERR_NULL_POINTER
        );
    }
    assert_eq!(
        dinoe_sandbox_attach_tty(builder, 70_000, 80),
        ERR_WRONG_PHASE
    );
    assert_eq!(
        dinoe_sandbox_tty_resize(builder, 70_000, 80),
        ERR_INVALID_ARGUMENT
    );
    let invalid_builder = dinoe_sandbox_new();
    assert_ne!(invalid_builder, 0);
    assert_eq!(
        dinoe_sandbox_attach_tty(invalid_builder, 70_000, 80),
        ERR_INVALID_ARGUMENT
    );
    assert_eq!(dinoe_sandbox_close(invalid_builder), OK);
    assert_eq!(dinoe_sandbox_close(builder), OK);

    // TTY methods fail cleanly on a sandbox built without a terminal.
    let no_tty = dinoe_sandbox_new();
    // SAFETY: valid slices.
    unsafe {
        assert_eq!(
            dinoe_sandbox_set_program(no_tty, ptytool.as_ptr(), ptytool.len() as u32),
            OK
        );
        assert_eq!(dinoe_sandbox_add_arg(no_tty, b"host".as_ptr(), 4), OK);
    }
    assert_eq!(dinoe_sandbox_build(no_tty), OK);
    // SAFETY: valid pointer/length for the call.
    assert_eq!(
        unsafe { dinoe_sandbox_tty_write(no_tty, b"x".as_ptr(), 1) },
        ERR_TTY
    );
    assert_eq!(dinoe_sandbox_tty_close_input(no_tty), ERR_TTY);
    assert_eq!(dinoe_sandbox_tty_resize(no_tty, 24, 80), ERR_TTY);
    // SAFETY: non-zero cap with a valid writable buffer; no-tty fails closed.
    unsafe {
        let mut byte = 0u8;
        assert_eq!(dinoe_sandbox_tty_read(no_tty, &mut byte, 1), ERR_TTY);
        assert_eq!(
            dinoe_sandbox_tty_read(no_tty, std::ptr::null_mut(), 0),
            ERR_TTY
        );
    }
    assert_eq!(dinoe_sandbox_close(no_tty), OK);
}
