use dinoe_core::{Limits, MAX_ENCODED_FILESYSTEM_BYTES};

#[test]
fn default_limits_support_pinned_template_userlands_with_finite_bounds() {
    let limits = Limits::default();
    assert_eq!(limits.max_guest_pages, 32_768);
    assert_eq!(limits.max_output_bytes, 4 * 1024 * 1024);
    assert_eq!(limits.max_fs_bytes, 128 * 1024 * 1024);
    assert_eq!(limits.max_file_bytes, 32 * 1024 * 1024);
    assert_eq!(limits.max_files, 16_384);
    assert_eq!(limits.max_processes, 64);
    assert_eq!(limits.max_pipes, 64);
    assert_eq!(limits.max_threads, 256);
    assert_eq!(limits.max_eventfds, 64);
    assert_eq!(limits.max_epolls, 64);
    assert_eq!(limits.max_timerfds, 64);
    assert_eq!(limits.max_sockets, 64);
    assert_eq!(limits.max_posix_timers, 64);
    assert_eq!(limits.max_ptys, 16);
    // Encoded image cap stays comfortably above the filesystem budget.
    assert_eq!(MAX_ENCODED_FILESYSTEM_BYTES, 128 * 1024 * 1024);
    assert!(MAX_ENCODED_FILESYSTEM_BYTES >= limits.max_fs_bytes as usize);
}
