use dinoe_core::{FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES};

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
    // Encoded image cap exceeds the filesystem budget by metadata headroom
    // (worst-case entry/path/symlink overhead is below this reserve).
    assert_eq!(MAX_ENCODED_FILESYSTEM_BYTES, 384 * 1024 * 1024);
    assert!(MAX_ENCODED_FILESYSTEM_BYTES >= limits.max_fs_bytes as usize + 200 * 1024 * 1024);
}

#[test]
fn default_fs_budget_encodes_and_roundtrips_with_metadata_headroom() {
    // Four maximum-size files exactly fill max_fs_bytes (128 MiB). The old
    // equal encoded cap could not encode the image's header/entry metadata.
    let limits = Limits::default();
    let chunk = vec![0x5a_u8; limits.max_file_bytes as usize];
    let mut image = FilesystemImage::new();
    for path in ["/a", "/b", "/c", "/d"] {
        image.add_file(path, &chunk).unwrap();
    }
    drop(chunk);
    image.validate(&limits).unwrap();
    let bytes = image.encode().unwrap();
    assert!(
        bytes.len() > limits.max_fs_bytes as usize,
        "encoded image must include metadata on top of 128 MiB data"
    );
    drop(image);
    let decoded = FilesystemImage::decode(&bytes).unwrap();
    decoded.validate(&limits).unwrap();
    let data = decoded.read_file("/d").unwrap();
    assert_eq!(data.len(), 32 * 1024 * 1024);
    assert!(data.iter().all(|byte| *byte == 0x5a));
}
