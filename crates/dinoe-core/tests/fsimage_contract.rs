use dinoe_core::{
    Error, FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES, RunStatus, Sandbox,
};

const ABI: &[u8] = include_bytes!("../../../guest/fixtures/abi.elf");
const HELLO: &[u8] = include_bytes!("../../../guest/fixtures/hello.elf");

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn wire_payload(dirs: &[&[u8]], files: &[(&[u8], &[u8])], links: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(dirs.len() as u32).to_le_bytes());
    for dir in dirs {
        out.extend_from_slice(&(dir.len() as u32).to_le_bytes());
        out.extend_from_slice(dir);
    }
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (path, data) in files {
        out.extend_from_slice(&(path.len() as u32).to_le_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&(links.len() as u32).to_le_bytes());
    for (path, target) in links {
        out.extend_from_slice(&(path.len() as u32).to_le_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&(target.len() as u32).to_le_bytes());
        out.extend_from_slice(target);
    }
    out
}

fn wire_blob(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DINOEFS\0");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&fnv1a64(payload).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn filesystem_image_roundtrip_read_symlinks_and_limits() {
    let mut image = FilesystemImage::new();
    image.add_file("/etc/motd", b"hello\n").unwrap();
    image.add_file("/bin/tool", b"\x7fELFfake-payload").unwrap();
    image.add_file("/empty", b"").unwrap();
    image.add_dir("/var/empty").unwrap();
    image.add_symlink("/etc/link", "motd").unwrap();
    image.add_symlink("/bin/alias", "/bin/tool").unwrap();
    image.add_symlink("/tmp/tmp-link", "../etc/motd").unwrap();

    assert_eq!(image.read_file("/etc/motd"), Some(b"hello\n".to_vec()));
    assert_eq!(image.read_file("/etc/link"), Some(b"hello\n".to_vec()));
    assert_eq!(
        image.read_file("/bin/alias"),
        Some(b"\x7fELFfake-payload".to_vec())
    );
    assert_eq!(image.read_file("/tmp/tmp-link"), Some(b"hello\n".to_vec()));
    assert_eq!(image.read_file("/empty"), Some(Vec::new()));
    assert_eq!(image.read_file("/missing"), None);
    assert_eq!(image.read_file("/etc"), None);
    assert_eq!(image.read_file("/etc/link/.."), None);
    assert_eq!(image.read_file(""), None);
    assert_eq!(image.read_file("/bad\0path"), None);

    let bytes = image.encode().unwrap();
    assert_eq!(&bytes[..8], b"DINOEFS\0");
    let decoded = FilesystemImage::decode(&bytes).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded.read_file("/etc/link"), Some(b"hello\n".to_vec()));
    // Encoding is deterministic across insertion order: /tmp exists implicitly.
    let mut other = FilesystemImage::new();
    other.add_symlink("/bin/alias", "/bin/tool").unwrap();
    other.add_file("/empty", b"").unwrap();
    other.add_symlink("/tmp/tmp-link", "../etc/motd").unwrap();
    other.add_file("/etc/motd", b"hello\n").unwrap();
    other.add_dir("/var/empty").unwrap();
    other.add_file("/bin/tool", b"\x7fELFfake-payload").unwrap();
    other.add_symlink("/etc/link", "motd").unwrap();
    assert_eq!(other.encode().unwrap(), bytes);

    // Invalid paths/targets and conflicting entries are rejected.
    assert!(matches!(
        image.add_file("", b"x"),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_file("/bad\0name", b"x"),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_file("/", b"x"),
        Err(Error::Filesystem(_))
    ));
    let too_long = format!("/{}", "a".repeat(5000));
    assert!(matches!(
        image.add_file(&too_long, b"x"),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_symlink("/bad-link", ""),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_symlink("/bad-link", "a\0b"),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_symlink("/bad-link", &"a".repeat(5000)),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_file("/etc/motd/child", b"x"),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_symlink("/etc/motd", "x"),
        Err(Error::Filesystem(_))
    ));

    // Limits validation covers entry count, total bytes, and per-file bytes.
    let default = Limits::default();
    assert!(decoded.validate(&default).is_ok());
    let tiny_file = Limits {
        max_file_bytes: 4,
        ..Limits::default()
    };
    assert!(matches!(
        decoded.validate(&tiny_file),
        Err(Error::LimitExceeded(_))
    ));
    let tiny_total = Limits {
        max_fs_bytes: 4,
        ..Limits::default()
    };
    assert!(matches!(
        decoded.validate(&tiny_total),
        Err(Error::LimitExceeded(_))
    ));
    let tiny_entries = Limits {
        max_files: 3,
        ..Limits::default()
    };
    assert!(matches!(
        decoded.validate(&tiny_entries),
        Err(Error::LimitExceeded(_))
    ));
}

#[test]
fn builder_preloads_image_and_exports_guest_filesystem() {
    let mut image = FilesystemImage::new();
    image.add_file("/etc/motd", b"host-motd\n").unwrap();
    image.add_file("/etc/override", b"old").unwrap();
    image.add_symlink("/etc/motd-link", "motd").unwrap();

    let mut sandbox = Sandbox::builder()
        .program(ABI)
        .program_name("/bin/abi")
        .filesystem_image(image)
        .file("/etc/override", b"new")
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("motd=host-motd\n"),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );

    let exported = sandbox.filesystem_image();
    assert_eq!(
        exported.read_file("/etc/motd"),
        Some(b"host-motd\n".to_vec())
    );
    assert_eq!(exported.read_file("/etc/override"), Some(b"new".to_vec()));
    assert_eq!(
        exported.read_file("/etc/motd-link"),
        Some(b"host-motd\n".to_vec())
    );
    assert_eq!(
        exported.read_file("/tmp/out.txt"),
        Some(b"file-data-app".to_vec())
    );
    let blob = exported.encode().unwrap();
    let decoded = FilesystemImage::decode(&blob).unwrap();
    assert_eq!(decoded, exported);

    // The exported image can seed a fresh sandbox/machine.
    let mut next = Sandbox::builder()
        .program(HELLO)
        .filesystem_image(decoded)
        .build()
        .unwrap();
    assert_eq!(next.run().status, RunStatus::Exited(0));
}

#[test]
fn builder_enforces_per_file_limit_for_preloads_and_images() {
    let tiny = Limits {
        max_file_bytes: 4,
        ..Limits::default()
    };
    let err = Sandbox::builder()
        .program(HELLO)
        .file("/etc/big", b"12345")
        .limits(tiny.clone())
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded(_)));

    let mut image = FilesystemImage::new();
    image.add_file("/etc/big", b"12345").unwrap();
    let err = Sandbox::builder()
        .program(HELLO)
        .filesystem_image(image)
        .limits(tiny)
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded(_)));
}

#[test]
fn decode_rejects_malformed_images() {
    let mut image = FilesystemImage::new();
    image.add_file("/a", b"data").unwrap();
    let valid = image.encode().unwrap();

    let assert_invalid = |bytes: &[u8], label: &str| {
        let err = FilesystemImage::decode(bytes).unwrap_err();
        assert!(
            matches!(err, Error::FilesystemImage(_)),
            "{label}: unexpected error {err:?}"
        );
    };

    assert_invalid(b"", "empty");
    assert_invalid(&valid[..17], "short header");
    let mut bad_magic = valid.clone();
    bad_magic[0] = b'X';
    assert_invalid(&bad_magic, "magic");
    let mut bad_version = valid.clone();
    bad_version[8] = 2;
    assert_invalid(&bad_version, "version");
    let mut bad_checksum = valid.clone();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0xff;
    assert_invalid(&bad_checksum, "checksum");
    let payload = wire_payload(&[b"/tmp"], &[(&b"/a"[..], &b"data"[..])], &[]);
    let mut trailing = wire_blob(&payload);
    trailing.push(0);
    assert_invalid(&trailing, "trailing");
    // Truncated payload with recomputed checksum.
    let truncated_payload = &payload[..payload.len() - 1];
    assert_invalid(&wire_blob(truncated_payload), "truncated claim");
    // Duplicate entries.
    assert_invalid(
        &wire_blob(&wire_payload(&[b"/a"], &[(&b"/a"[..], &b"x"[..])], &[])),
        "duplicate",
    );
    // Non-canonical / relative / NUL / invalid UTF-8 paths.
    assert_invalid(
        &wire_blob(&wire_payload(&[], &[(&b"/a/../b"[..], &b"x"[..])], &[])),
        "non-canonical",
    );
    assert_invalid(
        &wire_blob(&wire_payload(&[], &[(&b"relative"[..], &b"x"[..])], &[])),
        "relative",
    );
    assert_invalid(
        &wire_blob(&wire_payload(&[], &[(&b"/a\0b"[..], &b"x"[..])], &[])),
        "nul path",
    );
    assert_invalid(
        &wire_blob(&wire_payload(&[], &[(&b"/\xff"[..], &b"x"[..])], &[])),
        "utf8",
    );
    assert_invalid(
        &wire_blob(&wire_payload(&[b"/"], &[], &[])),
        "root dir listed",
    );
    // Symlinks: empty target, path conflict, missing bytes after count.
    assert_invalid(
        &wire_blob(&wire_payload(&[], &[], &[(&b"/l"[..], &b""[..])])),
        "empty target",
    );
    // Structural conflicts discovered while building MemFs are image errors.
    assert_invalid(
        &wire_blob(&wire_payload(
            &[],
            &[(&b"/a/b"[..], &b"x"[..]), (&b"/a"[..], &b"y"[..])],
            &[],
        )),
        "file/dir conflict",
    );
    assert_invalid(
        &wire_blob(&wire_payload(
            &[],
            &[(&b"/a"[..], &b"x"[..])],
            &[(&b"/a/b"[..], &b"target"[..])],
        )),
        "file/symlink conflict",
    );
    // Combined directory+file count beyond the structural cap (even though each
    // category alone is within it) is rejected before duplicate validation.
    let repeated_dirs = vec![&b"/a"[..]; 32_769];
    let empty: &[u8] = b"";
    let repeated_files = vec![(&b"/b"[..], empty); 32_769];
    assert_invalid(
        &wire_blob(&wire_payload(&repeated_dirs, &repeated_files, &[])),
        "combined entry cap",
    );
    let mut bad_count = Vec::new();
    bad_count.extend_from_slice(b"DINOEFS\0");
    bad_count.extend_from_slice(&1u16.to_le_bytes());
    let count_payload = 100u32.to_le_bytes();
    bad_count.extend_from_slice(&fnv1a64(&count_payload).to_le_bytes());
    bad_count.extend_from_slice(&count_payload);
    assert_invalid(&bad_count, "count exceeds bytes");
    // Oversized blobs are rejected before parsing.
    let mut oversized = valid;
    oversized.resize(MAX_ENCODED_FILESYSTEM_BYTES + 1, 0);
    assert_invalid(&oversized, "oversized");
}
