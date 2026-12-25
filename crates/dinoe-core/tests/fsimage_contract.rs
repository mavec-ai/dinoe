use dinoe_core::{
    Error, FilesystemImage, Limits, MAX_ENCODED_FILESYSTEM_BYTES, NodeMeta, RunStatus, Sandbox,
    Timestamp,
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
    bad_version[8] = 4;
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

fn meta_bytes(meta: &NodeMeta) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&meta.mode.to_le_bytes());
    out.extend_from_slice(&meta.uid.to_le_bytes());
    out.extend_from_slice(&meta.gid.to_le_bytes());
    for ts in [meta.atime, meta.mtime, meta.ctime] {
        out.extend_from_slice(&ts.sec.to_le_bytes());
        out.extend_from_slice(&ts.nsec.to_le_bytes());
    }
    out
}

fn push_u32(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u32).to_le_bytes());
}

fn push_path(out: &mut Vec<u8>, path: &[u8]) {
    push_u32(out, path.len());
    out.extend_from_slice(path);
}

type WireGroup = (NodeMeta, Vec<Vec<u8>>, Vec<u8>);

fn v2_payload(
    root: &NodeMeta,
    dirs: &[(Vec<u8>, NodeMeta)],
    files: &[WireGroup],
    links: &[WireGroup],
) -> Vec<u8> {
    let mut out = meta_bytes(root);
    push_u32(&mut out, dirs.len());
    for (path, meta) in dirs {
        push_path(&mut out, path);
        out.extend_from_slice(&meta_bytes(meta));
    }
    push_u32(&mut out, files.len());
    for (meta, paths, data) in files {
        out.extend_from_slice(&meta_bytes(meta));
        push_u32(&mut out, paths.len());
        for path in paths {
            push_path(&mut out, path);
        }
        push_u32(&mut out, data.len());
        out.extend_from_slice(data);
    }
    push_u32(&mut out, links.len());
    for (meta, paths, target) in links {
        out.extend_from_slice(&meta_bytes(meta));
        push_u32(&mut out, paths.len());
        for path in paths {
            push_path(&mut out, path);
        }
        push_u32(&mut out, target.len());
        out.extend_from_slice(target);
    }
    out
}

fn v2_blob(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DINOEFS\0");
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&fnv1a64(payload).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn v2_metadata_hardlinks_roundtrip_and_v1_compat() {
    let ts = |sec, nsec| Timestamp { sec, nsec };
    let root_meta =
        NodeMeta::new(0o750, 1, 2, ts(10, 1)).with_times(ts(11, 2), ts(12, 3), ts(13, 4));
    let dir_meta = NodeMeta::new(0o700, 3, 4, ts(20, 5));
    let file_meta =
        NodeMeta::new(0o640, 5, 6, ts(30, 7)).with_times(ts(31, 8), ts(32, 9), ts(33, 10));
    let sym_meta = NodeMeta::new(0o777, 7, 8, ts(40, 11));

    let mut image = FilesystemImage::new();
    image.add_dir("/etc").unwrap();
    image
        .add_file_with_meta("/etc/a", b"shared", file_meta)
        .unwrap();
    image.add_hard_link("/etc/a", "/etc/b").unwrap();
    for n in 2..=7 {
        image
            .add_hard_link("/etc/a", &format!("/etc/a{n}"))
            .unwrap();
    }
    image
        .add_symlink_with_meta("/etc/l", "a", sym_meta)
        .unwrap();
    image.add_hard_link("/etc/l", "/etc/l2").unwrap();
    // Set directory metadata explicitly (builder mutations preserve existing
    // parent metadata and nlink counts).
    image.add_dir_with_meta("/etc", dir_meta).unwrap();
    image.add_dir_with_meta("/", root_meta).unwrap();

    assert_eq!(image.metadata("/"), Some(root_meta));
    assert_eq!(image.metadata("/etc"), Some(dir_meta));
    assert_eq!(image.metadata("/etc/a"), Some(file_meta));
    assert_eq!(image.metadata("/etc/b"), Some(file_meta));
    assert_eq!(image.metadata("/etc/a7"), Some(file_meta));
    assert_eq!(image.read_file("/etc/a7"), Some(b"shared".to_vec()));
    assert_eq!(image.metadata("/etc/l"), Some(file_meta));
    assert_eq!(image.symlink_metadata("/etc/l"), Some(sym_meta));
    assert_eq!(image.symlink_metadata("/etc/l2"), Some(sym_meta));
    assert_eq!(image.metadata("/tmp"), Some(NodeMeta::dir_default()));
    assert_eq!(image.read_file("/etc/b"), Some(b"shared".to_vec()));
    assert_eq!(image.read_file("/etc/l2"), Some(b"shared".to_vec()));
    assert_eq!(image.total_bytes(), 6);
    // /tmp + /dev defaults (13 incl. /dev/ptmx + /dev/pts), /etc, 8 file
    // links (a,b,a2..a7), 2 symlink links (l,l2) = 25 entries.
    assert_eq!(image.entry_count(), 25);
    image.validate(&Limits::default()).unwrap();

    let encoded = image.encode().unwrap();
    assert_eq!(encoded[8..10], 3u16.to_le_bytes());
    let decoded = FilesystemImage::decode(&encoded).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(decoded.encode().unwrap(), encoded);
    assert_eq!(decoded.metadata("/"), Some(root_meta));
    assert_eq!(decoded.metadata("/etc/a"), Some(file_meta));
    assert_eq!(decoded.symlink_metadata("/etc/l2"), Some(sym_meta));
    assert_eq!(decoded.read_file("/etc/l2"), Some(b"shared".to_vec()));
    decoded.validate(&Limits::default()).unwrap();

    // Insertion order does not affect canonical bytes.
    let mut other = FilesystemImage::new();
    other.add_dir("/etc").unwrap();
    other
        .add_symlink_with_meta("/etc/l", "a", sym_meta)
        .unwrap();
    other.add_hard_link("/etc/l", "/etc/l2").unwrap();
    other
        .add_file_with_meta("/etc/a", b"shared", file_meta)
        .unwrap();
    for name in [
        "/etc/b", "/etc/a2", "/etc/a3", "/etc/a4", "/etc/a5", "/etc/a6", "/etc/a7",
    ] {
        other.add_hard_link("/etc/a", name).unwrap();
    }
    other.add_dir_with_meta("/etc", dir_meta).unwrap();
    other.add_dir_with_meta("/", root_meta).unwrap();
    assert_eq!(other.encode().unwrap(), encoded);

    // API-level metadata validation.
    let bad_mode = NodeMeta::new(0o10000, 0, 0, ts(0, 0));
    let bad_nsec = NodeMeta::new(0o644, 0, 0, ts(0, 1_000_000_000));
    assert!(matches!(
        image.add_file_with_meta("/bad", b"x", bad_mode),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_dir_with_meta("/bad", bad_nsec),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_symlink_with_meta("/bad", "a", bad_mode),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_hard_link("/etc", "/bad"),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_hard_link("/etc/a", "/etc/b"),
        Err(Error::Filesystem(_))
    ));

    // Legacy v1 images decode with default metadata and re-encode as v3.
    let v1 = wire_blob(&wire_payload(
        &[b"/etc", b"/tmp"],
        &[(&b"/etc/motd"[..], &b"hi"[..])],
        &[(&b"/etc/l"[..], &b"motd"[..])],
    ));
    let from_v1 = FilesystemImage::decode(&v1).unwrap();
    assert_eq!(from_v1.read_file("/etc/l"), Some(b"hi".to_vec()));
    assert_eq!(
        from_v1.metadata("/etc/motd"),
        Some(NodeMeta::file_default())
    );
    assert_eq!(from_v1.metadata("/etc"), Some(NodeMeta::dir_default()));
    assert_eq!(
        from_v1.symlink_metadata("/etc/l"),
        Some(NodeMeta::symlink_default())
    );
    assert_eq!(from_v1.metadata("/"), Some(NodeMeta::dir_default()));
    let reencoded = from_v1.encode().unwrap();
    assert_eq!(reencoded[8..10], 3u16.to_le_bytes());
    assert_eq!(FilesystemImage::decode(&reencoded).unwrap(), from_v1);

    // Replacing one hard-link name detaches a fresh inode while the sibling
    // keeps its exact metadata (including ctime).
    let mut replace = FilesystemImage::new();
    replace.add_file_with_meta("/a", b"old", file_meta).unwrap();
    replace.add_hard_link("/a", "/b").unwrap();
    replace
        .add_file_with_meta("/a", b"new", NodeMeta::file_default())
        .unwrap();
    assert_eq!(replace.symlink_metadata("/b"), Some(file_meta));
    assert_eq!(replace.read_file("/b"), Some(b"old".to_vec()));
    assert_eq!(replace.read_file("/a"), Some(b"new".to_vec()));
    assert_ne!(replace.symlink_metadata("/a"), Some(file_meta));
    replace.validate(&Limits::default()).unwrap();
}

#[test]
fn decode_rejects_malformed_v2_images() {
    let root = NodeMeta::dir_default();
    let file = NodeMeta::file_default();
    let link = NodeMeta::symlink_default();
    let valid_payload = v2_payload(
        &root,
        &[(b"/d".to_vec(), NodeMeta::dir_default())],
        &[(
            file,
            vec![b"/d/a".to_vec(), b"/d/b".to_vec()],
            b"x".to_vec(),
        )],
        &[(link, vec![b"/d/l".to_vec()], b"a".to_vec())],
    );
    let valid = v2_blob(&valid_payload);
    let image = FilesystemImage::decode(&valid).unwrap();
    assert_eq!(image.read_file("/d/b"), Some(b"x".to_vec()));
    assert_eq!(image.read_file("/d/l"), Some(b"x".to_vec()));

    let assert_invalid = |bytes: &[u8], label: &str| {
        let err = FilesystemImage::decode(bytes).unwrap_err();
        assert!(
            matches!(err, Error::FilesystemImage(_)),
            "{label}: unexpected error {err:?}"
        );
    };

    let mut bad_version = valid.clone();
    bad_version[8] = 4;
    assert_invalid(&bad_version, "version");
    let mut bad_checksum = valid.clone();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0xff;
    assert_invalid(&bad_checksum, "checksum");
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_invalid(&trailing, "trailing");
    let truncated = &valid_payload[..valid_payload.len() - 1];
    assert_invalid(&v2_blob(truncated), "truncated");

    // Invalid metadata (mode bits and nanoseconds).
    let mut bad_root = root;
    bad_root.mode = 0o10000;
    assert_invalid(&v2_blob(&v2_payload(&bad_root, &[], &[], &[])), "root mode");
    let mut bad_nsec = file;
    bad_nsec.mtime.nsec = 1_000_000_000;
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(bad_nsec, vec![b"/a".to_vec()], b"x".to_vec())],
            &[],
        )),
        "file nsec",
    );
    let mut bad_uid_mode = link;
    bad_uid_mode.mode = 0o77777;
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[],
            &[(bad_uid_mode, vec![b"/l".to_vec()], b"a".to_vec())],
        )),
        "symlink mode",
    );

    // Root listed as a directory; duplicate paths across categories/groups.
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[(b"/".to_vec(), NodeMeta::dir_default())],
            &[],
            &[],
        )),
        "root dir listed",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[(b"/a".to_vec(), NodeMeta::dir_default())],
            &[(file, vec![b"/a".to_vec()], b"x".to_vec())],
            &[],
        )),
        "dir/file duplicate",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[
                (file, vec![b"/a".to_vec()], b"x".to_vec()),
                (file, vec![b"/a".to_vec()], b"y".to_vec()),
            ],
            &[],
        )),
        "group duplicate",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![b"/a".to_vec(), b"/a".to_vec()], b"x".to_vec())],
            &[],
        )),
        "intra-group duplicate",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![b"/a".to_vec()], b"x".to_vec())],
            &[(link, vec![b"/a".to_vec()], b"a".to_vec())],
        )),
        "file/symlink duplicate",
    );

    // Missing / non-directory parents.
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![b"/missing/a".to_vec()], b"x".to_vec())],
            &[],
        )),
        "missing parent",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[
                (file, vec![b"/a".to_vec()], b"x".to_vec()),
                (file, vec![b"/a/b".to_vec()], b"y".to_vec()),
            ],
            &[],
        )),
        "non-dir parent",
    );

    // Empty group paths; empty/oversized symlink target.
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![], b"x".to_vec())],
            &[],
        )),
        "zero file paths",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[],
            &[(link, vec![], b"a".to_vec())],
        )),
        "zero symlink paths",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[],
            &[(link, vec![b"/l".to_vec()], b"".to_vec())],
        )),
        "empty target",
    );
    let long_target = vec![b'a'; 4097];
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[],
            &[(link, vec![b"/l".to_vec()], long_target)],
        )),
        "oversized target",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![b"relative".to_vec()], b"x".to_vec())],
            &[],
        )),
        "relative path",
    );
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![b"/\xff".to_vec()], b"x".to_vec())],
            &[],
        )),
        "invalid UTF-8",
    );
    // Path length limit in the v2 path reader.
    let mut long_path = b"/".to_vec();
    long_path.extend(std::iter::repeat_n(b'a', 4096));
    assert_invalid(
        &v2_blob(&v2_payload(
            &root,
            &[],
            &[(file, vec![long_path], b"x".to_vec())],
            &[],
        )),
        "path too long",
    );

    // Combined structural entry cap across dirs and file paths (rejected while
    // reading the file group's path count, before path parsing).
    let mut over_cap = meta_bytes(&root);
    push_u32(&mut over_cap, 2);
    for path in [&b"/d1"[..], &b"/d2"[..]] {
        push_path(&mut over_cap, path);
        over_cap.extend_from_slice(&meta_bytes(&NodeMeta::dir_default()));
    }
    push_u32(&mut over_cap, 1);
    over_cap.extend_from_slice(&meta_bytes(&file));
    push_u32(&mut over_cap, 65_535);
    over_cap.extend(std::iter::repeat_n(0u8, 65_535));
    assert_invalid(&v2_blob(&over_cap), "combined entry cap");
}

const META: &[u8] = include_bytes!("../../../guest/fixtures/meta.elf");

#[test]
fn guest_metadata_hardlinks_and_snapshot_v11_survive_export_restore() {
    let mut first = Sandbox::builder()
        .program(META)
        .credentials(dinoe_core::Credentials::new(0, 0, Vec::new()))
        .build()
        .unwrap();
    let result = first.run();
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(
        String::from_utf8_lossy(&result.stdout),
        "umask=18\n\
open-ok=1 open mode=100644 nlink=1 uid=0 gid=0 size=5 mtime=1700000000\n\
link-ok=1 data=hello read=5\n\
rename-same-ok=1\n\
chmod mode=100600 nlink=2 uid=1234 gid=42 size=6 fchmodat2-nofollow=-95\n\
times=100.111:200.222:1700000005.0\n\
utime-now=1700000006.0:200.222\n\
symlink-link-ok=1 lstat-mode=120777\n\
unlink=1 last=0 gone=-2\n\
mkdir mode=040755 nlink=2 uid=0 gid=0 size=0\n"
    );
    let exported = first.filesystem_image();
    assert_eq!(exported.metadata("/tmp/a").unwrap().mode, 0o644);
    assert_eq!(exported.metadata("/tmp/d").unwrap().mode, 0o755);
    assert_eq!(exported.symlink_metadata("/tmp/s").unwrap().mode, 0o777);
    assert_eq!(exported.symlink_metadata("/tmp/s2").unwrap().mode, 0o777);
    assert_eq!(exported.read_file("/tmp/t"), Some(Vec::new()));
    let encoded = exported.encode().unwrap();
    assert_eq!(encoded[8..10], 3u16.to_le_bytes());
    let decoded = FilesystemImage::decode(&encoded).unwrap();

    // The exported/decoded v3 image retains metadata and hardlink groups: the
    // verify mode checks persisted inodes/nlink/modes through raw syscalls.
    let mut second = Sandbox::builder()
        .program(META)
        .arg("verify")
        .filesystem_image(decoded)
        .build()
        .unwrap();
    let verified = second.run();
    assert_eq!(verified.status, RunStatus::Exited(0));
    assert_eq!(verified.stdout, b"verify-ok=1\n");

    let snapshot = second.snapshot().unwrap();
    assert_eq!(&snapshot[..8], b"DINOESNP");
    assert_eq!(snapshot[8..10], dinoe_core::SNAPSHOT_VERSION.to_le_bytes());
    let restored = Sandbox::restore(&snapshot).unwrap();
    assert_eq!(restored.snapshot().unwrap(), snapshot);
    assert_eq!(
        restored.filesystem_image().encode().unwrap(),
        exported.encode().unwrap()
    );
    let mut old = snapshot.clone();
    old[8] = 9;
    old[9] = 0;
    assert!(matches!(Sandbox::restore(&old), Err(Error::Snapshot(_))));
}

fn v3_blob(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DINOEFS\0");
    out.extend_from_slice(&3u16.to_le_bytes());
    out.extend_from_slice(&fnv1a64(payload).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn v3_with_char_groups(
    dirs: &[(Vec<u8>, NodeMeta)],
    char_groups: &[(NodeMeta, u32, u32, Vec<Vec<u8>>)],
) -> Vec<u8> {
    let mut out = meta_bytes(&NodeMeta::dir_default());
    push_u32(&mut out, dirs.len());
    for (path, meta) in dirs {
        push_path(&mut out, path);
        out.extend_from_slice(&meta_bytes(meta));
    }
    push_u32(&mut out, 0); // files
    push_u32(&mut out, 0); // symlinks
    push_u32(&mut out, char_groups.len());
    for (meta, major, minor, paths) in char_groups {
        out.extend_from_slice(&meta_bytes(meta));
        out.extend_from_slice(&major.to_le_bytes());
        out.extend_from_slice(&minor.to_le_bytes());
        push_u32(&mut out, paths.len());
        for path in paths {
            push_path(&mut out, path);
        }
    }
    v3_blob(&out)
}

#[test]
fn v3_character_devices_defaults_roundtrip_and_malformed_groups() {
    use dinoe_core::DeviceId;

    let mut image = FilesystemImage::new();
    assert_eq!(
        image.device_id("/dev/null"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/zero"),
        Some(DeviceId::new(1, 5).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/full"),
        Some(DeviceId::new(1, 7).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/random"),
        Some(DeviceId::new(1, 8).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/urandom"),
        Some(DeviceId::new(1, 9).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/tty"),
        Some(DeviceId::new(5, 0).unwrap())
    );
    assert_eq!(image.symlink_metadata("/dev/null").unwrap().mode, 0o666);
    assert_eq!(image.symlink_metadata("/dev/null").unwrap().uid, 0);
    assert_eq!(image.symlink_metadata("/dev/null").unwrap().gid, 0);
    assert_eq!(
        image.entry_kind("/dev/null"),
        Some(dinoe_core::FileKind::CharDevice)
    );

    let dev_meta = NodeMeta::new(0o620, 12, 34, Timestamp { sec: 50, nsec: 6 }).with_times(
        Timestamp { sec: 51, nsec: 7 },
        Timestamp { sec: 52, nsec: 8 },
        Timestamp { sec: 53, nsec: 9 },
    );
    image
        .add_char_device_with_meta("/dev/custom", 0xabc, 0x12345, dev_meta)
        .unwrap();
    image.add_hard_link("/dev/custom", "/dev/custom2").unwrap();
    assert_eq!(
        image.device_id("/dev/custom"),
        Some(DeviceId::new(0xabc, 0x12345).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/custom2"),
        Some(DeviceId::new(0xabc, 0x12345).unwrap())
    );
    assert_eq!(image.symlink_metadata("/dev/custom2"), Some(dev_meta));
    assert_eq!(image.read_file("/dev/custom"), None);
    assert_eq!(image.read_file("/dev/custom2"), None);

    // Replace a regular file with a device and back.
    image.add_file("/tmp/swap", b"data").unwrap();
    image
        .add_char_device_with_mode("/tmp/swap", 1, 3, 0o600)
        .unwrap();
    assert_eq!(
        image.device_id("/tmp/swap"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(image.read_file("/tmp/swap"), None);
    image.add_file("/tmp/swap", b"back").unwrap();
    assert_eq!(image.device_id("/tmp/swap"), None);
    assert_eq!(image.read_file("/tmp/swap"), Some(b"back".to_vec()));

    // Reject invalid ids/modes/paths.
    assert!(matches!(
        image.add_char_device("/bad", 0x1000, 0),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_char_device("/bad", 1, 0x10_0000),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_char_device_with_mode("/bad", 1, 3, 0o10000),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_char_device("/", 1, 3),
        Err(Error::Filesystem(_))
    ));
    assert!(matches!(
        image.add_char_device("/tmp/swap/child", 1, 3),
        Err(Error::Filesystem(_))
    ));

    image.validate(&Limits::default()).unwrap();
    let encoded = image.encode().unwrap();
    assert_eq!(encoded[8..10], 3u16.to_le_bytes());
    let decoded = FilesystemImage::decode(&encoded).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(decoded.encode().unwrap(), encoded);
    assert_eq!(
        decoded.device_id("/dev/custom2"),
        Some(DeviceId::new(0xabc, 0x12345).unwrap())
    );
    assert_eq!(decoded.symlink_metadata("/dev/custom"), Some(dev_meta));
    assert_eq!(decoded.read_file("/tmp/swap"), Some(b"back".to_vec()));

    // Minimal valid v3 payload decodes.
    let meta = NodeMeta::char_default();
    let valid = v3_with_char_groups(
        &[(b"/dev".to_vec(), NodeMeta::dir_default())],
        &[(meta, 1, 3, vec![b"/dev/null".to_vec()])],
    );
    let decoded = FilesystemImage::decode(&valid).unwrap();
    assert_eq!(
        decoded.device_id("/dev/null"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(decoded.encode().unwrap()[8..10], 3u16.to_le_bytes());

    // Malformed v3 character groups.
    let invalid = [
        v3_with_char_groups(&[], &[(meta, 1, 3, vec![b"/dev/null".to_vec()])]),
        v3_with_char_groups(
            &[(b"/dev".to_vec(), NodeMeta::dir_default())],
            &[(meta, 0x1000, 0, vec![b"/dev/a".to_vec()])],
        ),
        v3_with_char_groups(
            &[(b"/dev".to_vec(), NodeMeta::dir_default())],
            &[(meta, 1, 0x10_0000, vec![b"/dev/a".to_vec()])],
        ),
        v3_with_char_groups(
            &[(b"/dev".to_vec(), NodeMeta::dir_default())],
            &[(meta, 1, 3, vec![])],
        ),
        v3_with_char_groups(
            &[(b"/dev".to_vec(), NodeMeta::dir_default())],
            &[
                (meta, 1, 3, vec![b"/dev/a".to_vec()]),
                (meta, 1, 5, vec![b"/dev/a".to_vec()]),
            ],
        ),
        v3_with_char_groups(
            &[(b"/dev".to_vec(), NodeMeta::dir_default())],
            &[(meta, 1, 3, vec![b"/dev/../escape".to_vec()])],
        ),
    ];
    for bytes in invalid {
        let err = FilesystemImage::decode(&bytes).unwrap_err();
        assert!(matches!(err, Error::FilesystemImage(_)), "{err:?}");
    }
    // Truncated v3 payload with recomputed checksum.
    let valid_payload = &valid[18..];
    let truncated = &valid_payload[..valid_payload.len() - 1];
    let err = FilesystemImage::decode(&v3_blob(truncated)).unwrap_err();
    assert!(matches!(err, Error::FilesystemImage(_)));
}
