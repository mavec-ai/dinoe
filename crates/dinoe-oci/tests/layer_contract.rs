use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use dinoe_core::{DeviceId, FileKind, FilesystemImage, Limits, NodeMeta, Timestamp};
use dinoe_oci::OciError;
use dinoe_oci::layer::apply_oci_layer;
use dinoe_oci::model::{parse_layer_media_type, sha256_hex};
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, EntryType, Header};

const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

fn make_header(entry_type: EntryType, mode: u32, uid: u32, gid: u32, mtime: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(mode);
    header.set_uid(u64::from(uid));
    header.set_gid(u64::from(gid));
    header.set_mtime(mtime);
    header.set_size(0);
    header
}

fn add_dir(builder: &mut Builder<Vec<u8>>, path: &str, meta: NodeMeta) {
    let mut header = make_header(
        EntryType::Directory,
        meta.mode,
        meta.uid,
        meta.gid,
        meta.mtime.sec as u64,
    );
    builder.append_data(&mut header, path, &[][..]).unwrap();
}

fn add_file(
    builder: &mut Builder<Vec<u8>>,
    path: &str,
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
) {
    let mut header = make_header(EntryType::Regular, mode, uid, gid, mtime);
    header.set_size(data.len() as u64);
    builder.append_data(&mut header, path, data).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn add_link(
    builder: &mut Builder<Vec<u8>>,
    entry_type: EntryType,
    path: &str,
    target: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
) {
    let mut header = make_header(entry_type, mode, uid, gid, mtime);
    builder.append_link(&mut header, path, target).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn add_char(
    builder: &mut Builder<Vec<u8>>,
    path: &str,
    major: u32,
    minor: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
) {
    let mut header = make_header(EntryType::Char, mode, uid, gid, mtime);
    header.set_device_major(major).unwrap();
    header.set_device_minor(minor).unwrap();
    builder.append_data(&mut header, path, &[][..]).unwrap();
}

fn finish(builder: Builder<Vec<u8>>) -> Vec<u8> {
    builder.into_inner().unwrap()
}

fn raw_tar(path: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
    fn octal(field: &mut [u8], value: u64) {
        let digits = format!("{value:0width$o}\0", width = field.len() - 1);
        field.copy_from_slice(digits.as_bytes());
    }
    let mut header = [0u8; 512];
    header[..path.len()].copy_from_slice(path);
    octal(&mut header[100..108], 0o644);
    octal(&mut header[108..116], 0);
    octal(&mut header[116..124], 0);
    octal(&mut header[124..136], data.len() as u64);
    octal(&mut header[136..148], 1);
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    let cksum = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(cksum.as_bytes());
    let mut out = header.to_vec();
    if !data.is_empty() {
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn meta(mode: u32, uid: u32, gid: u32, sec: i64) -> NodeMeta {
    NodeMeta::new(mode, uid, gid, Timestamp { sec, nsec: 0 })
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn diff_id(tar: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(tar))
}

fn apply(
    image: &mut FilesystemImage,
    media_type: &str,
    blob: &[u8],
    tar: &[u8],
    limits: &Limits,
) -> Result<(), OciError> {
    apply_oci_layer(image, media_type, blob, &diff_id(tar), limits)
}

#[test]
fn applies_metadata_whiteouts_hardlinks_replacements_and_implicit_parents() {
    let limits = Limits::default();
    let mut base = Builder::new(Vec::new());
    add_dir(&mut base, "etc/", meta(0o711, 1, 2, 111));
    add_file(&mut base, "etc/removed", b"old", 0o600, 1, 2, 112);
    add_file(&mut base, "etc/keep", b"keep", 0o640, 1, 2, 113);
    add_dir(&mut base, "var/", meta(0o755, 0, 0, 114));
    add_file(&mut base, "var/old", b"gone", 0o644, 0, 0, 115);
    add_dir(&mut base, "opaque/", meta(0o700, 0, 0, 116));
    add_file(&mut base, "opaque/old", b"old", 0o644, 0, 0, 117);
    add_file(&mut base, "foo", b"lower", 0o644, 0, 0, 118);
    add_file(&mut base, "hard1", b"hard-data", 0o644, 0, 0, 119);
    add_file(&mut base, "replace-file", b"was-file", 0o644, 0, 0, 120);
    add_dir(&mut base, "replace-dir/", meta(0o755, 0, 0, 121));
    add_file(&mut base, "replace-dir/child", b"child", 0o644, 0, 0, 122);
    add_file(&mut base, "replace-link", b"file-to-link", 0o644, 0, 0, 123);
    add_link(
        &mut base,
        EntryType::Symlink,
        "sym-to-file",
        "hard1",
        0o777,
        0,
        0,
        124,
    );
    let base_tar = finish(base);
    let base_blob = gzip(&base_tar);

    let mut image = FilesystemImage::new();
    apply(&mut image, GZIP, &base_blob, &base_tar, &limits).unwrap();
    assert_eq!(image.read_file("/etc/keep"), Some(b"keep".to_vec()));
    assert_eq!(image.read_file("/var/old"), Some(b"gone".to_vec()));
    assert_eq!(image.read_file("/opaque/old"), Some(b"old".to_vec()));
    assert_eq!(image.metadata("/etc"), Some(meta(0o711, 1, 2, 111)));

    let mut top = Builder::new(Vec::new());
    // Additions appear before some whiteouts in the tar to verify all
    // whiteouts are applied before same-layer additions.
    add_file(&mut top, "opaque/new", b"new", 0o600, 5, 6, 200);
    add_file(&mut top, "opaque/.wh..wh..opq", b"", 0o644, 0, 0, 0);
    // Recreate foo in the same layer as its whiteout.
    add_file(&mut top, ".wh.foo", b"", 0o644, 0, 0, 0);
    add_file(&mut top, "foo", b"upper", 0o644, 0, 0, 201);
    add_file(&mut top, "etc/.wh.removed", b"", 0o644, 0, 0, 0);
    add_file(&mut top, "var/.wh.old", b"", 0o644, 0, 0, 0);
    // Directory over directory replaces metadata; children persist and later
    // child additions must not overwrite the directory metadata.
    add_dir(&mut top, "etc/", meta(0o750, 3, 4, 222));
    add_file(&mut top, "etc/new", b"new", 0o600, 3, 4, 223);
    // Implicit missing parent directories use deterministic defaults.
    add_file(&mut top, "implicit/a/b.txt", b"deep", 0o640, 9, 10, 224);
    // Hardlink shares data/metadata and reuses the existing target.
    add_file(
        &mut top,
        "hardlink-extra-target",
        b"extra",
        0o644,
        0,
        0,
        225,
    );
    add_link(
        &mut top,
        EntryType::Link,
        "hard2",
        "hard1",
        0o4755,
        7,
        8,
        226,
    );
    add_link(
        &mut top,
        EntryType::Symlink,
        "link2",
        "../somewhere/target",
        0o777,
        4,
        5,
        227,
    );
    // Replace a file with a directory, a directory with a file, and swap
    // symlink/file types.
    add_dir(&mut top, "replace-file/", meta(0o700, 1, 1, 230));
    add_file(&mut top, "replace-dir", b"now-file", 0o600, 2, 2, 231);
    add_link(
        &mut top,
        EntryType::Symlink,
        "replace-link",
        "this-target",
        0o777,
        0,
        0,
        232,
    );
    add_file(&mut top, "sym-to-file", b"now-file", 0o644, 0, 0, 233);
    let top_tar = finish(top);
    let top_blob = gzip(&top_tar);
    apply(&mut image, GZIP, &top_blob, &top_tar, &limits).unwrap();

    // Whiteouts only hide lower-layer entries.
    assert_eq!(image.read_file("/opaque/old"), None);
    assert_eq!(image.read_file("/opaque/new"), Some(b"new".to_vec()));
    assert_eq!(image.metadata("/opaque"), Some(meta(0o700, 0, 0, 116)));
    assert_eq!(image.read_file("/foo"), Some(b"upper".to_vec()));
    assert_eq!(image.read_file("/etc/removed"), None);
    assert_eq!(image.read_file("/var/old"), None);
    assert_eq!(image.read_file("/etc/keep"), Some(b"keep".to_vec()));
    assert_eq!(image.read_file("/etc/new"), Some(b"new".to_vec()));
    assert_eq!(image.metadata("/etc"), Some(meta(0o750, 3, 4, 222)));

    // Implicit parents default and are not overwritten by child creation.
    assert_eq!(image.entry_kind("/implicit"), Some(FileKind::Dir));
    assert_eq!(image.entry_kind("/implicit/a"), Some(FileKind::Dir));
    assert_eq!(image.metadata("/implicit"), Some(NodeMeta::dir_default()));
    assert_eq!(image.metadata("/implicit/a"), Some(NodeMeta::dir_default()));
    assert_eq!(
        image.metadata("/implicit/a/b.txt"),
        Some(meta(0o640, 9, 10, 224))
    );
    assert_eq!(image.read_file("/implicit/a/b.txt"), Some(b"deep".to_vec()));

    // Hardlink entry metadata applies to the shared inode.
    let hard_meta = meta(0o4755, 7, 8, 226);
    assert_eq!(image.metadata("/hard1"), Some(hard_meta));
    assert_eq!(image.metadata("/hard2"), Some(hard_meta));
    assert_eq!(image.read_file("/hard1"), Some(b"hard-data".to_vec()));
    assert_eq!(image.read_file("/hard2"), Some(b"hard-data".to_vec()));
    image
        .set_metadata("/hard2", meta(0o600, 7, 8, 300))
        .unwrap();
    assert_eq!(image.metadata("/hard1"), Some(meta(0o600, 7, 8, 300)));
    // total_bytes counts the hardlink data once: etc/keep(4) + opaque/new(3)
    // + foo(5) + etc/new(3) + implicit/a/b.txt(4) + hard data(9)
    // + extra target(5) + replace-dir file(8) + sym-to-file(8)
    assert_eq!(image.total_bytes(), 4 + 3 + 5 + 3 + 4 + 9 + 5 + 8 + 8);

    // Symlink metadata is stored on the link inode.
    assert_eq!(
        image.symlink_metadata("/link2"),
        Some(meta(0o777, 4, 5, 227))
    );
    assert_eq!(image.read_file("/link2"), None);
    assert_eq!(
        image.symlink_metadata("/replace-link"),
        Some(meta(0o777, 0, 0, 232))
    );
    assert_eq!(image.read_file("/replace-link"), None);
    assert_eq!(image.read_file("/sym-to-file"), Some(b"now-file".to_vec()));
    assert_eq!(image.entry_kind("/replace-file"), Some(FileKind::Dir));
    assert_eq!(image.read_file("/replace-dir"), Some(b"now-file".to_vec()));
    assert_eq!(image.metadata("/replace-dir/child"), None);
    assert_eq!(
        image.metadata("/replace-file"),
        Some(meta(0o700, 1, 1, 230))
    );

    // Result round-trips through canonical DINOEFS v3 unchanged.
    let encoded = image.encode().unwrap();
    let decoded = FilesystemImage::decode(&encoded).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(decoded.encode().unwrap(), encoded);
}

#[test]
fn opaque_root_whiteout_clears_lower_entries_but_not_same_layer_additions() {
    let limits = Limits::default();
    let mut base = Builder::new(Vec::new());
    add_file(&mut base, "a", b"a", 0o644, 0, 0, 1);
    add_dir(&mut base, "d/", meta(0o755, 0, 0, 2));
    add_file(&mut base, "d/b", b"b", 0o644, 0, 0, 3);
    let base_tar = finish(base);
    let mut image = FilesystemImage::new();
    apply(&mut image, TAR, &base_tar, &base_tar, &limits).unwrap();
    assert_eq!(image.entry_kind("/tmp"), Some(FileKind::Dir));

    let mut top = Builder::new(Vec::new());
    add_file(&mut top, ".wh..wh..opq", b"", 0o644, 0, 0, 0);
    add_file(&mut top, "c", b"c", 0o644, 0, 0, 4);
    let top_tar = finish(top);
    apply(&mut image, TAR, &top_tar, &top_tar, &limits).unwrap();
    assert_eq!(image.entry_kind("/a"), None);
    assert_eq!(image.entry_kind("/d"), None);
    assert_eq!(image.entry_kind("/tmp"), None);
    assert_eq!(image.read_file("/c"), Some(b"c".to_vec()));
    assert_eq!(image.metadata("/"), Some(NodeMeta::dir_default()));
}

#[test]
fn zstd_single_and_multi_frame_fixtures_apply() {
    let limits = Limits::default();
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let tar = fs::read(fixture_dir.join("zstd_layer.tar")).unwrap();
    let single = fs::read(fixture_dir.join("zstd_layer.tar.zstd")).unwrap();
    let multi = fs::read(fixture_dir.join("zstd_multi.tar.zstd")).unwrap();
    for blob in [&single, &multi] {
        let mut image = FilesystemImage::new();
        apply(&mut image, ZSTD, blob, &tar, &limits).unwrap();
        assert_eq!(image.read_file("/zstd.txt"), Some(b"zstd-layer\n".to_vec()));
        assert_eq!(image.metadata("/zstd.txt"), Some(meta(0o640, 7, 8, 123456)));
    }
    assert_eq!(
        parse_layer_media_type(ZSTD),
        Some(dinoe_oci::model::LayerCompression::Zstd)
    );
}

#[test]
fn gzip_multi_member_and_trailing_data_handling() {
    let limits = Limits::default();
    let mut builder = Builder::new(Vec::new());
    add_file(&mut builder, "a/b.txt", b"member-data", 0o644, 0, 0, 5);
    let tar = finish(builder);
    let split = 1024;
    let mut blob = gzip(&tar[..split]);
    blob.extend_from_slice(&gzip(&tar[split..]));
    let mut image = FilesystemImage::new();
    apply(&mut image, GZIP, &blob, &tar, &limits).unwrap();
    assert_eq!(image.read_file("/a/b.txt"), Some(b"member-data".to_vec()));
    assert_eq!(image.metadata("/a"), Some(NodeMeta::dir_default()));

    // Garbage appended after a valid gzip member must not be accepted.
    let mut corrupt = gzip(&tar);
    corrupt.extend_from_slice(b"not-gzip-trailing");
    let mut untouched = FilesystemImage::new();
    let before = untouched.clone();
    let err = apply(&mut untouched, GZIP, &corrupt, &tar, &limits).unwrap_err();
    assert!(matches!(err, OciError::Layer(_)), "{err}");
    assert_eq!(untouched, before);
}

#[test]
fn rejects_malformed_unsupported_and_untrusted_layers_atomically() {
    let limits = Limits::default();
    let mut image = FilesystemImage::new();
    image.add_file("/seed", b"seed").unwrap();
    let before = image.clone();

    let mut valid = Builder::new(Vec::new());
    add_file(&mut valid, "ok.txt", b"ok", 0o644, 0, 0, 1);
    let valid_tar = finish(valid);

    // Media type/diff_id/blob errors.
    assert!(matches!(
        apply_oci_layer(
            &mut image,
            "application/octet-stream",
            &valid_tar,
            &diff_id(&valid_tar),
            &limits
        ),
        Err(OciError::UnsupportedMediaType(_))
    ));
    assert!(matches!(
        apply_oci_layer(
            &mut image,
            TAR,
            &valid_tar,
            &format!("sha256:{}", "0".repeat(64)),
            &limits
        ),
        Err(OciError::Layer(_))
    ));
    assert!(matches!(
        apply_oci_layer(&mut image, TAR, &valid_tar, "md5:abc", &limits),
        Err(OciError::Layer(_))
    ));
    assert_eq!(image, before);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated tar", valid_tar[..valid_tar.len() - 512].to_vec()),
        ("non-block-aligned", [valid_tar.clone(), vec![0]].concat()),
        ("trailing non-zero", {
            let mut tar = valid_tar.clone();
            tar.extend_from_slice(b"garbage");
            tar
        }),
        ("absolute path", raw_tar(b"/abs", b'0', b"x")),
        ("dotdot path", raw_tar(b"../escape", b'0', b"x")),
        ("invalid utf8 path", raw_tar(b"bad\xffname", b'0', b"x")),
        ("duplicate path", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, "./dup", b"a", 0o644, 0, 0, 1);
            add_file(&mut b, "dup", b"b", 0o644, 0, 0, 1);
            finish(b)
        }),
        ("bad mode", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, "m", b"x", 0o10000, 0, 0, 1);
            finish(b)
        }),
        ("block", {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Block, 0o600, 0, 0, 1);
            b.append_data(&mut h, "blk", &[][..]).unwrap();
            finish(b)
        }),
        ("fifo", {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Fifo, 0o600, 0, 0, 1);
            b.append_data(&mut h, "fifo", &[][..]).unwrap();
            finish(b)
        }),
        ("continuous", {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Continuous, 0o600, 0, 0, 1);
            h.set_size(1);
            b.append_data(&mut h, "cont", &b"x"[..]).unwrap();
            finish(b)
        }),
        ("gnu sparse", {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::GNUSparse, 0o600, 0, 0, 1);
            b.append_data(&mut h, "sparse", &[][..]).unwrap();
            finish(b)
        }),
        ("whiteout empty name", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, ".wh.", b"", 0o644, 0, 0, 0);
            finish(b)
        }),
        ("whiteout non-empty", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, ".wh.target", b"x", 0o644, 0, 0, 0);
            finish(b)
        }),
        ("whiteout invalid nested", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, ".wh..wh.foo", b"", 0o644, 0, 0, 0);
            finish(b)
        }),
        ("whiteout marker symlink", {
            let mut b = Builder::new(Vec::new());
            add_link(&mut b, EntryType::Symlink, ".wh.foo", "bar", 0o777, 0, 0, 0);
            finish(b)
        }),
        ("whiteout in parent component", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, "a/.wh.x/b", b"", 0o644, 0, 0, 0);
            finish(b)
        }),
        ("directory non-zero size", {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Directory, 0o755, 0, 0, 1);
            h.set_size(1);
            b.append_data(&mut h, "d", &b"x"[..]).unwrap();
            finish(b)
        }),
        ("root file", {
            let mut b = Builder::new(Vec::new());
            add_file(&mut b, "./", b"x", 0o644, 0, 0, 1);
            finish(b)
        }),
        ("empty tar", Vec::new()),
        ("tar of zeros only less than two blocks", vec![0u8; 512]),
    ];
    for (name, tar) in cases {
        let before = image.clone();
        let result = apply(&mut image, TAR, &tar, &tar, &limits);
        assert!(result.is_err(), "case {name} unexpectedly succeeded");
        assert_eq!(image, before, "case {name} mutated image on error");
    }

    // Hardlink to missing target and directory target fail atomically.
    let mut hard = Builder::new(Vec::new());
    add_link(&mut hard, EntryType::Link, "h", "missing", 0o644, 0, 0, 1);
    let hard_tar = finish(hard);
    let before = image.clone();
    assert!(apply(&mut image, TAR, &hard_tar, &hard_tar, &limits).is_err());
    assert_eq!(image, before);

    let mut hard_dir = Builder::new(Vec::new());
    add_dir(&mut hard_dir, "dir/", meta(0o755, 0, 0, 1));
    add_link(&mut hard_dir, EntryType::Link, "h", "dir", 0o644, 0, 0, 1);
    let hard_dir_tar = finish(hard_dir);
    let before = image.clone();
    assert!(apply(&mut image, TAR, &hard_dir_tar, &hard_dir_tar, &limits).is_err());
    assert_eq!(image, before);

    // Existing symlink parents are never followed.
    let mut sym = Builder::new(Vec::new());
    add_link(
        &mut sym,
        EntryType::Symlink,
        "linkdir",
        "seed",
        0o777,
        0,
        0,
        1,
    );
    add_file(&mut sym, "linkdir/through", b"x", 0o644, 0, 0, 1);
    // (Builder may resolve path before writing; construct separate layer
    // only if header append accepted it.)
    if let Ok(tar) = std::panic::catch_unwind(|| finish(sym)) {
        let before = image.clone();
        let result = apply(&mut image, TAR, &tar, &tar, &limits);
        assert!(result.is_err(), "symlink parent traversal must fail");
        assert_eq!(image, before);
    }

    // Per-file limit and post-apply fs limit.
    let mut big = Builder::new(Vec::new());
    add_file(&mut big, "big", &[b'x'; 64], 0o644, 0, 0, 1);
    let big_tar = finish(big);
    let small = Limits {
        max_file_bytes: 32,
        ..Limits::default()
    };
    let before = image.clone();
    assert!(matches!(
        apply(&mut image, TAR, &big_tar, &big_tar, &small),
        Err(OciError::LimitExceeded(_))
    ));
    assert_eq!(image, before);
    let small_fs = Limits {
        max_fs_bytes: 8,
        ..Limits::default()
    };
    assert!(matches!(
        apply(&mut image, TAR, &big_tar, &big_tar, &small_fs),
        Err(OciError::LimitExceeded(_))
    ));
    assert_eq!(image, before);
}

#[test]
fn pax_mtime_xattrs_uid_gid_and_gnu_long_names_and_links() {
    let limits = Limits::default();
    let mut builder = Builder::new(Vec::new());
    builder
        .append_pax_extensions([
            ("mtime", b"123.75".as_slice()),
            ("SCHILY.xattr.user.test", b"abc".as_slice()),
            ("uid", b"1234".as_slice()),
            ("gid", b"2345".as_slice()),
            ("path", b"pax/path/file.txt".as_slice()),
        ])
        .unwrap();
    let mut header = make_header(EntryType::Regular, 0o640, 0, 0, 999);
    header.set_size(3);
    builder
        .append_data(&mut header, "placeholder", &b"pax"[..])
        .unwrap();
    let long_dir = format!("long/{}", "a".repeat(150));
    add_file(&mut builder, &long_dir, b"long", 0o600, 1, 2, 77);
    let long_target = format!("../{}/target", "b".repeat(140));
    let long_link = format!("longlink/{}", "c".repeat(120));
    add_link(
        &mut builder,
        EntryType::Symlink,
        &long_link,
        &long_target,
        0o777,
        3,
        4,
        88,
    );
    let tar = finish(builder);
    let blob = gzip(&tar);
    let mut image = FilesystemImage::new();
    apply(&mut image, GZIP, &blob, &tar, &limits).unwrap();
    let expected_meta = meta(0o640, 1234, 2345, 123);
    assert_eq!(image.metadata("/pax/path/file.txt"), Some(expected_meta));
    assert_eq!(image.read_file("/pax/path/file.txt"), Some(b"pax".to_vec()));
    assert_eq!(
        image.read_file(&format!("/{long_dir}")),
        Some(b"long".to_vec())
    );
    assert_eq!(
        image.entry_kind(&format!("/{long_link}")),
        Some(FileKind::Symlink)
    );
    assert_eq!(
        image.symlink_metadata(&format!("/{long_link}")),
        Some(meta(0o777, 3, 4, 88))
    );

    // PAX negative fractional mtime floors to integer seconds.
    let mut negative = Builder::new(Vec::new());
    negative
        .append_pax_extensions([("mtime", b"-0.5".as_slice()), ("path", b"neg".as_slice())])
        .unwrap();
    let mut header = make_header(EntryType::Regular, 0o644, 0, 0, 0);
    header.set_size(1);
    negative
        .append_data(&mut header, "placeholder", &b"x"[..])
        .unwrap();
    let negative_tar = finish(negative);
    let mut image = FilesystemImage::new();
    apply(&mut image, TAR, &negative_tar, &negative_tar, &limits).unwrap();
    assert_eq!(image.metadata("/neg"), Some(meta(0o644, 0, 0, -1)));

    // Malformed PAX numeric fields are rejected rather than silently falling
    // back to raw header fields.
    for (key, value) in [
        ("size", "not-a-number"),
        ("uid", "-1"),
        ("gid", "99999999999999999999999999"),
    ] {
        let mut bad_pax = Builder::new(Vec::new());
        bad_pax
            .append_pax_extensions([(key, value.as_bytes())])
            .unwrap();
        let mut header = make_header(EntryType::Regular, 0o644, 0, 0, 0);
        header.set_size(0);
        bad_pax
            .append_data(&mut header, "placeholder", &[][..])
            .unwrap();
        let bad_tar = finish(bad_pax);
        let mut image = FilesystemImage::new();
        let result = apply(&mut image, TAR, &bad_tar, &bad_tar, &limits);
        assert!(result.is_err(), "PAX {key}={value} unexpectedly accepted");
    }

    // PAX sparse keys are rejected.
    let mut sparse = Builder::new(Vec::new());
    sparse
        .append_pax_extensions([("GNU.sparse.name", b"sparse".as_slice())])
        .unwrap();
    let mut header = make_header(EntryType::Regular, 0o644, 0, 0, 0);
    header.set_size(0);
    sparse
        .append_data(&mut header, "placeholder", &[][..])
        .unwrap();
    let sparse_tar = finish(sparse);
    let mut image = FilesystemImage::new();
    let err = apply(&mut image, TAR, &sparse_tar, &sparse_tar, &limits).unwrap_err();
    assert!(err.to_string().contains("sparse"), "{err}");
}

#[test]
fn whiteout_and_symlink_parent_edge_cases() {
    let limits = Limits::default();
    let mut base = Builder::new(Vec::new());
    add_dir(&mut base, "d/", meta(0o700, 1, 1, 10));
    add_file(&mut base, "d/x", b"x", 0o644, 0, 0, 11);
    add_link(&mut base, EntryType::Symlink, "lnk", "d", 0o777, 0, 0, 12);
    let base_tar = finish(base);
    let mut image = FilesystemImage::new();
    apply(&mut image, TAR, &base_tar, &base_tar, &limits).unwrap();

    // Explicit whiteout of a missing path is a no-op and preserves parents.
    let mut w = Builder::new(Vec::new());
    add_file(&mut w, "d/.wh.missing", b"", 0o644, 0, 0, 0);
    add_file(&mut w, "missing/.wh.also", b"", 0o644, 0, 0, 0);
    let w_tar = finish(w);
    let before_d = image.metadata("/d");
    apply(&mut image, TAR, &w_tar, &w_tar, &limits).unwrap();
    assert_eq!(image.metadata("/d"), before_d);
    assert_eq!(image.read_file("/d/x"), Some(b"x".to_vec()));

    // Opaque marker under a symlink parent is rejected (not followed).
    let mut bad = Builder::new(Vec::new());
    add_file(&mut bad, "lnk/.wh..wh..opq", b"", 0o644, 0, 0, 0);
    let bad_tar = finish(bad);
    let before = image.clone();
    let err = apply(&mut image, TAR, &bad_tar, &bad_tar, &limits).unwrap_err();
    assert!(
        err.to_string().contains("not a directory") || err.to_string().contains("NotDir"),
        "{err}"
    );
    assert_eq!(image, before);

    // Explicit whiteout under a symlink parent likewise fails.
    let mut bad2 = Builder::new(Vec::new());
    add_file(&mut bad2, "lnk/.wh.x", b"", 0o644, 0, 0, 0);
    let bad2_tar = finish(bad2);
    let err = apply(&mut image, TAR, &bad2_tar, &bad2_tar, &limits).unwrap_err();
    assert!(err.to_string().contains("not a directory"), "{err}");
    assert_eq!(image, before);

    // Whiteout of a directory removes its subtree recursively.
    let mut wd = Builder::new(Vec::new());
    add_file(&mut wd, ".wh.d", b"", 0o644, 0, 0, 0);
    let wd_tar = finish(wd);
    apply(&mut image, TAR, &wd_tar, &wd_tar, &limits).unwrap();
    assert_eq!(image.entry_kind("/d"), None);
    assert_eq!(image.read_file("/lnk/x"), None);
    assert_eq!(image.entry_kind("/lnk"), Some(FileKind::Symlink));
}

// Keep imports used once layout tests live in a separate file.
#[allow(dead_code)]
fn _unused(_: &Path, _: PathBuf) {}

#[test]
fn rejects_dot_whiteout_markers_and_oversized_paths_atomically() {
    let limits = Limits::default();
    let mut image = FilesystemImage::new();
    image.add_dir("/d").unwrap();
    image.add_file("/d/keep", b"keep").unwrap();
    image.add_dir("/d/sub").unwrap();
    image.add_file("/d/sub/x", b"x").unwrap();
    let before = image.clone();

    for marker in ["d/.wh..", "d/sub/.wh...", ".wh..", ".wh..."] {
        let mut builder = Builder::new(Vec::new());
        add_file(&mut builder, marker, b"", 0o644, 0, 0, 0);
        let tar = finish(builder);
        let err = apply(&mut image, TAR, &tar, &tar, &limits).unwrap_err();
        assert!(
            err.to_string().contains("whiteout"),
            "marker {marker}: {err}"
        );
        assert_eq!(image, before, "marker {marker} mutated image");
    }

    // Oversized PAX paths (single very long name and a pathologically long
    // run of relative components) must be rejected before large allocations.
    for long_path in [
        vec![b'a'; 5000],
        "a/".repeat(3000).into_bytes(),
        format!("./{}/f", "b/".repeat(3000)).into_bytes(),
    ] {
        let mut builder = Builder::new(Vec::new());
        builder
            .append_pax_extensions([("path", long_path.as_slice())])
            .unwrap();
        let mut header = make_header(EntryType::Regular, 0o644, 0, 0, 1);
        header.set_size(1);
        builder
            .append_data(&mut header, "placeholder", &b"x"[..])
            .unwrap();
        let tar = finish(builder);
        let err = apply(&mut image, TAR, &tar, &tar, &limits).unwrap_err();
        assert!(err.to_string().contains("PATH_MAX"), "{err}");
        assert_eq!(image, before, "oversized path mutated image");
    }
}

#[test]
fn converts_lower_files_to_directories_with_whiteouts() {
    let limits = Limits::default();
    let mut image = FilesystemImage::new();
    image.add_file("/foo", b"old-foo").unwrap();
    image.add_file("/bar", b"old-bar").unwrap();
    image.add_file("/baz", b"old-baz").unwrap();
    image.add_file("/keep", b"keep").unwrap();

    let mut top = Builder::new(Vec::new());
    // lower /foo is a regular file: opaque whiteout has no lower children to hide
    add_file(&mut top, "foo/.wh..wh..opq", b"", 0o644, 0, 0, 0);
    add_dir(&mut top, "foo/", meta(0o755, 0, 0, 50));
    add_file(&mut top, "foo/child", b"child", 0o644, 0, 0, 51);
    // lower /bar is a regular file: explicit whiteout target has no lower parent dir
    add_file(&mut top, "bar/.wh.old", b"", 0o644, 0, 0, 0);
    add_dir(&mut top, "bar/", meta(0o750, 1, 2, 52));
    add_file(&mut top, "bar/new", b"new", 0o644, 1, 2, 53);
    // nested opaque whiteout under a lower regular-file ancestor
    add_file(&mut top, "baz/sub/.wh..wh..opq", b"", 0o644, 0, 0, 0);
    add_dir(&mut top, "baz/", meta(0o755, 0, 0, 54));
    add_dir(&mut top, "baz/sub/", meta(0o700, 0, 0, 55));
    add_file(&mut top, "baz/sub/x", b"x", 0o600, 0, 0, 56);
    let top_tar = finish(top);
    apply(&mut image, TAR, &top_tar, &top_tar, &limits).unwrap();

    assert_eq!(image.entry_kind("/foo"), Some(FileKind::Dir));
    assert_eq!(image.metadata("/foo"), Some(meta(0o755, 0, 0, 50)));
    assert_eq!(image.read_file("/foo/child"), Some(b"child".to_vec()));
    assert_eq!(image.entry_kind("/bar"), Some(FileKind::Dir));
    assert_eq!(image.metadata("/bar"), Some(meta(0o750, 1, 2, 52)));
    assert_eq!(image.read_file("/bar/new"), Some(b"new".to_vec()));
    assert_eq!(image.entry_kind("/baz"), Some(FileKind::Dir));
    assert_eq!(image.read_file("/baz/sub/x"), Some(b"x".to_vec()));
    assert_eq!(image.read_file("/keep"), Some(b"keep".to_vec()));
    image.validate(&limits).unwrap();
    let encoded = image.encode().unwrap();
    assert_eq!(FilesystemImage::decode(&encoded).unwrap(), image);
}

fn raw_zstd_raw_block_frame(window_descriptor: u8, data: &[u8]) -> Vec<u8> {
    assert!(!data.is_empty() && data.len() <= 128 * 1024);
    let mut out = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, window_descriptor];
    let header = ((data.len() as u32) << 3) | 1; // last raw block
    out.extend_from_slice(&header.to_le_bytes()[..3]);
    out.extend_from_slice(data);
    out
}

#[test]
fn rejects_skippable_zstd_large_window_and_global_pax_headers() {
    let limits = Limits::default();
    let mut image = FilesystemImage::new();
    image.add_file("/seed", b"seed").unwrap();
    let before = image.clone();

    let mut builder = Builder::new(Vec::new());
    add_file(&mut builder, "raw.txt", b"raw-block", 0o644, 0, 0, 1);
    let tar = finish(builder);
    // A syntactically valid zstd frame with a 16 KiB window decodes.
    let small_window = raw_zstd_raw_block_frame(0x20, &tar);
    let mut decoded = FilesystemImage::new();
    apply(&mut decoded, ZSTD, &small_window, &tar, &limits).unwrap();
    assert_eq!(decoded.read_file("/raw.txt"), Some(b"raw-block".to_vec()));
    // The same frame declaring a 64 MiB window (window descriptor 0x80)
    // exceeds the 32 MiB zstd window bound and is rejected atomically.
    let large_window = raw_zstd_raw_block_frame(0x80, &tar);
    let err = apply(&mut image, ZSTD, &large_window, &tar, &limits).unwrap_err();
    assert!(err.to_string().contains("zstd"), "{err}");
    assert_eq!(image, before);

    // Skippable zstd frames are rejected, including when appended after a
    // valid frame (atomicity must hold after partial decompression).
    let skippable = [0x50u8, 0x2A, 0x4D, 0x18, 0x04, 0x00, 0x00, 0x00, 1, 2, 3, 4];
    let err = apply(&mut image, ZSTD, &skippable, &tar, &limits).unwrap_err();
    assert!(err.to_string().contains("zstd"), "{err}");
    assert_eq!(image, before);
    let mut valid = small_window.clone();
    valid.extend_from_slice(&skippable);
    let err = apply(&mut image, ZSTD, &valid, &tar, &limits).unwrap_err();
    assert!(err.to_string().contains("zstd"), "{err}");
    assert_eq!(image, before);

    // PAX global header entries are unsupported and rejected.
    let mut global = Builder::new(Vec::new());
    let mut header = make_header(EntryType::XGlobalHeader, 0o644, 0, 0, 0);
    let pax = b"path=ignored\n";
    header.set_size(pax.len() as u64);
    global
        .append_data(&mut header, "pax_global_header", &pax[..])
        .unwrap();
    add_file(&mut global, "file", b"x", 0o644, 0, 0, 1);
    let global_tar = finish(global);
    let err = apply(&mut image, TAR, &global_tar, &global_tar, &limits).unwrap_err();
    assert!(
        err.to_string().contains("unsupported tar entry type"),
        "{err}"
    );
    assert_eq!(image, before);
}

#[test]
fn applies_character_devices_bounds_whiteouts_and_hardlinks() {
    let limits = Limits::default();
    let mut image = FilesystemImage::new();
    let mut base = Builder::new(Vec::new());
    add_dir(&mut base, "dev/", meta(0o755, 0, 0, 10));
    add_char(&mut base, "dev/null", 1, 3, 0o666, 0, 0, 11);
    add_char(&mut base, "dev/custom", 0xabc, 0x12345, 0o600, 7, 8, 12);
    add_link(
        &mut base,
        EntryType::Link,
        "dev/custom-link",
        "dev/custom",
        0o600,
        7,
        8,
        13,
    );
    add_file(&mut base, "swap", b"regular", 0o644, 0, 0, 14);
    let base_tar = finish(base);
    apply(&mut image, TAR, &base_tar, &base_tar, &limits).unwrap();
    assert_eq!(
        image.device_id("/dev/null"),
        Some(DeviceId::new(1, 3).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/custom"),
        Some(DeviceId::new(0xabc, 0x12345).unwrap())
    );
    assert_eq!(
        image.device_id("/dev/custom-link"),
        Some(DeviceId::new(0xabc, 0x12345).unwrap())
    );
    assert_eq!(image.entry_kind("/dev/custom"), Some(FileKind::CharDevice));
    assert_eq!(image.read_file("/dev/custom"), None);
    assert_eq!(
        image.symlink_metadata("/dev/custom"),
        Some(meta(0o600, 7, 8, 13))
    );
    assert_eq!(image.metadata("/dev/null"), Some(meta(0o666, 0, 0, 11)));

    let mut top = Builder::new(Vec::new());
    add_file(&mut top, "dev/.wh.null", b"", 0o644, 0, 0, 0);
    add_char(&mut top, "swap", 1, 5, 0o640, 1, 2, 20);
    add_dir(&mut top, "replace-dir/", meta(0o755, 0, 0, 21));
    add_file(&mut top, "replace-dir/child", b"x", 0o644, 0, 0, 22);
    let top_tar = finish(top);
    apply(&mut image, TAR, &top_tar, &top_tar, &limits).unwrap();
    assert_eq!(image.device_id("/dev/null"), None);
    assert_eq!(image.device_id("/swap"), Some(DeviceId::new(1, 5).unwrap()));
    assert_eq!(image.read_file("/swap"), None);
    assert_eq!(image.entry_kind("/replace-dir"), Some(FileKind::Dir));
    let mut replace_dir = Builder::new(Vec::new());
    add_char(&mut replace_dir, "replace-dir", 1, 7, 0o666, 0, 0, 23);
    let replace_tar = finish(replace_dir);
    apply(&mut image, TAR, &replace_tar, &replace_tar, &limits).unwrap();
    assert_eq!(
        image.device_id("/replace-dir"),
        Some(DeviceId::new(1, 7).unwrap())
    );
    assert_eq!(image.entry_kind("/replace-dir/child"), None);

    // Replacing a device with a regular file works and round-trips.
    let mut replace = Builder::new(Vec::new());
    add_file(&mut replace, "dev/custom", b"file", 0o644, 0, 0, 30);
    let replace_tar = finish(replace);
    apply(&mut image, TAR, &replace_tar, &replace_tar, &limits).unwrap();
    assert_eq!(image.device_id("/dev/custom"), None);
    assert_eq!(image.read_file("/dev/custom"), Some(b"file".to_vec()));
    assert_eq!(
        image.device_id("/dev/custom-link"),
        Some(DeviceId::new(0xabc, 0x12345).unwrap())
    );
    let encoded = image.encode().unwrap();
    assert_eq!(encoded[8..10], 3u16.to_le_bytes());
    let decoded = FilesystemImage::decode(&encoded).unwrap();
    assert_eq!(decoded, image);

    // Invalid character device entries are rejected atomically.
    let before = image.clone();
    let invalid_cases: Vec<Vec<u8>> = vec![
        {
            let mut b = Builder::new(Vec::new());
            add_char(&mut b, "./", 0, 0, 0o666, 0, 0, 1);
            finish(b)
        },
        {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Char, 0o666, 0, 0, 1);
            h.set_device_major(1).unwrap();
            h.set_device_minor(3).unwrap();
            h.set_size(1);
            b.append_data(&mut h, "bad-size", &b"x"[..]).unwrap();
            finish(b)
        },
        {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Char, 0o666, 0, 0, 1);
            h.set_device_major(0x1000).unwrap();
            h.set_device_minor(0).unwrap();
            b.append_data(&mut h, "bad-major", &[][..]).unwrap();
            finish(b)
        },
        {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Char, 0o666, 0, 0, 1);
            h.set_device_major(0).unwrap();
            h.set_device_minor(0x10_0000).unwrap();
            b.append_data(&mut h, "bad-minor", &[][..]).unwrap();
            finish(b)
        },
        {
            let mut b = Builder::new(Vec::new());
            let mut h = make_header(EntryType::Char, 0o666, 0, 0, 1);
            h.set_device_major(1).unwrap();
            h.set_device_minor(3).unwrap();
            b.append_data(&mut h, "ok", &[][..]).unwrap();
            add_link(&mut b, EntryType::Block, "blk", "ok", 0o600, 0, 0, 2);
            finish(b)
        },
    ];
    for tar in invalid_cases {
        let err = apply(&mut image, TAR, &tar, &tar, &limits).unwrap_err();
        assert!(matches!(err, OciError::Layer(_)), "{err:?}");
        assert_eq!(image, before);
    }
}
