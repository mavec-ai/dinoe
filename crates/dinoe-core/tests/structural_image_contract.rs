use dinoe_core::{FileKind, FilesystemImage, Limits, NodeMeta, Timestamp};

fn meta(mode: u32, uid: u32, gid: u32, sec: i64) -> NodeMeta {
    NodeMeta::new(mode, uid, gid, Timestamp { sec, nsec: 7 })
}

#[test]
fn structural_builder_mutations_preserve_parent_metadata_and_links() {
    let root_meta = meta(0o750, 1, 2, 10);
    let tmp_meta = meta(0o777, 3, 4, 11);
    let parent_meta = meta(0o711, 5, 6, 12);
    let mut image = FilesystemImage::new();
    image.set_metadata("/", root_meta).unwrap();
    image.set_metadata("/tmp", tmp_meta).unwrap();
    image.add_dir("/parent").unwrap();
    image.set_metadata("/parent", parent_meta).unwrap();
    image.add_file("/parent/f", b"data").unwrap();
    image.add_symlink("/parent/l", "f").unwrap();
    image.add_dir("/parent/sub").unwrap();
    image.add_hard_link("/parent/f", "/parent/f2").unwrap();
    assert_eq!(image.metadata("/"), Some(root_meta));
    assert_eq!(image.metadata("/tmp"), Some(tmp_meta));
    assert_eq!(image.metadata("/parent"), Some(parent_meta));
    assert_eq!(image.metadata("/parent/f"), Some(NodeMeta::file_default()));
    assert_eq!(image.metadata("/parent/f2"), Some(NodeMeta::file_default()));
    assert_eq!(image.metadata("/parent/sub"), Some(NodeMeta::dir_default()));
    // stat follows the final symlink; lstat reports the symlink inode.
    assert_eq!(image.metadata("/parent/l"), Some(NodeMeta::file_default()));
    assert_eq!(
        image.symlink_metadata("/parent/l"),
        Some(NodeMeta::symlink_default())
    );

    // Removing one link preserves the shared inode and parent metadata.
    assert!(image.remove_path("/parent/f2").unwrap());
    assert_eq!(image.read_file("/parent/f"), Some(b"data".to_vec()));
    assert_eq!(image.entry_kind("/parent/f2"), None);
    assert_eq!(image.metadata("/parent"), Some(parent_meta));
    assert!(!image.remove_path("/parent/missing").unwrap());
    assert_eq!(image.metadata("/parent"), Some(parent_meta));

    // Replacing a non-directory detaches only that link; parent untouched.
    image.add_file("/parent/f2", b"replacement").unwrap();
    image
        .set_metadata("/parent/f2", meta(0o600, 7, 8, 13))
        .unwrap();
    assert_eq!(image.read_file("/parent/f"), Some(b"data".to_vec()));
    assert_eq!(image.read_file("/parent/f2"), Some(b"replacement".to_vec()));
    assert_eq!(image.metadata("/parent/f"), Some(NodeMeta::file_default()));
    assert_eq!(image.metadata("/parent/f2"), Some(meta(0o600, 7, 8, 13)));
    assert_eq!(image.metadata("/parent"), Some(parent_meta));

    // clear_dir recursively removes children, fixes directory link counts and
    // preserves both the directory and parent metadata.
    image.add_file("/parent/sub/deep", b"deep").unwrap();
    image.add_dir("/parent/sub/more").unwrap();
    let removed = image.clear_dir("/parent").unwrap();
    assert_eq!(removed, 4); // f, l, f2, sub
    assert_eq!(image.entry_kind("/parent/f"), None);
    assert_eq!(image.entry_kind("/parent/l"), None);
    assert_eq!(image.entry_kind("/parent/sub"), None);
    assert_eq!(image.metadata("/parent"), Some(parent_meta));
    assert_eq!(image.metadata("/"), Some(root_meta));
    image.validate(&Limits::default()).unwrap();

    // Opaque clear on a missing directory is a no-op; non-directory/symlink
    // components are rejected, not followed.
    assert_eq!(image.clear_dir("/no/such/dir").unwrap(), 0);
    image.add_symlink("/parent/link", "/tmp").unwrap();
    assert!(image.clear_dir("/parent/link").is_err());
    assert!(image.clear_dir("/parent/link/child").is_err());
    assert!(image.remove_path("/parent/link/x").is_err());
    image.add_file("/parent/plain", b"p").unwrap();
    assert!(image.clear_dir("/parent/plain").is_err());

    // Recursive removal drops subtree links but keeps an outside hardlink.
    image.add_dir("/subtree").unwrap();
    image.set_metadata("/subtree", parent_meta).unwrap();
    image.add_file("/subtree/file", b"shared").unwrap();
    image.add_hard_link("/subtree/file", "/outside").unwrap();
    image.add_dir("/subtree/child").unwrap();
    assert!(image.remove_path("/subtree").unwrap());
    assert_eq!(image.entry_kind("/subtree"), None);
    assert_eq!(image.read_file("/outside"), Some(b"shared".to_vec()));
    assert_eq!(image.metadata("/"), Some(root_meta));
    image.validate(&Limits::default()).unwrap();

    // Removing the root is rejected; clearing the root keeps root metadata.
    assert!(image.remove_path("/").is_err());
    image.add_file("/extra", b"x").unwrap();
    let removed = image.clear_dir("/").unwrap();
    assert!(removed >= 3); // tmp, parent, outside, extra
    assert_eq!(image.entry_kind("/tmp"), None);
    assert_eq!(image.entry_kind("/extra"), None);
    assert_eq!(image.metadata("/"), Some(root_meta));
    image.validate(&Limits::default()).unwrap();
}

#[test]
fn entry_kind_set_metadata_and_hardlink_with_meta_semantics() {
    let root_meta = meta(0o755, 1, 1, 20);
    let dir_meta = meta(0o700, 2, 2, 21);
    let shared_meta = meta(0o4755, 3, 4, 22);
    let mut image = FilesystemImage::new();
    image.set_metadata("/", root_meta).unwrap();
    image.add_dir("/existing").unwrap();
    image.set_metadata("/existing", dir_meta).unwrap();
    image.add_file("/target", b"target-data").unwrap();
    image
        .add_hard_link_with_meta("/target", "/dirlink", shared_meta)
        .unwrap();
    assert_eq!(image.entry_kind("/target"), Some(FileKind::File));
    assert_eq!(image.entry_kind("/dirlink"), Some(FileKind::File));
    assert_eq!(image.metadata("/target"), Some(shared_meta));
    assert_eq!(image.metadata("/dirlink"), Some(shared_meta));
    assert_eq!(image.read_file("/dirlink"), Some(b"target-data".to_vec()));
    assert_eq!(image.metadata("/"), Some(root_meta));

    // Existing destination directory is removed recursively; existing parent
    // directory metadata is preserved while missing parents get defaults.
    image.add_file("/existing/f", b"f").unwrap();
    image.add_dir("/existing/sub").unwrap();
    image.add_file("/existing/sub/x", b"x").unwrap();
    let dest_meta = meta(0o600, 9, 9, 23);
    image
        .add_hard_link_with_meta("/target", "/existing/new/link", dest_meta)
        .unwrap();
    assert_eq!(image.entry_kind("/existing/new"), Some(FileKind::Dir));
    assert_eq!(
        image.metadata("/existing/new"),
        Some(NodeMeta::dir_default())
    );
    assert_eq!(image.metadata("/existing/new/link"), Some(dest_meta));
    assert_eq!(
        image.read_file("/existing/new/link"),
        Some(b"target-data".to_vec())
    );
    assert_eq!(image.metadata("/existing"), Some(dir_meta));

    // Replacing an existing directory with a hardlink removes its subtree.
    image
        .add_hard_link_with_meta("/target", "/existing/sub", dest_meta)
        .unwrap();
    assert_eq!(image.entry_kind("/existing/sub"), Some(FileKind::File));
    assert_eq!(
        image.read_file("/existing/sub"),
        Some(b"target-data".to_vec())
    );
    assert_eq!(image.entry_kind("/existing/sub/x"), None);
    assert_eq!(image.metadata("/existing"), Some(dir_meta));

    // Replacing a file with a hardlink to itself just updates metadata.
    image
        .add_hard_link_with_meta("/target", "/target", meta(0o644, 5, 5, 24))
        .unwrap();
    assert_eq!(image.metadata("/target"), Some(meta(0o644, 5, 5, 24)));

    // Error cases.
    assert!(
        image
            .add_hard_link_with_meta("/missing", "/x", dest_meta)
            .is_err()
    );
    assert!(
        image
            .add_hard_link_with_meta("/existing", "/x", dest_meta)
            .is_err()
    );
    assert!(image.add_hard_link_with_meta("/", "/x", dest_meta).is_err());
    assert!(
        image
            .add_hard_link_with_meta("/target", "/", dest_meta)
            .is_err()
    );
    assert!(
        image
            .add_hard_link_with_meta("/target", "/x", meta(0o10000, 0, 0, 1))
            .is_err()
    );
    assert!(image.set_metadata("/missing", dest_meta).is_err());
    assert!(image.set_metadata("/target", meta(0o644, 0, 0, 1)).is_ok());
    assert!(
        image
            .set_metadata("/target", meta(0o10000, 0, 0, 1))
            .is_err()
    );

    // set_metadata changes every hard link of the inode.
    image
        .set_metadata("/target", meta(0o640, 6, 7, 25))
        .unwrap();
    assert_eq!(image.metadata("/existing/sub"), Some(meta(0o640, 6, 7, 25)));

    // Entry-kind lookup never follows a final or parent symlink.
    image.add_symlink("/sym", "target").unwrap();
    assert_eq!(image.entry_kind("/sym"), Some(FileKind::Symlink));
    assert_eq!(image.entry_kind("/sym/anything"), None);
    assert_eq!(image.entry_kind("/missing"), None);
    image.validate(&Limits::default()).unwrap();

    let encoded = image.encode().unwrap();
    let decoded = FilesystemImage::decode(&encoded).unwrap();
    assert_eq!(decoded, image);
    assert_eq!(decoded.encode().unwrap(), encoded);
}
