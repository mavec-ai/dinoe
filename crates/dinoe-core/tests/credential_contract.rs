use dinoe_core::{Credentials, Error, FilesystemImage, NodeMeta, RunStatus, Sandbox, Timestamp};

const CRED: &[u8] = include_bytes!("../../../guest/fixtures/cred.elf");

fn meta(mode: u32, uid: u32, gid: u32) -> NodeMeta {
    NodeMeta::new(mode, uid, gid, Timestamp::INITIAL)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn probe_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image
        .add_dir_with_meta("/probe", meta(0o755, 0, 0))
        .unwrap();
    image
        .add_file_with_meta("/probe/secret", b"s", meta(0o400, 0, 0))
        .unwrap();
    image
        .add_file_with_meta("/probe/readable", b"r", meta(0o444, 0, 0))
        .unwrap();
    image
        .add_dir_with_meta("/probe/ro", meta(0o555, 0, 0))
        .unwrap();
    image
        .add_dir_with_meta("/probe/tmp", meta(0o777, 0, 0))
        .unwrap();
    image
        .add_dir_with_meta("/probe/sg", meta(0o2777, 0, 500))
        .unwrap();
    image
        .add_dir_with_meta("/probe/sticky", meta(0o1777, 0, 0))
        .unwrap();
    image
        .add_file_with_meta("/probe/sticky/mine", b"m", meta(0o644, 1000, 1000))
        .unwrap();
    image
        .add_file_with_meta("/probe/sticky/theirs", b"t", meta(0o644, 2000, 2000))
        .unwrap();
    image
        .add_file_with_meta("/probe/noexec", b"x", meta(0o644, 2000, 2000))
        .unwrap();
    image
}

fn exec_image(path: &str, data: Vec<u8>, mode: u32, uid: u32, gid: u32) -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image
        .add_file_with_meta(path, &data, meta(mode, uid, gid))
        .unwrap();
    image
}

fn run_report(image: FilesystemImage, args: &[&str], creds: Option<Credentials>) -> String {
    let mut builder = Sandbox::builder()
        .program(CRED)
        .program_name("/bin/cred")
        .filesystem_image(image)
        .max_steps(100_000);
    if let Some(creds) = creds {
        builder = builder.credentials(creds);
    }
    for arg in args {
        builder = builder.arg(*arg);
    }
    let mut sandbox = builder.build().unwrap();
    let result = sandbox.run();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout: {}\nstderr: {}",
        text(&result.stdout),
        text(&result.stderr)
    );
    assert!(result.stderr.is_empty(), "stderr: {}", text(&result.stderr));
    assert!(result.unsupported_syscalls.is_empty());
    text(&result.stdout)
}

#[test]
fn builder_credentials_and_auxv_report_initial_identity() {
    let mut sandbox = Sandbox::builder()
        .program(CRED)
        .uid(1234)
        .gid(2345)
        .groups([9, 7, 8])
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(
        text(&result.stdout),
        "uid=1234 euid=1234 gid=2345 egid=2345\n\
resuid=1234.1234.1234 resgid=2345.2345.2345\n\
groups=3 list=7,8,9\n\
auxv=1234.1234.2345.2345.0\n"
    );

    // Arbitrary Credentials drive auxv and AT_SECURE.
    let mut creds = Credentials::new(0, 0, vec![5, 6]);
    creds.uid = 1000;
    creds.gid = 1000;
    let output = run_report(FilesystemImage::new(), &[], Some(creds));
    assert_eq!(
        output,
        "uid=1000 euid=0 gid=1000 egid=0\n\
resuid=1000.0.0 resgid=1000.0.0\n\
groups=2 list=5,6\n\
auxv=1000.0.1000.0.1\n"
    );

    // Default identity.
    let output = run_report(FilesystemImage::new(), &[], None);
    assert_eq!(
        output,
        "uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );
}

#[test]
fn builder_validates_credential_bounds_and_preload_modes() {
    let err = Sandbox::builder()
        .program(CRED)
        .groups(std::iter::repeat_n(7, 65))
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(message) if message.contains("group")));
    let err = Sandbox::builder()
        .program(CRED)
        .groups([u32::MAX])
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(message) if message.contains("group")));
    let err = Sandbox::builder()
        .program(CRED)
        .file_with_mode("/x", b"x".to_vec(), 0o10000)
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(message) if message.contains("file mode")));
    let err = Sandbox::builder()
        .program(CRED)
        .dir_with_mode("/d", 0o10000)
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(message) if message.contains("directory mode")));

    let mut image = FilesystemImage::new();
    image
        .add_file_with_mode("/bin/tool", b"tool", 0o751)
        .unwrap();
    image.add_dir_with_mode("/private", 0o700).unwrap();
    image.add_file("/plain", b"plain").unwrap();
    image.add_dir("/plain-dir").unwrap();
    assert_eq!(image.metadata("/bin/tool").unwrap().mode, 0o751);
    assert_eq!(image.metadata("/private").unwrap().mode, 0o700);
    assert_eq!(image.metadata("/plain").unwrap().mode, 0o644);
    assert_eq!(image.metadata("/plain-dir").unwrap().mode, 0o755);
    assert!(image.add_file_with_mode("/bad", b"x", 0o10000).is_err());
    assert!(image.add_dir_with_mode("/bad", 0o10000).is_err());

    // Builder preload modes are applied to image and inline preloads.
    let sandbox = Sandbox::builder()
        .program(CRED)
        .filesystem_image(image)
        .file_with_mode("/extra", b"x".to_vec(), 0o600)
        .dir_with_mode("/extra-dir", 0o711)
        .build()
        .unwrap();
    let exported = sandbox.filesystem_image();
    assert_eq!(exported.metadata("/bin/tool").unwrap().mode, 0o751);
    assert_eq!(exported.metadata("/private").unwrap().mode, 0o700);
    assert_eq!(exported.metadata("/extra").unwrap().mode, 0o600);
    assert_eq!(exported.metadata("/extra-dir").unwrap().mode, 0o711);
}

#[test]
fn dac_fixture_exercises_permission_modes_setgid_sticky_and_clearing() {
    let output = run_report(
        probe_image(),
        &["dac"],
        Some(Credentials::new(1000, 1000, vec![500])),
    );
    assert_eq!(
        output,
        "deny-read=-13 allow-read=1 create-deny=-13\n\
created=7755 cleared=1755\n\
sg-file=0644:500 sg-dir=2755:500 sg-link=0777:500\n\
sticky-own=0 sticky-other=-1 exec-noexec=-13\n\
setuid-deny=-1 setgroups-deny=-1 fsuid=1000.1000\n"
    );
}

#[test]
fn guest_exec_enforces_modes_and_applies_setuid_setgid_with_auxv() {
    // Guest exec without execute permission fails and leaves credentials alone.
    let image = exec_image("/bin/cred", CRED.to_vec(), 0o644, 2000, 2000);
    let output = run_report(image, &["exec", "/bin/cred"], None);
    assert_eq!(output, "exec-err=-13\n");

    // Guest exec with execute permission works.
    let image = exec_image("/bin/cred", CRED.to_vec(), 0o755, 2000, 2000);
    let output = run_report(image, &["exec", "/bin/cred"], None);
    assert_eq!(
        output,
        "uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );

    // Setuid and executable setgid both apply; saved and fs IDs follow.
    let image = exec_image("/target", CRED.to_vec(), 0o6755, 2000, 4000);
    let output = run_report(image, &["exec", "/target"], None);
    assert_eq!(
        output,
        "uid=1000 euid=2000 gid=1000 egid=4000\n\
resuid=1000.2000.2000 resgid=1000.4000.4000\n\
groups=0 list=\n\
auxv=1000.2000.1000.4000.1\n"
    );

    // Setgid without group-execute is ignored for credentials and execution.
    let image = exec_image("/target", CRED.to_vec(), 0o2645, 2000, 4000);
    let output = run_report(image, &["exec", "/target"], None);
    assert_eq!(
        output,
        "uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );

    // Setuid only.
    let image = exec_image("/target", CRED.to_vec(), 0o4755, 2000, 2000);
    let output = run_report(image, &["exec", "/target"], None);
    assert_eq!(
        output,
        "uid=1000 euid=2000 gid=1000 egid=1000\n\
resuid=1000.2000.2000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.2000.1000.1000.1\n"
    );
}

#[test]
fn shebang_exec_checks_interpreter_and_honors_its_setuid_bits() {
    let mut image = FilesystemImage::new();
    image
        .add_file_with_meta("/interp", CRED, meta(0o6755, 2000, 4000))
        .unwrap();
    image
        .add_file_with_meta(
            "/script",
            b"#!/interp --flag\nignored\n",
            meta(0o4755, 3000, 3000),
        )
        .unwrap();
    let output = run_report(image, &["exec", "/script"], None);
    assert_eq!(
        output,
        "uid=1000 euid=2000 gid=1000 egid=4000\n\
resuid=1000.2000.2000 resgid=1000.4000.4000\n\
groups=0 list=\n\
auxv=1000.2000.1000.4000.1\n"
    );

    // The script's own setuid/setgid bits are ignored; a non-privileged
    // interpreter yields an unchanged identity.
    let mut image = FilesystemImage::new();
    image
        .add_file_with_meta("/interp", CRED, meta(0o755, 2000, 4000))
        .unwrap();
    image
        .add_file_with_meta("/script", b"#!/interp\nignored\n", meta(0o6755, 3000, 3000))
        .unwrap();
    let output = run_report(image, &["exec", "/script"], None);
    assert_eq!(
        output,
        "uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );

    // Interpreter execute permission is enforced.
    let mut image = FilesystemImage::new();
    image
        .add_file_with_meta("/interp", CRED, meta(0o644, 2000, 2000))
        .unwrap();
    image
        .add_file_with_meta("/script", b"#!/interp\n", meta(0o755, 2000, 2000))
        .unwrap();
    let output = run_report(image, &["exec", "/script"], None);
    assert_eq!(output, "exec-err=-13\n");

    // Non-executable script is rejected before interpreter work.
    let mut image = FilesystemImage::new();
    image
        .add_file_with_meta("/interp", CRED, meta(0o755, 2000, 2000))
        .unwrap();
    image
        .add_file_with_meta("/script", b"#!/interp\n", meta(0o644, 2000, 2000))
        .unwrap();
    let output = run_report(image, &["exec", "/script"], None);
    assert_eq!(output, "exec-err=-13\n");
}

#[test]
fn failed_exec_rolls_back_credentials_and_pt_interp_permissions() {
    // Invalid ELF with setuid bits: load fails after the transition is computed,
    // but the live credentials remain the pre-exec ones.
    let image = exec_image("/bad", b"not an elf".to_vec(), 0o4755, 2000, 2000);
    let output = run_report(image, &["try-exec", "/bad"], None);
    assert_eq!(
        output,
        "exec-err=-8\n\
uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );

    // Dynamic PT_INTERP execute permission is enforced during guest execve.
    let main = synthetic_elf(2, 0x0100_0000, &CODE_EXIT_1, Some("/lib/ld-test.so"));
    let interp = synthetic_elf(3, 0, &CODE_EXIT_42, None);
    let mut image = FilesystemImage::new();
    image
        .add_file_with_meta("/dyn", &main, meta(0o755, 2000, 2000))
        .unwrap();
    image
        .add_file_with_meta("/lib/ld-test.so", &interp, meta(0o644, 0, 0))
        .unwrap();
    let output = run_report(image.clone(), &["try-exec", "/dyn"], None);
    assert_eq!(
        output,
        "exec-err=-13\n\
uid=1000 euid=1000 gid=1000 egid=1000\n\
resuid=1000.1000.1000 resgid=1000.1000.1000\n\
groups=0 list=\n\
auxv=1000.1000.1000.1000.0\n"
    );

    // Same dynamic target with an executable interpreter reaches the loader.
    let mut good = image;
    good.set_metadata("/lib/ld-test.so", meta(0o755, 0, 0))
        .unwrap();
    let mut sandbox = Sandbox::builder()
        .program(CRED)
        .program_name("/bin/cred")
        .arg("exec")
        .arg("/dyn")
        .filesystem_image(good)
        .max_steps(100_000)
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(result.status, RunStatus::Exited(42));
}

#[test]
fn snapshot_v11_preserves_and_validates_credentials() {
    let credentials = Credentials::new(1234, 5678, vec![4, 5]);
    let sandbox = Sandbox::builder()
        .program(CRED)
        .program_name("/bin/cred")
        .credentials(credentials.clone())
        .build()
        .unwrap();
    let blob = sandbox.snapshot().unwrap();
    assert_eq!(&blob[..8], b"DINOESNP");
    assert_eq!(blob[8..10], dinoe_core::SNAPSHOT_VERSION.to_le_bytes());
    let mut v8 = blob.clone();
    v8[8] = 8;
    v8[9] = 0;
    assert!(Sandbox::restore(&v8).is_err());
    let restored = Sandbox::restore(&blob).unwrap();
    assert_eq!(restored.snapshot().unwrap(), blob);
    let mut restored = Sandbox::restore(&blob).unwrap();
    let result = restored.run();
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(
        text(&result.stdout),
        "uid=1234 euid=1234 gid=5678 egid=5678\n\
resuid=1234.1234.1234 resgid=5678.5678.5678\n\
groups=2 list=4,5\n\
auxv=1234.1234.5678.5678.0\n"
    );
}

// Minimal synthetic AArch64 ELF used to test PT_INTERP permission failures.
fn synthetic_elf(e_type: u16, vaddr: u64, code: &[u32], interp: Option<&str>) -> Vec<u8> {
    let mut buf = vec![0u8; 0x200];
    buf[..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&183u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&(vaddr + 0x80).to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    let phnum: u16 = if interp.is_some() { 2 } else { 1 };
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());
    let ph = 64;
    buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    buf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
    buf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes());
    buf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes());
    buf[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes());
    buf[ph + 40..ph + 48].copy_from_slice(&0x100u64.to_le_bytes());
    buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    for (i, word) in code.iter().enumerate() {
        buf[0x80 + 4 * i..0x80 + 4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    if let Some(path) = interp {
        let ph = 64 + 56;
        let bytes = path.as_bytes();
        buf[ph..ph + 4].copy_from_slice(&3u32.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&4u32.to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&0x180u64.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&((bytes.len() + 1) as u64).to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&((bytes.len() + 1) as u64).to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        buf[0x180..0x180 + bytes.len()].copy_from_slice(bytes);
        buf[0x180 + bytes.len()] = 0;
    }
    buf
}

const CODE_EXIT_42: [u32; 3] = [0xd280_0540, 0xd280_0ba8, 0xd400_0001];
const CODE_EXIT_1: [u32; 3] = [0xd280_0020, 0xd280_0ba8, 0xd400_0001];
