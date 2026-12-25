use std::fs;
use std::path::Path;

use dinoe_core::{RunStatus, SNAPSHOT_VERSION, Sandbox};

const EXPECTED: &str = "flock_ex=0\n\
flock_sh=0\n\
flock_un=0\n\
flock_nb=0\n\
flock_bad_op=-22\n\
flock_bad_fd=-9\n\
fstatfs=0\n\
fstatfs_fields=1\n\
statfs_root=0\n\
statfs_fields=1\n\
statfs_file=0\n\
statfs_missing=-2\n\
statfs_fault=-14\n\
fstatfs_bad_fd=-9\n\
fstatfs_fault=-14\n";

fn fixture() -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guest/fixtures/flockfs.elf"))
        .unwrap()
}

#[test]
fn flock_and_statfs_fixture_keeps_current_snapshot_roundtrip_deterministic() {
    let mut sandbox = Sandbox::builder()
        .program(fixture())
        .program_name("/flockfs")
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(String::from_utf8(result.stdout.clone()).unwrap(), EXPECTED);
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());

    let snapshot = Sandbox::builder()
        .program(fixture())
        .program_name("/flockfs")
        .build()
        .unwrap()
        .snapshot()
        .unwrap();
    assert_eq!(
        u16::from_le_bytes([snapshot[8], snapshot[9]]),
        SNAPSHOT_VERSION
    );
    let restored = Sandbox::restore(&snapshot).unwrap();
    assert_eq!(restored.snapshot().unwrap(), snapshot);
    let mut replay = Sandbox::restore(&snapshot).unwrap();
    assert_eq!(replay.run(), result);
}
