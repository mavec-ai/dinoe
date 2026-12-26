use std::path::Path;

use dinoe_artifact::{
    ARTIFACT_FORMAT_VERSION, ARTIFACT_MAGIC, ARTIFACT_OVERHEAD_BYTES, ArtifactError, ArtifactKind,
    ArtifactManifest, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, MAX_SNAPSHOT_BYTES, encode, inspect,
    restore, validate,
};
use dinoe_core::{NetworkPolicy, RunStatus, SNAPSHOT_MAGIC, SNAPSHOT_VERSION, Sandbox};
use sha2::{Digest, Sha256};

const HEADER_LEN: usize = 24;
const TRAILER_LEN: usize = 32;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn echo_sandbox() -> Sandbox {
    Sandbox::builder()
        .program(fixture("echo.elf"))
        .program_name("/bin/echo")
        .stdin(b"hello\n".to_vec())
        .build()
        .unwrap()
}

fn manifest_len(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize
}

fn payload_len(bytes: &[u8]) -> usize {
    u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize
}

fn rebuild_with(manifest: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ARTIFACT_MAGIC);
    out.extend_from_slice(&ARTIFACT_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(manifest);
    out.extend_from_slice(payload);
    let digest = sha256(&out);
    out.extend_from_slice(&digest);
    out
}

fn rebuild_with_manifest(template: &[u8], manifest: &[u8]) -> Vec<u8> {
    let old_manifest_len = manifest_len(template);
    let payload = &template[HEADER_LEN + old_manifest_len..template.len() - TRAILER_LEN];
    rebuild_with(manifest, payload)
}

fn rebuild_with_payload(template: &[u8], payload: &[u8]) -> Vec<u8> {
    let old_manifest_len = manifest_len(template);
    let manifest = &template[HEADER_LEN..HEADER_LEN + old_manifest_len];
    rebuild_with(manifest, payload)
}

fn assert_rejected(
    bytes: &[u8],
    check: impl Fn(&ArtifactError) -> bool,
    label: &str,
) -> ArtifactError {
    let inspect_err = inspect(bytes).expect_err(&format!("inspect accepted {label}"));
    assert!(check(&inspect_err), "inspect {label}: {inspect_err:?}");
    let validate_err = validate(bytes).expect_err(&format!("validate accepted {label}"));
    assert!(check(&validate_err), "validate {label}: {validate_err:?}");
    let restore_err = restore(bytes).expect_err(&format!("restore accepted {label}"));
    assert!(check(&restore_err), "restore {label}: {restore_err:?}");
    inspect_err
}

#[test]
fn artifact_roundtrip_is_deterministic_and_restores_state() {
    let sandbox = echo_sandbox();
    let raw = sandbox.snapshot().unwrap();
    assert_eq!(&raw[..8], SNAPSHOT_MAGIC);
    assert_eq!(u16::from_le_bytes([raw[8], raw[9]]), SNAPSHOT_VERSION);

    let bytes = encode(&sandbox).unwrap();
    assert_eq!(encode(&sandbox).unwrap(), bytes);
    assert!(bytes.len() >= HEADER_LEN + 1 + 1 + TRAILER_LEN);
    assert_eq!(&bytes[..8], ARTIFACT_MAGIC);
    assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 1);
    assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), 0);

    let m_len = manifest_len(&bytes);
    let s_len = payload_len(&bytes);
    assert!((1..=MAX_MANIFEST_BYTES).contains(&m_len));
    assert_eq!(s_len, raw.len());
    assert_eq!(bytes.len(), HEADER_LEN + m_len + s_len + TRAILER_LEN);

    let manifest_text = std::str::from_utf8(&bytes[HEADER_LEN..HEADER_LEN + m_len]).unwrap();
    assert_eq!(
        manifest_text,
        format!(
            "{{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{s_len}}}"
        )
    );
    let payload = &bytes[HEADER_LEN + m_len..bytes.len() - TRAILER_LEN];
    assert_eq!(payload, raw.as_slice());
    assert_eq!(
        &bytes[bytes.len() - TRAILER_LEN..],
        sha256(&bytes[..bytes.len() - TRAILER_LEN])
    );

    let info = inspect(&bytes).unwrap();
    assert_eq!(info.artifact_bytes, bytes.len());
    assert_eq!(info.sha256, sha256(&bytes[..bytes.len() - TRAILER_LEN]));
    assert_eq!(
        info.manifest,
        ArtifactManifest {
            format: 1,
            kind: ArtifactKind::LiveMachine,
            snapshot_version: 17,
            snapshot_bytes: s_len as u64,
        }
    );
    assert_eq!(validate(&bytes).unwrap(), info);

    let mut restored = restore(&bytes).unwrap();
    assert_eq!(encode(&restored).unwrap(), bytes);

    let mut original = sandbox;
    let original_result = original.run();
    let restored_result = restored.run();
    assert_eq!(original_result.status, RunStatus::Exited(0));
    assert_eq!(original_result.status, restored_result.status);
    assert_eq!(original_result.stdout, restored_result.stdout);
    assert_eq!(original_result.stdout, b"echo:hello\n");
    assert_eq!(original_result.stderr, restored_result.stderr);
}

#[test]
fn pty_artifact_roundtrip_is_deterministic() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("ptytool.elf"))
        .program_name("/bin/ptytool")
        .arg("host")
        .attach_tty(24, 80)
        .max_steps(100_000_000)
        .build()
        .unwrap();
    let result = sandbox.run_steps(100_000);
    assert_eq!(result.status, RunStatus::PtyWait);
    assert!(sandbox.has_tty());
    assert_eq!(sandbox.write_tty(b"hello\n").unwrap(), 6);
    let result = sandbox.run_steps(100_000);
    assert_eq!(result.status, RunStatus::PtyWait);

    let bytes = encode(&sandbox).unwrap();
    let restored = restore(&bytes).unwrap();
    assert!(restored.has_tty());
    assert_eq!(encode(&restored).unwrap(), bytes);
    assert_eq!(
        inspect(&bytes).unwrap().manifest.snapshot_bytes,
        payload_len(&bytes) as u64
    );
}

#[test]
fn inspect_and_validate_accept_canonical_artifact_and_reject_bad_envelope() {
    let sandbox = echo_sandbox();
    let valid = encode(&sandbox).unwrap();
    let info = inspect(&valid).unwrap();
    assert_eq!(validate(&valid).unwrap(), info);

    // Zero-length, header-only, and sub-minimum inputs are rejected without panic.
    assert!(matches!(inspect(&[]), Err(ArtifactError::Truncated)));
    assert!(matches!(inspect(&[0u8; 24]), Err(ArtifactError::Truncated)));
    assert!(matches!(
        validate(&[0u8; 24]),
        Err(ArtifactError::Truncated)
    ));
    assert!(matches!(inspect(&[0u8; 55]), Err(ArtifactError::Truncated)));
    assert!(matches!(restore(&[]), Err(ArtifactError::Truncated)));

    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0x01;
    assert_rejected(
        &bad_magic,
        |err| matches!(err, ArtifactError::BadMagic),
        "bad magic",
    );

    let mut bad_format = valid.clone();
    bad_format[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert_rejected(
        &bad_format,
        |err| matches!(err, ArtifactError::UnsupportedFormat(2)),
        "format 2",
    );

    let mut bad_flags = valid.clone();
    bad_flags[10..12].copy_from_slice(&1u16.to_le_bytes());
    assert_rejected(
        &bad_flags,
        |err| matches!(err, ArtifactError::UnsupportedFlags(1)),
        "flags 1",
    );

    let mut zero_manifest = valid.clone();
    zero_manifest[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_rejected(
        &zero_manifest,
        |err| matches!(err, ArtifactError::InvalidManifestLength(0)),
        "manifest length 0",
    );

    let mut huge_manifest = valid.clone();
    huge_manifest[12..16].copy_from_slice(&(MAX_MANIFEST_BYTES as u32 + 1).to_le_bytes());
    assert_rejected(
        &huge_manifest,
        |err| matches!(err, ArtifactError::InvalidManifestLength(65_537)),
        "manifest length over cap",
    );

    let mut zero_snapshot = valid.clone();
    zero_snapshot[16..24].copy_from_slice(&0u64.to_le_bytes());
    assert_rejected(
        &zero_snapshot,
        |err| matches!(err, ArtifactError::InvalidSnapshotLength(0)),
        "snapshot length 0",
    );

    let mut huge_snapshot = valid.clone();
    huge_snapshot[16..24].copy_from_slice(&(MAX_SNAPSHOT_BYTES as u64 + 1).to_le_bytes());
    assert_rejected(
        &huge_snapshot,
        |err| matches!(err, ArtifactError::InvalidSnapshotLength(v) if *v == MAX_SNAPSHOT_BYTES as u64 + 1),
        "snapshot length over cap",
    );

    let mut truncated_payload = valid.clone();
    truncated_payload.truncate(valid.len() - 1);
    assert_rejected(
        &truncated_payload,
        |err| matches!(err, ArtifactError::Truncated),
        "truncated payload",
    );
    for cut in [
        HEADER_LEN,
        HEADER_LEN + manifest_len(&valid),
        valid.len() - TRAILER_LEN,
    ] {
        let mut cut_artifact = valid.clone();
        cut_artifact.truncate(cut);
        assert_rejected(
            &cut_artifact,
            |err| matches!(err, ArtifactError::Truncated),
            &format!("truncated at {cut}"),
        );
    }

    let mut trailing = valid.clone();
    trailing.push(0);
    assert_rejected(
        &trailing,
        |err| matches!(err, ArtifactError::TrailingBytes),
        "trailing byte",
    );

    let mut bad_trailer = valid.clone();
    let last = bad_trailer.len() - 1;
    bad_trailer[last] ^= 0x80;
    assert_rejected(
        &bad_trailer,
        |err| matches!(err, ArtifactError::Integrity),
        "trailer bit flip",
    );

    let mut bad_manifest = valid.clone();
    bad_manifest[HEADER_LEN] ^= 0x01;
    assert_rejected(
        &bad_manifest,
        |err| matches!(err, ArtifactError::Integrity),
        "manifest bit flip",
    );

    let mut bad_payload = valid.clone();
    let payload_start = HEADER_LEN + manifest_len(&valid);
    bad_payload[payload_start + 12] ^= 0x01;
    assert_rejected(
        &bad_payload,
        |err| matches!(err, ArtifactError::Integrity),
        "payload bit flip",
    );
}

#[test]
fn noncanonical_or_mismatched_manifest_is_rejected() {
    let sandbox = echo_sandbox();
    let valid = encode(&sandbox).unwrap();
    let old_manifest_len = manifest_len(&valid);
    let payload = &valid[HEADER_LEN + old_manifest_len..valid.len() - TRAILER_LEN];
    let n = payload.len();

    let canonical = format!(
        "{{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{n}}}"
    );
    assert_eq!(rebuild_with_manifest(&valid, canonical.as_bytes()), valid);

    let whitespace = format!(
        "{{\"format\": 1, \"kind\": \"live-machine\", \"snapshotVersion\": 17, \"snapshotBytes\": {n}}}"
    );
    let reordered = format!(
        "{{\"kind\":\"live-machine\",\"format\":1,\"snapshotVersion\":17,\"snapshotBytes\":{n}}}"
    );
    let unknown = format!(
        "{{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{n},\"extra\":1}}"
    );
    let missing = "{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17}".to_string();
    let duplicate = format!(
        "{{\"format\":1,\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{n}}}"
    );
    let extra_bytes = format!("{canonical} ");
    let wrong_kind = format!(
        "{{\"format\":1,\"kind\":\"snapshot\",\"snapshotVersion\":17,\"snapshotBytes\":{n}}}"
    );
    for (label, manifest) in [
        ("whitespace", whitespace),
        ("reordered", reordered),
        ("unknown field", unknown),
        ("missing field", missing),
        ("duplicate field", duplicate),
        ("extra bytes", extra_bytes),
        ("wrong kind", wrong_kind),
    ] {
        let bytes = rebuild_with_manifest(&valid, manifest.as_bytes());
        assert_rejected(
            &bytes,
            |err| matches!(err, ArtifactError::InvalidManifest(_)),
            label,
        );
    }

    let wrong_version = format!(
        "{{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":16,\"snapshotBytes\":{n}}}"
    );
    let wrong_version_bytes = rebuild_with_manifest(&valid, wrong_version.as_bytes());
    let err = assert_rejected(
        &wrong_version_bytes,
        |err| {
            matches!(
                err,
                ArtifactError::SnapshotVersion {
                    found: 16,
                    expected: 17
                }
            )
        },
        "manifest snapshotVersion",
    );
    assert!(matches!(
        err,
        ArtifactError::SnapshotVersion {
            found: 16,
            expected: 17
        }
    ));

    let wrong_bytes = format!(
        "{{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{}}}",
        n - 1
    );
    let wrong_bytes_artifact = rebuild_with_manifest(&valid, wrong_bytes.as_bytes());
    assert_rejected(
        &wrong_bytes_artifact,
        |err| matches!(err, ArtifactError::InvalidManifest(_)),
        "manifest snapshotBytes mismatch",
    );

    let wrong_manifest_format = format!(
        "{{\"format\":2,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{n}}}"
    );
    let wrong_manifest_format_bytes =
        rebuild_with_manifest(&valid, wrong_manifest_format.as_bytes());
    assert_rejected(
        &wrong_manifest_format_bytes,
        |err| matches!(err, ArtifactError::UnsupportedFormat(2)),
        "manifest format mismatch",
    );

    // Payload header version must match both the manifest and snapshot version.
    let mut old_version_payload = payload.to_vec();
    old_version_payload[8..10].copy_from_slice(&16u16.to_le_bytes());
    let old_version_artifact = rebuild_with_payload(&valid, &old_version_payload);
    assert_rejected(
        &old_version_artifact,
        |err| {
            matches!(
                err,
                ArtifactError::SnapshotVersion {
                    found: 16,
                    expected: 17
                }
            )
        },
        "payload version 16",
    );

    let bad_magic_payload = b"NOTASNAP\x11\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let bad_magic_manifest = format!(
        "{{\"format\":1,\"kind\":\"live-machine\",\"snapshotVersion\":17,\"snapshotBytes\":{}}}",
        bad_magic_payload.len()
    );
    let bad_magic_artifact = rebuild_with(bad_magic_manifest.as_bytes(), bad_magic_payload);
    assert_rejected(
        &bad_magic_artifact,
        |err| matches!(err, ArtifactError::Snapshot(_)),
        "payload magic",
    );

    // inspect validates only the envelope; validate/restore apply core validation.
    let mut corrupt_payload = payload.to_vec();
    corrupt_payload[20] ^= 0x01;
    let corrupt_payload_artifact = rebuild_with_payload(&valid, &corrupt_payload);
    assert!(inspect(&corrupt_payload_artifact).is_ok());
    assert!(matches!(
        validate(&corrupt_payload_artifact),
        Err(ArtifactError::Snapshot(_))
    ));
    assert!(matches!(
        restore(&corrupt_payload_artifact),
        Err(ArtifactError::Snapshot(_))
    ));
}

#[test]
fn snapshot_constants_and_live_network_state_are_enforced() {
    assert_eq!(ARTIFACT_MAGIC, b"DINOSNAP");
    assert_eq!(ARTIFACT_FORMAT_VERSION, 1);
    assert_eq!(MAX_MANIFEST_BYTES, 64 * 1024);
    assert_eq!(MAX_SNAPSHOT_BYTES, 384 * 1024 * 1024);
    assert_eq!(ARTIFACT_OVERHEAD_BYTES, 24 + MAX_MANIFEST_BYTES + 32);
    assert_eq!(MAX_ARTIFACT_BYTES, 384 * 1024 * 1024 + 65_592);
    assert_eq!(
        MAX_ARTIFACT_BYTES,
        MAX_SNAPSHOT_BYTES + ARTIFACT_OVERHEAD_BYTES
    );
    assert_eq!(SNAPSHOT_VERSION, 17);
    assert_eq!(SNAPSHOT_MAGIC, b"DINOESNP");

    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap();
    let mut sandbox = Sandbox::builder()
        .program(fixture("netwait.elf"))
        .program_name("/bin/netwait")
        .network_policy(policy)
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(result.status, RunStatus::NetworkWait, "{result:?}");
    let err = encode(&sandbox).unwrap_err();
    assert!(matches!(err, ArtifactError::Snapshot(_)), "{err:?}");
    let message = err.to_string();
    assert!(message.contains("live network"), "{message}");
    assert!(message.contains("network"), "{message}");
}
