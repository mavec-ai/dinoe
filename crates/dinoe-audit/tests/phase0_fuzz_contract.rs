//! Deterministic, bounded malformed-input/property corpus for Dinoe (Phase 0).
//!
//! Every test uses a fixed seed and bounded iteration counts. The tests assert
//! fail-closed behavior where documented and, above all, no panics/aborts/OOM
//! on hostile input. Real findings are tracked in the Phase 0 security audit
//! report; these tests are permanent regression coverage.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_artifact::ArtifactError;
use dinoe_control::SandboxStore;
use dinoe_core::{FilesystemImage, Limits, RunStatus, Sandbox};
use dinoe_cpu::{CpuError, CpuState};
use dinoe_elf::{ElfError, load_elf_bounded, load_elf_dyn_bounded};
use dinoe_kernel::{
    NetworkEndpoint, NetworkPolicy, NetworkPolicyError, NetworkProtocol, decode_completion,
    decode_requests,
};
use dinoe_mcp::McpServer;
use dinoe_mem::{GuestMemory, Prot};
use dinoe_oci::ImageReference;
use dinoe_oci::layer::apply_oci_layer;
use dinoe_oci::model::sha256_hex;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use std::io::Write;

const HELLO_ELF: &[u8] = include_bytes!("../../../guest/fixtures/hello.elf");
const ECHO_ELF: &[u8] = include_bytes!("../../../guest/fixtures/echo.elf");
const TAR_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar";
const GZIP_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-audit-{tag}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Deterministic xorshift64* generator: fixed seed, identical on every host.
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

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn below(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.below(max_len);
        (0..len).map(|_| self.byte()).collect()
    }
}

fn no_panic<T>(label: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".to_string());
        format!("{label}: panicked: {message}")
    })
}

#[test]
fn elf_loader_never_panics_on_truncated_or_mutated_corpus() {
    let fixture = HELLO_ELF;
    assert!(fixture.len() > 64);

    let mut cases: Vec<Vec<u8>> = Vec::new();
    // Every truncation of the header and sampled truncations of the full file.
    for len in 0..=fixture.len().min(128) {
        cases.push(fixture[..len].to_vec());
    }
    for len in (0..=fixture.len()).step_by(37) {
        cases.push(fixture[..len].to_vec());
    }
    // Single-byte corruptions across the whole fixture (header, phdrs, data).
    for (offset, original) in fixture.iter().enumerate() {
        for mask in [0x01u8, 0x80u8, 0xffu8] {
            let mut candidate = fixture.to_vec();
            candidate[offset] = original ^ mask;
            cases.push(candidate);
        }
    }
    // Deterministic random mutations and pure garbage.
    let mut rng = Rng::new(0x0e1f_2026_1225);
    for _ in 0..600 {
        let mut candidate = fixture.to_vec();
        let flips = 1 + rng.below(8);
        for _ in 0..flips {
            let idx = rng.below(candidate.len());
            candidate[idx] ^= rng.byte();
        }
        if rng.next_u64() & 1 == 0 {
            let cut = rng.below(candidate.len());
            candidate.truncate(cut);
        }
        cases.push(candidate);
    }
    for _ in 0..200 {
        let len = rng.below(1024);
        cases.push(rng.bytes(len));
    }

    let mut failures = Vec::new();
    for (index, candidate) in cases.iter().enumerate() {
        // Bounded loads must never exceed the budget, panic, or leave a huge mapping.
        let outcome = no_panic(&format!("elf case {index} len {}", candidate.len()), || {
            let mut mem = GuestMemory::new();
            let exec = load_elf_bounded(&mut mem, candidate, 64);
            let mut dyn_mem = GuestMemory::new();
            let dyn_result = load_elf_dyn_bounded(&mut dyn_mem, candidate, 0x10_0000, 64);
            (exec, dyn_result)
        });
        match outcome {
            Ok(_) => {}
            Err(message) => failures.push(message),
        }
    }
    assert!(
        failures.is_empty(),
        "ELF fuzz panics:\n{}",
        failures.join("\n")
    );

    // Explicitly validate a few malformed-header rejection classes remain closed.
    let mut mem = GuestMemory::new();
    assert!(matches!(
        load_elf_bounded(&mut mem, b"", 64),
        Err(ElfError::TooSmall)
    ));
    let mut bad_magic = fixture.to_vec();
    bad_magic[0] = b'X';
    assert!(matches!(
        load_elf_bounded(&mut GuestMemory::new(), &bad_magic, 64),
        Err(ElfError::BadMagic)
    ));
}

#[test]
fn cpu_decoder_never_panics_on_random_instruction_corpus() {
    const CODE: u64 = 0x1_0000;
    const DATA: u64 = 0x2_0000;

    let mut rng = Rng::new(0x00c0_ffee_2026_1225);
    let mut failures = Vec::new();
    let mut illegal = 0usize;
    let mut syscall = 0usize;
    let mut retired = 0usize;

    // Targeted decoder edges plus random words; each case seeds registers and
    // executes up to 6 instructions with all faults converted to CpuError.
    let targeted: [u32; 12] = [
        0x0000_0000, // UDF #0
        0xd503_201f, // NOP
        0xd400_0001, // SVC #0
        0xd420_0000, // BRK #0
        0x9ac0_0c00, // UDIV x0, x0, x0 (x0 seeded random, may be zero)
        0x9ac1_0c20, // SDIV x0, x1, x1
        0x1ac0_2800, // LSLV w0, w0, w0
        0xd53b_4200, // MRS x0, NZCV
        0xd51b_4200, // MSR NZCV, x0
        0xf940_0000, // LDR x0, [x0]
        0xf900_0000, // STR x0, [x0]
        0xd65f_03c0, // RET
    ];

    for case in 0..5000usize {
        let words: Vec<u32> = if case < targeted.len() {
            vec![targeted[case], targeted[(case + 1) % targeted.len()]]
        } else {
            (0..6).map(|_| rng.next_u32()).collect()
        };
        let regs: Vec<u64> = (0..31).map(|_| rng.next_u64()).collect();
        let sp = (rng.next_u64() & !0xf) & 0x0000_0000_7fff_ff00;
        let outcome = no_panic(&format!("cpu case {case}"), || {
            let mut mem = GuestMemory::new();
            mem.map(CODE, 0x1000, Prot::READ_WRITE_EXEC)
                .expect("map code");
            mem.map(DATA, 0x4000, Prot::READ_WRITE).expect("map data");
            let mut code_bytes = Vec::with_capacity(words.len() * 4);
            for word in &words {
                code_bytes.extend_from_slice(&word.to_le_bytes());
            }
            mem.write(CODE, &code_bytes).expect("write code");
            let mut cpu = CpuState::new(CODE, sp);
            for (i, value) in regs.iter().enumerate() {
                cpu.set_reg(i, *value);
            }
            let mut local_illegal = 0usize;
            let mut local_syscall = 0usize;
            let mut local_retired = 0usize;
            for _ in 0..6 {
                match cpu.step(&mut mem) {
                    Ok(dinoe_cpu::Step::Continue) => local_retired += 1,
                    Ok(dinoe_cpu::Step::Syscall) => {
                        local_syscall += 1;
                        break;
                    }
                    Err(CpuError::IllegalInstruction { .. } | CpuError::UnalignedPc(_)) => {
                        local_illegal += 1;
                        break;
                    }
                    Err(
                        CpuError::Fetch { .. } | CpuError::Memory { .. } | CpuError::Breakpoint(_),
                    ) => {
                        break;
                    }
                }
            }
            (local_illegal, local_syscall, local_retired)
        });
        match outcome {
            Ok((l, s, r)) => {
                illegal += l;
                syscall += s;
                retired += r;
            }
            Err(message) => failures.push(message),
        }
    }
    assert!(
        failures.is_empty(),
        "CPU fuzz panics:\n{}",
        failures.join("\n")
    );
    assert!(
        retired > 0,
        "expected some random/targeted instructions to retire"
    );
    assert!(
        illegal + syscall > 0,
        "corpus should reach illegal/syscall edges"
    );
}

#[test]
fn network_codec_and_policy_never_panic_on_malformed_or_random_input() {
    // Seed encodings built from the documented wire layout.
    // requests: count=1, Connect(id=1,sock=2) IPv4 127.0.0.1:80 flags=0
    let request_seed = [
        1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1, 80, 0, 0,
    ];
    assert!(decode_requests(&request_seed).is_ok());
    // completion: ConnectDone(id=1) IPv4 127.0.0.1:80
    let completion_seed = [1, 1, 0, 0, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1, 80, 0];
    assert!(decode_completion(&completion_seed).is_ok());

    let mut rng = Rng::new(0x0e7a_0a4c);
    let mut failures = Vec::new();
    let mut cases: Vec<Vec<u8>> = Vec::new();
    for seed in [&request_seed[..], &completion_seed[..]] {
        for len in 0..=seed.len() {
            cases.push(seed[..len].to_vec());
        }
        for (idx, original) in seed.iter().enumerate() {
            for mask in [0x01u8, 0x80u8, 0xffu8] {
                let mut candidate = seed.to_vec();
                candidate[idx] = original ^ mask;
                cases.push(candidate);
            }
        }
    }
    for _ in 0..1200 {
        let len = rng.below(192);
        cases.push(rng.bytes(len));
    }
    for _ in 0..400 {
        let mut candidate = if rng.next_u64() & 1 == 0 {
            request_seed.to_vec()
        } else {
            completion_seed.to_vec()
        };
        let flips = 1 + rng.below(4);
        for _ in 0..flips {
            let idx = rng.below(candidate.len());
            candidate[idx] ^= rng.byte();
        }
        cases.push(candidate);
    }
    // Oversized-count/truncated-length structured headers.
    cases.push(vec![255, 255, 255, 255]);
    cases.push(vec![1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    cases.push(vec![2, 0, 0, 0, 0, 0, 0, 0, 0]);

    for (index, candidate) in cases.iter().enumerate() {
        for decode_requests_case in [true, false] {
            let outcome = no_panic(
                &format!("codec case {index} req={decode_requests_case}"),
                || {
                    if decode_requests_case {
                        let _ = decode_requests(candidate);
                    } else {
                        let _ = decode_completion(candidate);
                    }
                },
            );
            if let Err(message) = outcome {
                failures.push(message);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "network codec panics:\n{}",
        failures.join("\n")
    );

    // Policy invariants: default deny, exact literal match, invalid endpoints
    // rejected, duplicate rules idempotent, entry cap enforced.
    let empty = NetworkPolicy::new();
    assert!(empty.is_empty());
    assert!(empty.validate().is_ok());
    let valid_ips = [
        "127.0.0.1".parse().unwrap(),
        "10.1.2.3".parse().unwrap(),
        "192.168.50.7".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        "::1".parse().unwrap(),
    ];
    for _ in 0..200 {
        let ip = valid_ips[rng.below(valid_ips.len())];
        let port = 1 + (rng.next_u64() % 65_535) as u16;
        let endpoint = NetworkEndpoint::from_ip(ip, port);
        assert!(!empty.allows(endpoint, NetworkProtocol::Tcp));
        assert!(!empty.allows(endpoint, NetworkProtocol::Udp));
        assert!(!empty.allows_tcp_inbound(endpoint));
        assert!(!empty.allows_udp_inbound(endpoint));
        let proto_tcp = rng.next_u64() & 1 == 0;
        let policy = if proto_tcp {
            empty.clone().allow_tcp(ip, port).expect("allow tcp")
        } else {
            empty.clone().allow_udp(ip, port).expect("allow udp")
        };
        assert!(policy.validate().is_ok());
        assert_eq!(policy.allows(endpoint, NetworkProtocol::Tcp), proto_tcp);
        assert_eq!(policy.allows(endpoint, NetworkProtocol::Udp), !proto_tcp);
        assert!(!policy.allows_tcp_inbound(endpoint));
        assert!(!policy.allows_udp_inbound(endpoint));
        // Different port and different IP never match.
        let other_port = if port == 65_535 { port - 1 } else { port + 1 };
        assert!(!policy.allows(
            NetworkEndpoint::from_ip(ip, other_port),
            NetworkProtocol::Tcp
        ));
        let other_ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert!(!policy.allows(
            NetworkEndpoint::from_ip(other_ip, port),
            NetworkProtocol::Tcp
        ));
    }
    for invalid in [
        "0.0.0.0".parse().unwrap(),
        "224.0.0.1".parse().unwrap(),
        "255.255.255.255".parse().unwrap(),
        "::".parse().unwrap(),
        "ff02::1".parse().unwrap(),
        "fe80::1".parse().unwrap(),
    ] {
        assert!(matches!(
            NetworkPolicy::new().allow_tcp(invalid, 80),
            Err(NetworkPolicyError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            NetworkPolicy::new().allow_udp(invalid, 53),
            Err(NetworkPolicyError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            NetworkPolicy::new().allow_tcp_inbound(invalid, 80),
            Err(NetworkPolicyError::InvalidEndpoint(_))
        ));
    }
    assert!(matches!(
        NetworkPolicy::new().allow_tcp("127.0.0.1".parse().unwrap(), 0),
        Err(NetworkPolicyError::InvalidEndpoint(_))
    ));
    let mut capped = NetworkPolicy::new();
    for port in 1..=64u16 {
        capped = capped
            .allow_tcp("127.0.0.1".parse().unwrap(), port)
            .unwrap();
    }
    assert_eq!(capped.len(), 64);
    // Duplicate at cap remains accepted and does not grow.
    let duplicate = capped.clone().allow_tcp("127.0.0.1".parse().unwrap(), 1);
    assert!(duplicate.is_ok());
    assert_eq!(duplicate.unwrap().len(), 64);
    assert!(matches!(
        capped.clone().allow_tcp("127.0.0.1".parse().unwrap(), 65),
        Err(NetworkPolicyError::TooManyEntries)
    ));
}

#[test]
fn snapshot_and_filesystem_image_reject_corruption_without_panicking() {
    let mut sandbox = Sandbox::builder()
        .program(HELLO_ELF.to_vec())
        .program_name("/hello")
        .max_steps(100_000)
        .build()
        .expect("build hello sandbox");
    let result = sandbox.run();
    assert!(matches!(result.status, RunStatus::Exited(0)));
    assert_eq!(result.stdout, b"hello from dinoe\n");
    let blob = sandbox.snapshot().expect("snapshot");
    assert!(blob.len() > 32);
    let valid_restore = Sandbox::restore(&blob).expect("valid restore");
    assert_eq!(valid_restore.stdout(), b"hello from dinoe\n");

    let mut rng = Rng::new(0x5a05_1027_2026_1225);
    let mut cases: Vec<Vec<u8>> = Vec::new();
    for len in 0..=blob.len().min(96) {
        cases.push(blob[..len].to_vec());
    }
    for _ in 0..80 {
        let len = rng.below(blob.len() + 1);
        cases.push(blob[..len].to_vec());
    }
    for offset in (0..blob.len().min(128)).step_by(3) {
        let mut candidate = blob.clone();
        candidate[offset] ^= 0x01;
        cases.push(candidate);
    }
    for _ in 0..300 {
        let mut candidate = blob.clone();
        let flips = 1 + rng.below(6);
        for _ in 0..flips {
            let idx = rng.below(candidate.len());
            candidate[idx] ^= rng.byte();
        }
        if rng.next_u64() & 3 == 0 {
            candidate.truncate(rng.below(candidate.len() + 1));
        }
        cases.push(candidate);
    }
    for _ in 0..100 {
        let len = rng.below(512);
        cases.push(rng.bytes(len));
    }
    cases.push([blob.as_slice(), b"trailing"].concat());

    let mut failures = Vec::new();
    for (index, candidate) in cases.iter().enumerate() {
        let outcome = no_panic(&format!("snapshot case {index}"), || {
            let restored = Sandbox::restore(candidate);
            // If a mutation happens to still restore, running it must also be bounded/safe.
            if let Ok(mut restored) = restored {
                let _ = restored.run_steps(10_000);
            }
        });
        if let Err(message) = outcome {
            failures.push(message);
        }
    }
    assert!(
        failures.is_empty(),
        "snapshot restore panics:\n{}",
        failures.join("\n")
    );
    // Documented corruption must fail closed.
    let mut bad_magic = blob.clone();
    bad_magic[0] ^= 0xff;
    assert!(Sandbox::restore(&bad_magic).is_err());
    assert!(Sandbox::restore(&blob[..8]).is_err());

    // FilesystemImage envelope fuzz.
    let mut image = FilesystemImage::new();
    image.add_dir("/data").unwrap();
    image.add_file("/data/a.txt", b"alpha").unwrap();
    image.add_symlink("/data/link", "a.txt").unwrap();
    let encoded = image.encode().expect("encode fs image");
    assert!(FilesystemImage::decode(&encoded).is_ok());
    let mut img_cases: Vec<Vec<u8>> = Vec::new();
    for len in 0..=encoded.len().min(64) {
        img_cases.push(encoded[..len].to_vec());
    }
    for _ in 0..250 {
        let mut candidate = encoded.clone();
        let flips = 1 + rng.below(5);
        for _ in 0..flips {
            let idx = rng.below(candidate.len());
            candidate[idx] ^= rng.byte();
        }
        if rng.next_u64() & 3 == 0 {
            candidate.truncate(rng.below(candidate.len() + 1));
        }
        img_cases.push(candidate);
    }
    for _ in 0..100 {
        let len = rng.below(256);
        img_cases.push(rng.bytes(len));
    }
    let mut img_failures = Vec::new();
    for (index, candidate) in img_cases.iter().enumerate() {
        let outcome = no_panic(&format!("fsimage case {index}"), || {
            let _ = FilesystemImage::decode(candidate);
        });
        if let Err(message) = outcome {
            img_failures.push(message);
        }
    }
    assert!(
        img_failures.is_empty(),
        "filesystem image panics:\n{}",
        img_failures.join("\n")
    );
}

#[test]
fn oci_reference_and_layer_parsers_never_panic_on_hostile_input() {
    let mut rng = Rng::new(0x0c1_2026_1225);
    let mut failures = Vec::new();

    // ImageReference: random ASCII/Unicode and valid-reference mutations.
    let seeds = [
        "alpine",
        "alpine:3.22",
        "docker.io/library/alpine:3.22",
        "registry-1.docker.io/library/alpine:3.22@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "[::1]:5000/repo/name:tag",
        "localhost:5000/a/b/c@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ];
    for seed in seeds {
        if let Err(message) = no_panic(&format!("valid reference {seed}"), || {
            ImageReference::parse(seed)
        }) {
            failures.push(message);
        }
    }
    for index in 0..700 {
        let text: String = if index % 3 == 0 {
            let mut candidate = seeds[rng.below(seeds.len())].to_string();
            for _ in 0..1 + rng.below(3) {
                if candidate.is_empty() {
                    break;
                }
                let mut idx = rng.below(candidate.len());
                while !candidate.is_char_boundary(idx) {
                    idx = idx.saturating_sub(1);
                }
                let replacement = (rng.byte() % 0x5f + 0x20) as char;
                candidate.replace_range(
                    idx..idx + candidate.chars().next().map_or(0, char::len_utf8),
                    &replacement.to_string(),
                );
            }
            candidate
        } else {
            let len = rng.below(300);
            (0..len)
                .map(|_| {
                    let choices = [
                        'a', 'z', '0', '9', ':', '/', '.', '-', '_', '@', '[', ']', 'é', '☃',
                        '\u{0}', ' ',
                    ];
                    choices[rng.below(choices.len())]
                })
                .collect()
        };
        if let Err(message) = no_panic(&format!("reference fuzz {index}"), || {
            ImageReference::parse(&text)
        }) {
            failures.push(message);
        }
    }

    // Layer parser seed: a minimal tar with one file, built from the documented
    // ustar layout (header checksum included). Verified to apply cleanly.
    let make_tar = |path: &[u8], data: &[u8]| -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path);
        let write_octal = |field: &mut [u8], value: u64| {
            let text = format!("{value:0width$o}\0", width = field.len() - 1);
            field.copy_from_slice(text.as_bytes());
        };
        write_octal(&mut header[100..108], 0o644);
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], data.len() as u64);
        write_octal(&mut header[136..148], 1700000000);
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        let checksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(checksum.as_bytes());
        let mut out = header.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out.extend_from_slice(&[0u8; 1024]);
        out
    };
    let tar = make_tar(b"hello.txt", b"hello layer\n");
    let mut image = FilesystemImage::new();
    let diff = format!("sha256:{}", sha256_hex(&tar));
    apply_oci_layer(&mut image, TAR_MEDIA, &tar, &diff, &Limits::default())
        .expect("valid tar seed applies");
    assert_eq!(
        image.read_file("/hello.txt").as_deref(),
        Some(&b"hello layer\n"[..])
    );

    // Valid gzip seed.
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar).unwrap();
    let gz = encoder.finish().unwrap();
    assert!(
        apply_oci_layer(
            &mut FilesystemImage::new(),
            GZIP_MEDIA,
            &gz,
            &diff,
            &Limits::default()
        )
        .is_ok()
    );

    let mut layer_cases: Vec<(String, Vec<u8>, String)> = Vec::new();
    // Random blobs (uncompressed tar media type): diff_id matches so parsing runs.
    for _ in 0..160 {
        let blob = rng.random_bytes(2048);
        let digest = format!("sha256:{}", sha256_hex(&blob));
        layer_cases.push((TAR_MEDIA.to_string(), blob, digest));
    }
    // Malformed media types / diff ids.
    for _ in 0..60 {
        let blob = rng.random_bytes(128);
        layer_cases.push((
            format!("application/x-{}", rng.next_u32()),
            blob,
            format!("sha256:{}", sha256_hex(b"x")),
        ));
        let blob2 = rng.random_bytes(128);
        layer_cases.push((TAR_MEDIA.to_string(), blob2, "not-a-digest".to_string()));
    }
    // Tar truncations and byte mutations with consistent diff_id.
    for len in (0..=tar.len()).step_by(17) {
        let blob = tar[..len].to_vec();
        layer_cases.push((
            TAR_MEDIA.to_string(),
            blob.clone(),
            format!("sha256:{}", sha256_hex(&blob)),
        ));
    }
    for _ in 0..240 {
        let mut blob = tar.clone();
        for _ in 0..1 + rng.below(5) {
            let idx = rng.below(blob.len());
            blob[idx] ^= rng.byte();
        }
        if rng.next_u64() & 3 == 0 {
            blob.truncate(rng.below(blob.len() + 1));
        }
        let digest = format!("sha256:{}", sha256_hex(&blob));
        layer_cases.push((TAR_MEDIA.to_string(), blob, digest));
    }
    // Compressed random/corrupted gzip blobs (digest of decompressed is unknown;
    // parser must reject at decompression or diff_id without panicking).
    for _ in 0..80 {
        let blob = rng.random_bytes(512);
        layer_cases.push((
            GZIP_MEDIA.to_string(),
            blob.clone(),
            format!("sha256:{}", sha256_hex(&blob)),
        ));
    }
    // Zstd random blobs with matching diff id (decompression path).
    for _ in 0..40 {
        let blob = rng.random_bytes(512);
        layer_cases.push((
            "application/vnd.oci.image.layer.v1.tar+zstd".to_string(),
            blob.clone(),
            format!("sha256:{}", sha256_hex(&blob)),
        ));
    }

    for (index, (media, blob, digest)) in layer_cases.iter().enumerate() {
        let outcome = no_panic(&format!("layer case {index} media={media}"), || {
            let mut target = FilesystemImage::new();
            let before = target.clone();
            let result = apply_oci_layer(&mut target, media, blob, digest, &Limits::default());
            if result.is_err() {
                assert_eq!(target, before, "failed layer apply mutated the filesystem");
            }
        });
        if let Err(message) = outcome {
            failures.push(message);
        }
    }
    assert!(
        failures.is_empty(),
        "OCI fuzz panics/transaction failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn artifact_decoder_rejects_malformed_inputs_deterministically() {
    let mut sandbox = Sandbox::builder()
        .program(ECHO_ELF.to_vec())
        .program_name("/echo")
        .stdin(b"artifact\n")
        .max_steps(100_000)
        .build()
        .expect("build echo sandbox");
    let result = sandbox.run();
    assert!(matches!(result.status, RunStatus::Exited(0)));
    assert_eq!(result.stdout, b"echo:artifact\n");

    let artifact = dinoe_artifact::encode(&sandbox).expect("encode echo artifact");
    assert!(artifact.starts_with(b"DINOSNAP"));
    let manifest_len =
        u32::from_le_bytes(artifact[12..16].try_into().expect("manifest len")) as usize;
    let snapshot_len =
        u64::from_le_bytes(artifact[16..24].try_into().expect("snapshot len")) as usize;
    const HEADER_LEN: usize = 24;
    const TRAILER_LEN: usize = 32;
    let manifest_start = HEADER_LEN;
    let manifest_end = manifest_start + manifest_len;
    let payload_end = manifest_end + snapshot_len;
    assert_eq!(artifact.len(), payload_end + TRAILER_LEN);

    let info = dinoe_artifact::inspect(&artifact).expect("inspect valid artifact");
    assert_eq!(info.manifest.format, 1);
    assert_eq!(info.manifest.snapshot_version, 17);
    assert_eq!(info.manifest.snapshot_bytes, snapshot_len as u64);
    assert_eq!(info.artifact_bytes, artifact.len());
    dinoe_artifact::validate(&artifact).expect("validate valid artifact");
    let restored = dinoe_artifact::restore(&artifact).expect("restore valid artifact");
    assert_eq!(restored.stdout(), b"echo:artifact\n");

    // Every truncation (header, manifest, payload, trailer boundaries) fails
    // closed as Truncated deterministically without panicking on any entry point.
    for repeat in 0..2 {
        for len in 0..artifact.len() {
            let candidate = &artifact[..len];
            assert!(
                matches!(
                    dinoe_artifact::inspect(candidate),
                    Err(dinoe_artifact::ArtifactError::Truncated)
                ),
                "inspect accepted truncation at {len} (repeat {repeat})"
            );
            assert!(
                matches!(
                    dinoe_artifact::validate(candidate),
                    Err(dinoe_artifact::ArtifactError::Truncated)
                ),
                "validate accepted truncation at {len} (repeat {repeat})"
            );
            assert!(
                matches!(
                    dinoe_artifact::restore(candidate),
                    Err(dinoe_artifact::ArtifactError::Truncated)
                ),
                "restore accepted truncation at {len} (repeat {repeat})"
            );
        }
    }
    let mut boundary_lengths = vec![
        0,
        1,
        7,
        8,
        9,
        10,
        11,
        12,
        15,
        16,
        23,
        24,
        55,
        56,
        manifest_start,
        manifest_start + 1,
        manifest_end - 1,
        manifest_end,
        manifest_end + 1,
        payload_end - 1,
        payload_end,
        payload_end + 1,
        artifact.len() - TRAILER_LEN,
        artifact.len() - 1,
    ];
    boundary_lengths.retain(|&len| len < artifact.len());
    boundary_lengths.sort_unstable();
    boundary_lengths.dedup();
    for len in boundary_lengths {
        assert_artifact_rejected(
            &format!("boundary truncation {len}"),
            &artifact[..len],
            Some(ArtifactErrorKind::Truncated),
        );
    }

    // Bit flips across every header byte, every manifest and trailer byte, and
    // payload header/boundary/spread positions all fail closed deterministically.
    for offset in 0..HEADER_LEN {
        for mask in [0x01u8, 0x80u8] {
            let mut candidate = artifact.clone();
            candidate[offset] ^= mask;
            assert_artifact_rejected(
                &format!("header bit flip at {offset} mask {mask:#x}"),
                &candidate,
                None,
            );
        }
    }
    for offset in manifest_start..manifest_end {
        let mask = if offset % 2 == 0 { 0x01u8 } else { 0x80u8 };
        let mut candidate = artifact.clone();
        candidate[offset] ^= mask;
        assert_artifact_rejected(
            &format!("manifest bit flip at {offset}"),
            &candidate,
            Some(ArtifactErrorKind::Integrity),
        );
    }
    let mut payload_probes = vec![
        manifest_end,
        manifest_end + 1,
        manifest_end + 8,
        manifest_end + 9,
        manifest_end + snapshot_len / 2,
        payload_end - 1,
    ];
    for index in 1..32usize {
        payload_probes.push(manifest_end + snapshot_len * index / 32);
    }
    payload_probes.retain(|&offset| offset >= manifest_end && offset < payload_end);
    payload_probes.sort_unstable();
    payload_probes.dedup();
    for offset in payload_probes {
        let mask = if offset % 2 == 0 { 0x01u8 } else { 0x80u8 };
        let mut candidate = artifact.clone();
        candidate[offset] ^= mask;
        assert_artifact_rejected(
            &format!("payload bit flip at {offset}"),
            &candidate,
            Some(ArtifactErrorKind::Integrity),
        );
    }
    for offset in payload_end..artifact.len() {
        let mask = if offset % 2 == 0 { 0x01u8 } else { 0x80u8 };
        let mut candidate = artifact.clone();
        candidate[offset] ^= mask;
        assert_artifact_rejected(
            &format!("trailer bit flip at {offset}"),
            &candidate,
            Some(ArtifactErrorKind::Integrity),
        );
    }

    // Header structure and length fields reject unknown formats/flags and
    // out-of-range lengths with typed errors.
    let mut unknown_format = artifact.clone();
    unknown_format[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert_artifact_rejected(
        "unknown format",
        &unknown_format,
        Some(ArtifactErrorKind::UnsupportedFormat),
    );

    let mut unknown_flags = artifact.clone();
    unknown_flags[10..12].copy_from_slice(&1u16.to_le_bytes());
    assert_artifact_rejected(
        "unknown flags",
        &unknown_flags,
        Some(ArtifactErrorKind::UnsupportedFlags),
    );

    let mut bad_magic = artifact.clone();
    bad_magic[0] = b'X';
    assert_artifact_rejected("bad magic", &bad_magic, Some(ArtifactErrorKind::BadMagic));

    for (label, offset, value, expected) in [
        (
            "zero manifest length",
            12usize,
            vec![0u8, 0, 0, 0],
            ArtifactErrorKind::InvalidManifestLength,
        ),
        (
            "oversize manifest length",
            12,
            (65_537u32).to_le_bytes().to_vec(),
            ArtifactErrorKind::InvalidManifestLength,
        ),
        (
            "zero snapshot length",
            16,
            0u64.to_le_bytes().to_vec(),
            ArtifactErrorKind::InvalidSnapshotLength,
        ),
        (
            "oversize snapshot length",
            16,
            (384u64 * 1024 * 1024 + 1).to_le_bytes().to_vec(),
            ArtifactErrorKind::InvalidSnapshotLength,
        ),
        (
            "u64 max snapshot length",
            16,
            u64::MAX.to_le_bytes().to_vec(),
            ArtifactErrorKind::InvalidSnapshotLength,
        ),
    ] {
        let mut candidate = artifact.clone();
        candidate[offset..offset + value.len()].copy_from_slice(&value);
        assert_artifact_rejected(label, &candidate, Some(expected));
    }

    // Digest mismatch and trailing bytes.
    let mut bad_digest = artifact.clone();
    let last = bad_digest.len() - 1;
    bad_digest[last] ^= 0x01;
    assert_artifact_rejected(
        "bad trailer digest",
        &bad_digest,
        Some(ArtifactErrorKind::Integrity),
    );

    let mut trailing = artifact.clone();
    trailing.extend_from_slice(b"trailing");
    assert_artifact_rejected(
        "trailing bytes",
        &trailing,
        Some(ArtifactErrorKind::TrailingBytes),
    );

    // Manifest semantic failures with a recomputed valid SHA-256 trailer so
    // decoding reaches manifest validation.
    let manifest_bytes = artifact[manifest_start..manifest_end].to_vec();
    let payload_bytes = artifact[manifest_end..payload_end].to_vec();
    let rebuild = |manifest: &[u8]| -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HEADER_LEN + manifest.len() + payload_bytes.len() + TRAILER_LEN);
        out.extend_from_slice(&artifact[..8]);
        out.extend_from_slice(&artifact[8..12]);
        out.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(manifest);
        out.extend_from_slice(&payload_bytes);
        out.resize(out.len() + TRAILER_LEN, 0);
        refresh_artifact_digest(&mut out);
        out
    };

    let manifest_text = String::from_utf8(manifest_bytes.clone()).expect("manifest UTF-8");
    assert!(
        manifest_text.contains(&format!("\"snapshotBytes\":{snapshot_len}")),
        "unexpected manifest: {manifest_text}"
    );

    let mut spaced_manifest = Vec::with_capacity(manifest_bytes.len() + 1);
    spaced_manifest.push(b' ');
    spaced_manifest.extend_from_slice(&manifest_bytes);
    assert_artifact_rejected(
        "noncanonical manifest whitespace",
        &rebuild(&spaced_manifest),
        Some(ArtifactErrorKind::InvalidManifest),
    );

    let mut unknown_manifest = manifest_bytes.clone();
    assert_eq!(unknown_manifest.pop(), Some(b'}'));
    unknown_manifest.extend_from_slice(br#","hostPath":"/tmp"}"#);
    assert_artifact_rejected(
        "unknown manifest field",
        &rebuild(&unknown_manifest),
        Some(ArtifactErrorKind::InvalidManifest),
    );

    let snapshot_bytes_key = format!("\"snapshotBytes\":{snapshot_len}");
    let mismatched_snapshot = manifest_text.replacen(&snapshot_bytes_key, "\"snapshotBytes\":1", 1);
    assert_ne!(mismatched_snapshot, manifest_text);
    assert_artifact_rejected(
        "manifest snapshotBytes mismatch",
        &rebuild(mismatched_snapshot.as_bytes()),
        Some(ArtifactErrorKind::InvalidManifest),
    );

    let wrong_manifest_format = manifest_text.replacen("\"format\":1", "\"format\":2", 1);
    assert_ne!(wrong_manifest_format, manifest_text);
    assert_artifact_rejected(
        "manifest format mismatch",
        &rebuild(wrong_manifest_format.as_bytes()),
        Some(ArtifactErrorKind::UnsupportedFormat),
    );

    let wrong_snapshot_version =
        manifest_text.replacen("\"snapshotVersion\":17", "\"snapshotVersion\":18", 1);
    assert_ne!(wrong_snapshot_version, manifest_text);
    assert_artifact_rejected(
        "manifest snapshotVersion mismatch",
        &rebuild(wrong_snapshot_version.as_bytes()),
        Some(ArtifactErrorKind::SnapshotVersion),
    );

    // Core payload failures reached only after envelope + digest validation.
    let mut payload_bad_magic = artifact.clone();
    payload_bad_magic[manifest_end] = b'X';
    refresh_artifact_digest(&mut payload_bad_magic);
    assert_artifact_rejected(
        "payload bad magic",
        &payload_bad_magic,
        Some(ArtifactErrorKind::Snapshot),
    );

    let mut payload_bad_version = artifact.clone();
    payload_bad_version[manifest_end + 8..manifest_end + 10].copy_from_slice(&18u16.to_le_bytes());
    refresh_artifact_digest(&mut payload_bad_version);
    assert_artifact_rejected(
        "payload unsupported version",
        &payload_bad_version,
        Some(ArtifactErrorKind::SnapshotVersion),
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactErrorKind {
    TooLarge,
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedFormat,
    UnsupportedFlags,
    InvalidManifestLength,
    InvalidManifest,
    InvalidSnapshotLength,
    Integrity,
    SnapshotVersion,
    Snapshot,
}

fn artifact_error_kind(err: &ArtifactError) -> ArtifactErrorKind {
    match err {
        ArtifactError::TooLarge => ArtifactErrorKind::TooLarge,
        ArtifactError::Truncated => ArtifactErrorKind::Truncated,
        ArtifactError::TrailingBytes => ArtifactErrorKind::TrailingBytes,
        ArtifactError::BadMagic => ArtifactErrorKind::BadMagic,
        ArtifactError::UnsupportedFormat(_) => ArtifactErrorKind::UnsupportedFormat,
        ArtifactError::UnsupportedFlags(_) => ArtifactErrorKind::UnsupportedFlags,
        ArtifactError::InvalidManifestLength(_) => ArtifactErrorKind::InvalidManifestLength,
        ArtifactError::InvalidManifest(_) => ArtifactErrorKind::InvalidManifest,
        ArtifactError::InvalidSnapshotLength(_) => ArtifactErrorKind::InvalidSnapshotLength,
        ArtifactError::Integrity => ArtifactErrorKind::Integrity,
        ArtifactError::SnapshotVersion { .. } => ArtifactErrorKind::SnapshotVersion,
        ArtifactError::Snapshot(_) => ArtifactErrorKind::Snapshot,
    }
}

type ArtifactCallOutcome = (ArtifactErrorKind, String);
type ArtifactOutcomes = (
    ArtifactCallOutcome,
    ArtifactCallOutcome,
    ArtifactCallOutcome,
);

fn artifact_reject_outcomes(bytes: &[u8]) -> Result<ArtifactOutcomes, String> {
    let inspect = match dinoe_artifact::inspect(bytes) {
        Ok(info) => return Err(format!("inspect accepted malformed artifact: {info:?}")),
        Err(err) => (artifact_error_kind(&err), format!("{err:?}")),
    };
    let validate = match dinoe_artifact::validate(bytes) {
        Ok(info) => return Err(format!("validate accepted malformed artifact: {info:?}")),
        Err(err) => (artifact_error_kind(&err), format!("{err:?}")),
    };
    let restore = match dinoe_artifact::restore(bytes) {
        Ok(_) => return Err("restore accepted malformed artifact".to_string()),
        Err(err) => (artifact_error_kind(&err), format!("{err:?}")),
    };
    Ok((inspect, validate, restore))
}

fn assert_artifact_rejected(label: &str, bytes: &[u8], expected: Option<ArtifactErrorKind>) {
    let first = match artifact_reject_outcomes(bytes) {
        Ok(outcomes) => outcomes,
        Err(message) => panic!("{label}: {message}"),
    };
    for (call, (kind, text)) in [
        ("inspect", &first.0),
        ("validate", &first.1),
        ("restore", &first.2),
    ] {
        if let Some(expected) = expected {
            assert_eq!(
                *kind, expected,
                "{label}: {call} returned wrong typed error variant: {text}"
            );
        }
    }
    let second = match artifact_reject_outcomes(bytes) {
        Ok(outcomes) => outcomes,
        Err(message) => panic!("{label}: {message} on repeat"),
    };
    assert_eq!(first, second, "{label}: outcome changed on repeat");
}

fn refresh_artifact_digest(bytes: &mut [u8]) {
    let split = bytes.len().checked_sub(32).expect("artifact has trailer");
    let digest = decode_sha256_hex(&sha256_hex(&bytes[..split]));
    bytes[split..].copy_from_slice(&digest);
}

fn decode_sha256_hex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "SHA-256 hex length");
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("SHA-256 hex");
    }
    out
}

#[test]
fn mcp_jsonrpc_never_panics_on_malformed_lines() {
    let temp = TempDir::new("mcp");
    let mut server = McpServer::new(SandboxStore::new(temp.path.join("store")));
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"audit","version":"0"}}}"#;
    let response = server.handle_line(initialize).expect("initialize response");
    let parsed: Value = serde_json::from_str(&response).expect("initialize response is JSON");
    assert_eq!(parsed["jsonrpc"], "2.0");

    let valid_lines = [
        initialize,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_ls","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_exec","arguments":{"name":"missing","program":"/bin/true"}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"x"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"nope","params":{}}"#,
        "not json",
        "",
        "[]",
        "{}",
        "null",
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sandbox_exec","arguments":{"name":"x","program":"/bin/true","maxSteps":-1}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"../escape"}}}"#,
    ];

    let mut rng = Rng::new(0x0d0c_2026_1225);
    let mut failures = Vec::new();
    let mut lines: Vec<String> = valid_lines.iter().map(|s| (*s).to_string()).collect();
    for _ in 0..500 {
        match rng.below(4) {
            0 => {
                // Random structural JSON-ish strings.
                let len = rng.below(160);
                let alphabet = b"{}[]\",:0123456789abcdefghijklmnopqrstuvwxyz_./- \n\t";
                let text: String = (0..len)
                    .map(|_| alphabet[rng.below(alphabet.len())] as char)
                    .collect();
                lines.push(text);
            }
            1 => {
                // Mutate a valid line.
                let mut candidate = valid_lines[rng.below(valid_lines.len())]
                    .as_bytes()
                    .to_vec();
                if !candidate.is_empty() {
                    for _ in 0..1 + rng.below(4) {
                        let idx = rng.below(candidate.len());
                        candidate[idx] = rng.byte();
                    }
                }
                lines.push(String::from_utf8_lossy(&candidate).into_owned());
            }
            2 => {
                // Deeply nested/odd JSON values with random scalar fields.
                lines.push(format!(
                    r#"{{"jsonrpc":"{}","id":{},"method":"tools/call","params":{{"name":"sandbox_exec","arguments":{{"name":"missing","program":{},"maxSteps":{},"maxOutputBytes":{}}}}}}}"#,
                    if rng.next_u64() & 1 == 0 { "2.0" } else { "1.0" },
                    rng.next_u64() % 1000,
                    rng.next_u64(),
                    rng.next_u64(),
                    rng.next_u64(),
                ));
            }
            _ => {
                let len = rng.below(64);
                let alphabet = b"{}[](),:\"\\0123456789eE+-.";
                let text: String = (0..len)
                    .map(|_| alphabet[rng.below(alphabet.len())] as char)
                    .collect();
                lines.push(text);
            }
        }
    }
    for (index, line) in lines.iter().enumerate() {
        let outcome = no_panic(&format!("mcp line {index}"), || {
            if let Some(response) = server.handle_line(line) {
                let parsed: Value = serde_json::from_str(&response)
                    .unwrap_or_else(|err| panic!("MCP returned invalid JSON ({err}): {response}"));
                assert_eq!(parsed["jsonrpc"], "2.0");
            }
        });
        if let Err(message) = outcome {
            failures.push(message);
        }
    }
    assert!(
        failures.is_empty(),
        "MCP fuzz panics:\n{}",
        failures.join("\n")
    );
}
