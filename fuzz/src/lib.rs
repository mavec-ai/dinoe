//! Reusable bounded libFuzzer harnesses for Dinoe attack surfaces.
//!
//! Every public function takes arbitrary bytes and drives one untrusted-input
//! surface through its public API. Targets stay thin; the bounds live here so
//! all cargo-fuzz targets in this workspace share them (the deterministic
//! workspace audit tests in `dinoe-audit` remain separate). Panics/aborts
//! intentionally propagate so libFuzzer reports a crash.
//!
//! Host FFI pointer validity is covered by Miri + `dinoe-wasm` audit tests,
//! not by byte fuzzing (the documented FFI contract requires valid host
//! pointers; guest code cannot supply native pointers).

#![forbid(unsafe_code)]

use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use dinoe_control::SandboxStore;
use dinoe_core::{
    FilesystemImage, Limits, SNAPSHOT_HEADER_LEN, SNAPSHOT_MAGIC, SNAPSHOT_VERSION, Sandbox,
};
use dinoe_cpu::CpuState;
use dinoe_elf::{load_elf_bounded, load_elf_dyn_bounded};
use dinoe_kernel::{decode_completion, decode_requests};
use dinoe_mcp::McpServer;
use dinoe_mem::{GuestMemory, Prot};
use dinoe_oci::model::sha256_hex;
use dinoe_oci::{MAX_OCI_LAYER_BYTES, MAX_ZSTD_WINDOW_BYTES, apply_oci_layer};
use flate2::read::MultiGzDecoder;

const MAX_ELF_BYTES: usize = 512 * 1024;
const MAX_CPU_BYTES: usize = 512;
const MAX_NETWORK_BYTES: usize = 16 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_FSIMAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_OCI_BYTES: usize = 64 * 1024;
const MAX_MCP_BYTES: usize = 64 * 1024;
const MAX_MCP_LINES: usize = 16;
const MAX_SANDBOX_BYTES: usize = 512 * 1024;

const TAR_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar";
const GZIP_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const ZSTD_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

static MCP_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Fuzz the bounded ELF64 loader on arbitrary bytes (both static and dynamic).
pub fn elf(data: &[u8]) {
    if data.len() > MAX_ELF_BYTES {
        return;
    }
    let mut mem = GuestMemory::new();
    let _ = load_elf_bounded(&mut mem, data, 64);
    let mut dyn_mem = GuestMemory::new();
    let _ = load_elf_dyn_bounded(&mut dyn_mem, data, 0x10_0000, 64);
}

/// Fuzz AArch64 instruction decoding/execution with bounded mapped memory.
pub fn cpu(data: &[u8]) {
    if data.len() > MAX_CPU_BYTES {
        return;
    }
    const CODE: u64 = 0x1_0000;
    const DATA: u64 = 0x2_0000;
    const STACK: u64 = 0x3_0000;

    let mut mem = GuestMemory::new();
    mem.map(CODE, 0x1000, Prot::READ_WRITE_EXEC)
        .expect("map fixed fuzz code page");
    mem.map(DATA, 0x2000, Prot::READ_WRITE)
        .expect("map fixed fuzz data pages");
    mem.map(STACK, 0x2000, Prot::READ_WRITE)
        .expect("map fixed fuzz stack pages");

    let code_len = data.len().min(256);
    mem.write(CODE, &data[..code_len])
        .expect("write fuzz code bytes");

    let mut cpu = CpuState::new(CODE, STACK + 0x1000);
    for reg in 0..31usize {
        let raw = seed_u64(data, reg * 8);
        let value = match reg % 5 {
            0 => DATA + (raw % 0x1f00),
            1 => STACK + (raw % 0x1f00),
            2 => CODE + (raw % 0x0f00),
            3 => raw & 0xff,
            _ => raw,
        };
        cpu.set_reg(reg, value);
    }
    for _ in 0..32 {
        match cpu.step(&mut mem) {
            Ok(dinoe_cpu::Step::Continue) => {}
            Ok(dinoe_cpu::Step::Syscall) | Err(_) => break,
        }
    }
}

/// Fuzz network request and completion codec decoders.
pub fn network(data: &[u8]) {
    if data.len() > MAX_NETWORK_BYTES {
        return;
    }
    let _ = decode_requests(data);
    let _ = decode_completion(data);
}

/// Fuzz snapshot restore: mode 0 is a raw blob, mode 1 wraps arbitrary bytes
/// in a valid v17 header+FNV checksum so postcard/validation run, mode 2
/// consumes a live `.dinoesnap` artifact via `inspect` then `restore`, and
/// other modes pass the input directly to `Sandbox::restore`.
pub fn snapshot(data: &[u8]) {
    if data.len() > MAX_SNAPSHOT_BYTES {
        return;
    }
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let restored = match mode {
        0 => Sandbox::restore(rest).map_err(|_| ()),
        1 => {
            let mut blob = Vec::with_capacity(SNAPSHOT_HEADER_LEN + rest.len());
            blob.extend_from_slice(SNAPSHOT_MAGIC);
            blob.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
            blob.extend_from_slice(&fnv1a64(rest).to_le_bytes());
            blob.extend_from_slice(rest);
            Sandbox::restore(&blob).map_err(|_| ())
        }
        2 => {
            let _ = dinoe_artifact::inspect(rest);
            dinoe_artifact::restore(rest).map_err(|_| ())
        }
        _ => Sandbox::restore(data).map_err(|_| ()),
    };
    if let Ok(mut sandbox) = restored {
        let _ = sandbox.run_steps(5_000);
    }
}

/// Fuzz FilesystemImage envelope decoding.
pub fn fsimage(data: &[u8]) {
    if data.len() > MAX_FSIMAGE_BYTES {
        return;
    }
    let _ = FilesystemImage::decode(data);
}

/// Fuzz OCI layer decoding/application. Mode byte selects tar/gzip/zstd; the
/// digest is computed over the expected uncompressed tar (decompressed here
/// with the same crates/caps) so valid tar, gzip, and zstd layers all reach
/// tar parsing/application. Invalid compressed blobs keep a mismatch digest so
/// fail-closed decompression errors are still exercised.
pub fn oci_layer(data: &[u8]) {
    if data.len() > MAX_OCI_BYTES {
        return;
    }
    let Some((&mode, blob)) = data.split_first() else {
        return;
    };
    let media = match mode % 3 {
        0 => TAR_MEDIA,
        1 => GZIP_MEDIA,
        _ => ZSTD_MEDIA,
    };
    let digest_source = match mode % 3 {
        0 => Some(blob.to_vec()),
        1 => decompress_gzip_for_digest(blob),
        _ => decompress_zstd_for_digest(blob),
    };
    let digest_input = digest_source.as_deref().unwrap_or(blob);
    let digest = format!("sha256:{}", sha256_hex(digest_input));
    let mut image = FilesystemImage::new();
    let _ = apply_oci_layer(&mut image, media, blob, &digest, &Limits::default());
}

/// Fuzz MCP JSON-RPC line handling with an isolated temporary store removed
/// after each input so state never leaks across fuzz iterations. Input is split
/// on newlines (up to `MAX_MCP_LINES`) so legacy `initialize` +
/// `notifications/initialized` + `tools/*` sequences and modern `_meta`
/// requests can both be reached.
pub fn mcp(data: &[u8]) {
    if data.len() > MAX_MCP_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let id = MCP_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "dinoe-fuzz-mcp-{}-{id}-{nanos}",
        std::process::id()
    ));
    // Clear any collision from a crashed previous process before use.
    let _ = std::fs::remove_dir_all(&dir);
    let mut server = McpServer::new(SandboxStore::new(&dir));
    for line in text.split('\n').take(MAX_MCP_LINES) {
        let _ = server.handle_line(line);
    }
    drop(server);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => eprintln!("fuzz mcp cleanup failed for {}: {err}", dir.display()),
    }
}

/// Fuzz full guest build + bounded execution from arbitrary ELF bytes with
/// small deterministic resource limits to cap per-input memory/time.
pub fn sandbox(data: &[u8]) {
    if data.len() > MAX_SANDBOX_BYTES {
        return;
    }
    let limits = Limits {
        max_guest_pages: 512,
        max_output_bytes: 64 * 1024,
        max_fs_bytes: 256 * 1024,
        max_file_bytes: 64 * 1024,
        max_files: 64,
        max_processes: 8,
        max_pipes: 8,
        max_threads: 16,
        max_eventfds: 8,
        max_epolls: 8,
        max_timerfds: 8,
        max_sockets: 8,
        max_posix_timers: 8,
        max_ptys: 4,
    };
    let Ok(mut sandbox) = Sandbox::builder()
        .program(data.to_vec())
        .program_name("/guest")
        // Pass a deterministic argument so the ptytool ELF seed exercises its
        // guest /dev/ptmx + devpts/termios path; other fixtures ignore args.
        .arg("ptmx")
        .limits(limits)
        .build()
    else {
        return;
    };
    let _ = sandbox.run_steps(5_000);
}

fn seed_u64(data: &[u8], offset: usize) -> u64 {
    if data.is_empty() {
        return 0;
    }
    let mut value = 0u64;
    for i in 0..8 {
        value |= u64::from(data[(offset + i) % data.len()]) << (8 * i);
    }
    value
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn decompress_gzip_for_digest(blob: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let decoder = MultiGzDecoder::new(blob);
    let limit = u64::try_from(MAX_OCI_LAYER_BYTES).ok()?.saturating_add(1);
    decoder.take(limit).read_to_end(&mut out).ok()?;
    if out.len() > MAX_OCI_LAYER_BYTES {
        return None;
    }
    Some(out)
}

fn decompress_zstd_for_digest(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut frames = 0usize;
    while offset < blob.len() {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            Cursor::new(&blob[offset..]),
            MAX_ZSTD_WINDOW_BYTES,
        )
        .ok()?;
        let mut buffer = [0u8; 32 * 1024];
        loop {
            let read = decoder.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            if out.len().saturating_add(read) > MAX_OCI_LAYER_BYTES {
                return None;
            }
            out.extend_from_slice(&buffer[..read]);
        }
        let cursor = decoder.into_inner();
        let consumed = usize::try_from(cursor.position()).ok()?;
        if consumed == 0 {
            return None;
        }
        offset = offset.checked_add(consumed)?;
        if offset > blob.len() {
            return None;
        }
        frames += 1;
    }
    if frames == 0 {
        return None;
    }
    Some(out)
}
