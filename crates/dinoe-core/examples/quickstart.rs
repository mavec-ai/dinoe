//! Mirrors the Rust quick-start in the repository README.
//!
//! Run with: `cargo run -p dinoe-core --example quickstart`

use std::path::Path;

use dinoe_core::{RunStatus, Sandbox};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guest/fixtures/echo.elf");
    let elf = std::fs::read(fixture)?;
    let mut base = Sandbox::builder()
        .program(elf)
        .program_name("echo")
        .stdin(b"base\n".to_vec())
        .file("/etc/motd", b"hello\n".to_vec())
        .max_steps(1_000_000)
        .seed(7)
        .build()?;

    let partial = base.run_steps(5);
    assert_eq!(partial.status, RunStatus::StepLimit);

    let mut left = base.fork().unwrap();
    let mut right = base.fork().unwrap();
    left.replace_stdin(b"left\n".to_vec());
    right.replace_stdin(b"right\n".to_vec());

    let a = left.run();
    let b = right.run();
    assert_eq!(a.stdout, b"echo:left\n");
    assert_eq!(b.stdout, b"echo:right\n");

    let blob = base.snapshot()?;
    let mut restored = Sandbox::restore(&blob)?;
    let original_out = base.run();
    let restored_out = restored.run();
    assert_eq!(original_out.stdout, restored_out.stdout);
    assert_eq!(original_out.stdout, b"echo:base\n");
    println!(
        "quickstart ok: {} bytes snapshot, {} guest steps",
        blob.len(),
        original_out.steps
    );
    Ok(())
}
