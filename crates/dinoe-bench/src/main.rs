//! Release benchmark runner for Dinoe's native engine.
//!
//! Emits one JSON object per measured iteration so an external harness can
//! aggregate median/p95 without baking statistical policy into the engine.
//! No unsafe code and no host network/filesystem access by guest programs.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Read;
use std::process::ExitCode;
use std::time::Instant;

use dinoe_core::{RunResult, RunStatus, Sandbox};

struct Options {
    mode: String,
    program: String,
    args: Vec<String>,
    warmup: usize,
    iters: usize,
    max_steps: u64,
    partial_steps: u64,
}

fn parse_args() -> Result<Options, String> {
    let mut args = env::args().skip(1);
    let mode = args
        .next()
        .ok_or("usage: dinoe-bench <run|snapshot> --program PATH [options]")?;
    if mode != "run" && mode != "snapshot" {
        return Err(format!("unknown mode {mode:?}; expected run or snapshot"));
    }
    let mut options = Options {
        mode,
        program: String::new(),
        args: Vec::new(),
        warmup: 2,
        iters: 5,
        max_steps: 4_000_000_000,
        partial_steps: 50_000,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--program" => options.program = args.next().ok_or("--program requires a value")?,
            "--arg" => options
                .args
                .push(args.next().ok_or("--arg requires a value")?),
            "--warmup" => {
                options.warmup = args
                    .next()
                    .ok_or("--warmup requires a value")?
                    .parse()
                    .map_err(|_| "--warmup must be a nonnegative integer")?;
            }
            "--iters" => {
                options.iters = args
                    .next()
                    .ok_or("--iters requires a value")?
                    .parse()
                    .map_err(|_| "--iters must be a nonnegative integer")?;
            }
            "--max-steps" => {
                options.max_steps = args
                    .next()
                    .ok_or("--max-steps requires a value")?
                    .parse()
                    .map_err(|_| "--max-steps must be a nonnegative integer")?;
            }
            "--partial-steps" => {
                options.partial_steps = args
                    .next()
                    .ok_or("--partial-steps requires a value")?
                    .parse()
                    .map_err(|_| "--partial-steps must be a nonnegative integer")?;
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if options.program.is_empty() {
        return Err("--program is required".to_string());
    }
    if options.iters == 0 {
        return Err("--iters must be at least 1".to_string());
    }
    Ok(options)
}

fn status_name(status: &RunStatus) -> String {
    match status {
        RunStatus::Exited(code) => format!("exited:{code}"),
        RunStatus::StepLimit => "step_limit".to_string(),
        RunStatus::Fault(fault) => format!("fault:{fault:?}"),
        RunStatus::Deadlock => "deadlock".to_string(),
        RunStatus::NetworkWait => "network_wait".to_string(),
        RunStatus::PtyWait => "pty_wait".to_string(),
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn stdout_text(result: &RunResult) -> String {
    String::from_utf8_lossy(&result.stdout)
        .trim_end()
        .to_string()
}

fn build_sandbox(options: &Options, program: &[u8]) -> Result<Sandbox, String> {
    let mut builder = Sandbox::builder()
        .program(program.to_vec())
        .program_name("/bench")
        .max_steps(options.max_steps);
    for arg in &options.args {
        builder = builder.arg(arg);
    }
    builder
        .build()
        .map_err(|err| format!("build sandbox: {err}"))
}

fn run_iteration(
    options: &Options,
    program: &[u8],
    iteration: usize,
    warmup: bool,
) -> Result<(), String> {
    if options.mode == "run" {
        let total_start = Instant::now();
        let build_start = Instant::now();
        let mut sandbox = build_sandbox(options, program)?;
        let build_ns = build_start.elapsed().as_nanos();
        let run_start = Instant::now();
        let result = sandbox.run();
        let run_ns = run_start.elapsed().as_nanos();
        let total_ns = total_start.elapsed().as_nanos();
        let output = stdout_text(&result);
        println!(
            "{{\"mode\":\"run\",\"iteration\":{iteration},\"warmup\":{warmup},\"build_ns\":{build_ns},\"run_ns\":{run_ns},\"total_ns\":{total_ns},\"steps\":{},\"status\":\"{}\",\"stdout\":\"{}\"}}",
            result.steps,
            json_escape(&status_name(&result.status)),
            json_escape(&output)
        );
        if !matches!(result.status, RunStatus::Exited(0)) {
            return Err(format!(
                "benchmark program did not exit 0: {} (stdout={output:?})",
                status_name(&result.status)
            ));
        }
    } else {
        let build_start = Instant::now();
        let mut sandbox = build_sandbox(options, program)?;
        let build_ns = build_start.elapsed().as_nanos();
        let partial_start = Instant::now();
        let partial = sandbox.run_steps(options.partial_steps);
        let partial_ns = partial_start.elapsed().as_nanos();
        if !matches!(partial.status, RunStatus::StepLimit) {
            return Err(format!(
                "snapshot benchmark expected StepLimit after {} steps, got {}",
                options.partial_steps,
                status_name(&partial.status)
            ));
        }
        let snapshot_start = Instant::now();
        let blob = sandbox
            .snapshot()
            .map_err(|err| format!("snapshot: {err}"))?;
        let snapshot_ns = snapshot_start.elapsed().as_nanos();
        let restore_start = Instant::now();
        let mut restored = Sandbox::restore(&blob).map_err(|err| format!("restore: {err}"))?;
        let restore_ns = restore_start.elapsed().as_nanos();
        let fork_start = Instant::now();
        let forked = sandbox.fork().map_err(|err| format!("fork: {err}"))?;
        let fork_ns = fork_start.elapsed().as_nanos();
        let resume_start = Instant::now();
        let resumed = restored.run();
        let resume_ns = resume_start.elapsed().as_nanos();
        drop(forked);
        let output = stdout_text(&resumed);
        println!(
            "{{\"mode\":\"snapshot\",\"iteration\":{iteration},\"warmup\":{warmup},\"build_ns\":{build_ns},\"partial_ns\":{partial_ns},\"snapshot_ns\":{snapshot_ns},\"snapshot_bytes\":{},\"restore_ns\":{restore_ns},\"fork_ns\":{fork_ns},\"resume_ns\":{resume_ns},\"status\":\"{}\",\"stdout\":\"{}\"}}",
            blob.len(),
            json_escape(&status_name(&resumed.status)),
            json_escape(&output)
        );
        if !matches!(resumed.status, RunStatus::Exited(0)) {
            return Err(format!(
                "restored benchmark program did not exit 0: {} (stdout={output:?})",
                status_name(&resumed.status)
            ));
        }
    }
    Ok(())
}

fn read_regular_bounded(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|err| err.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    let file = fs::File::open(path).map_err(|err| err.to_string())?;
    let opened = file.metadata().map_err(|err| err.to_string())?;
    if !opened.is_file() {
        return Err("not a regular file".to_string());
    }
    if opened.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    let mut data = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|err| err.to_string())?;
    if data.len() as u64 > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    Ok(data)
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
    };
    let program = match read_regular_bounded(&options.program, 64 * 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: cannot read {}: {err}", options.program);
            return ExitCode::from(2);
        }
    };
    let total = options.warmup + options.iters;
    let mut failed = false;
    for iteration in 0..total {
        let warmup = iteration < options.warmup;
        if let Err(err) = run_iteration(&options, &program, iteration, warmup) {
            eprintln!("error: {err}");
            failed = true;
            break;
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
