#!/usr/bin/env python3
"""Run the Phase 0 benchmark suite for Dinoe on the host (native + Bun/WASM).

Measures:
- native in-process engine (dinoe-bench, release): canonical workloads + snapshot/restore/fork
- native CLI end-to-end (`dinoe run`, release): canonical workloads
- WASM/Bun in-process SDK (release wasm embedded): canonical workloads
- cold Bun process end-to-end (import + engine instantiate + one noop run)
- RSS via /usr/bin/time -l where available

Writes JSON to bench/results/raw/dinoe.json (relative to repo root). The script
fails if any guest exit status or output checksum differs from expectations.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
FIXTURES = BENCH / "fixtures"
RESULTS = BENCH / "results" / "raw"
DINOE = ROOT / "target" / "release" / "dinoe"
DINOE_BENCH = ROOT / "target" / "release" / "dinoe-bench"
BUN = os.environ.get("BUN", "bun")

WORKLOADS = ["bench_noop", "bench_cpu", "bench_mem", "bench_sys", "bench_fork", "bench_fs"]
LARGE_ARGS = {
    "bench_cpu": ["50000000"],
    "bench_mem": ["100"],
    "bench_sys": ["500000"],
    "bench_fork": ["2000"],
}
EXPECTED_STDOUT = {
    "bench_noop": "",
    "bench_cpu": "cpu=92415110974384921",
    "bench_mem": "mem=2061808586278699117",
    "bench_sys": "sys=60000",
    "bench_fork": "fork=200",
    "bench_fs": "fs=10883012126414655488",
}


def run(cmd: list[str], *, timeout: int = 600, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd}\nstdout: {proc.stdout}\nstderr: {proc.stderr}")
    return proc


def stats_ms(samples_ns: list[int]) -> dict:
    ms = sorted(v / 1_000_000 for v in samples_ns)
    n = len(ms)
    if n == 0:
        return {}
    p95_index = min(n - 1, max(0, (95 * n + 99) // 100 - 1))
    return {
        "raw_ms": [round(v / 1_000_000, 4) for v in samples_ns],
        "median_ms": round(statistics.median(ms), 4),
        "mean_ms": round(statistics.fmean(ms), 4),
        "p95_ms": round(ms[p95_index], 4),
        "min_ms": round(ms[0], 4),
        "max_ms": round(ms[-1], 4),
        "n": n,
    }


def parse_json_lines(stdout: str) -> list[dict]:
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def capture_metadata() -> dict:
    def optional(cmd: list[str]) -> str | None:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return proc.stdout.strip() if proc.returncode == 0 else None
        except Exception:
            return None

    fixtures = {}
    for name in WORKLOADS:
        path = FIXTURES / f"{name}.elf"
        fixtures[f"{name}.elf"] = {
            "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    wasm_path = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "dinoe_wasm.wasm"
    wasm_info = None
    if wasm_path.exists():
        wasm_info = {
            "path": str(wasm_path.relative_to(ROOT)),
            "bytes": wasm_path.stat().st_size,
            "sha256": hashlib.sha256(wasm_path.read_bytes()).hexdigest(),
        }
    binaries = {}
    for label, path in (("dinoe", DINOE), ("dinoe_bench", DINOE_BENCH)):
        if path.exists():
            binaries[label] = {
                "path": str(path.relative_to(ROOT)),
                "bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
    return {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "macos": optional(["sw_vers", "-productVersion"]),
            "cpu_brand": optional(["sysctl", "-n", "machdep.cpu.brand_string"]),
            "kernel": platform.release(),
        },
        "tool_versions": {
            "dinoe": optional([str(DINOE), "--version"]),
            "rustc": optional(["rustc", "--version"]),
            "bun": optional([BUN, "--version"]),
        },
        "git_head": optional(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "git_dirty": bool(optional(["git", "-C", str(ROOT), "status", "--porcelain"])),
        "fixtures": fixtures,
        "binaries": binaries,
        "wasm": wasm_info,
    }


def time_external(cmd: list[str], *, warmup: int, iters: int, expected_stdout: str | None = None,
                  parse_stdout=None) -> dict:
    samples = []
    last_stdout = ""
    for i in range(warmup + iters):
        start = time.perf_counter_ns()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        elapsed = time.perf_counter_ns() - start
        if proc.returncode != 0:
            raise RuntimeError(f"command failed ({proc.returncode}): {cmd}\nstdout: {proc.stdout}\nstderr: {proc.stderr}")
        last_stdout = proc.stdout.strip()
        if expected_stdout is not None and last_stdout != expected_stdout:
            raise RuntimeError(f"unexpected stdout for {cmd}: {last_stdout!r} != {expected_stdout!r}")
        if i >= warmup:
            samples.append(elapsed)
    result = stats_ms(samples)
    result["stdout"] = parse_stdout(last_stdout) if parse_stdout else last_stdout
    return result


def time_rss(cmd: list[str], timeout: int = 300) -> dict:
    """Run one command under /usr/bin/time -l (macOS) and parse max RSS."""
    time_bin = Path("/usr/bin/time")
    if not time_bin.exists():
        return {"supported": False}
    proc = subprocess.run([str(time_bin), "-l", *cmd], capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        return {"supported": True, "ok": False, "returncode": proc.returncode, "stderr": proc.stderr[-500:]}
    match = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    peak = re.search(r"(\d+)\s+peak memory footprint", proc.stderr)
    root_prefix = str(ROOT) + os.sep
    def sanitize(arg: str) -> str:
        return arg.replace(root_prefix, "") if arg.startswith(root_prefix) else arg

    return {
        "supported": True,
        "ok": True,
        "max_rss_bytes": int(match.group(1)) if match else None,
        "peak_memory_footprint_bytes": int(peak.group(1)) if peak else None,
        "command": [sanitize(arg) for arg in cmd],
    }


def run_native() -> dict:
    out = {}
    for name in WORKLOADS:
        iters = 10 if name == "bench_noop" else 5
        cmd = [
            str(DINOE_BENCH), "run",
            "--program", str(FIXTURES / f"{name}.elf"),
            "--warmup", "2", "--iters", str(iters),
        ]
        proc = run(cmd)
        rows = parse_json_lines(proc.stdout)
        measured = [r for r in rows if not r["warmup"]]
        if len(measured) != iters:
            raise RuntimeError(f"expected {iters} measured rows for {name}, got {len(measured)}")
        for r in measured:
            if r["status"] != "exited:0" or r["stdout"] != EXPECTED_STDOUT[name]:
                raise RuntimeError(f"bad native result for {name}: {r}")
        result = stats_ms([r["run_ns"] for r in measured])
        result["build_ms"] = stats_ms([r["build_ns"] for r in measured])["median_ms"]
        result["total_ms"] = stats_ms([r["total_ns"] for r in measured])["median_ms"]
        result["steps"] = measured[-1]["steps"]
        result["stdout"] = measured[-1]["stdout"]
        result["raw"] = measured
        out[name] = result

    return out


def run_cli() -> dict:
    out = {}
    for name in WORKLOADS:
        iters = 10 if name == "bench_noop" else 5
        cmd = [str(DINOE), "run", str(FIXTURES / f"{name}.elf")]
        out[name] = time_external(cmd, warmup=2, iters=iters, expected_stdout=EXPECTED_STDOUT[name])
    return out


def run_wasm() -> dict:
    out = {}
    runner = str(BENCH / "run_dinoe_wasm.ts")
    for name in WORKLOADS:
        iters = 10 if name == "bench_noop" else 5
        cmd = [
            BUN, "run", runner,
            "--program", str(FIXTURES / f"{name}.elf"),
            "--warmup", "2", "--iters", str(iters),
        ]
        proc = run(cmd, timeout=900)
        rows = parse_json_lines(proc.stdout)
        measured = [r for r in rows if not r["warmup"]]
        if len(measured) != iters:
            raise RuntimeError(f"expected {iters} measured WASM rows for {name}, got {len(measured)}")
        for r in measured:
            if r["status"] != "exited:0" or r["stdout"] != EXPECTED_STDOUT[name]:
                raise RuntimeError(f"bad WASM result for {name}: {r}")
        result = stats_ms([r["run_ns"] for r in measured])
        result["build_ms"] = stats_ms([r["build_ns"] for r in measured])["median_ms"]
        result["total_ms"] = stats_ms([r["total_ns"] for r in measured])["median_ms"]
        result["steps"] = measured[-1]["steps"]
        result["stdout"] = measured[-1]["stdout"]
        result["raw"] = measured
        out[name] = result

    # Cold process: each measurement starts a fresh Bun process, loads the SDK
    # (including embedded WASM), creates a sandbox, runs noop once, and exits.
    cold_cmd = [
        BUN, "run", runner,
        "--program", str(FIXTURES / "bench_noop.elf"),
        "--warmup", "0", "--iters", "1",
    ]
    cold = time_external(cold_cmd, warmup=1, iters=5)
    out["cold_process_noop"] = cold

    # WASM module compile/instantiate timing and export/import counts.
    module_script = str(BENCH / "wasm_module.ts")
    proc = run([BUN, "run", module_script], timeout=300)
    module_rows = parse_json_lines(proc.stdout)
    measured_mod = [r for r in module_rows if not r["warmup"]]
    if not measured_mod:
        raise RuntimeError("no module instantiation rows")
    out["module"] = {
        "size_bytes": measured_mod[-1]["size"],
        "imports": measured_mod[-1]["imports"],
        "exports": measured_mod[-1]["exports"],
        "compile_ms": stats_ms([r["compile_ns"] for r in measured_mod]),
        "instantiate_ms": stats_ms([r["instantiate_ns"] for r in measured_mod]),
        "raw": module_rows,
    }
    return out


def run_snapshot() -> dict:
    cmd = [
        str(DINOE_BENCH), "snapshot",
        "--program", str(FIXTURES / "bench_cpu.elf"),
        "--arg", "200000",
        "--partial-steps", "50000",
        "--warmup", "1", "--iters", "5",
    ]
    proc = run(cmd, timeout=600)
    rows = [r for r in parse_json_lines(proc.stdout) if not r["warmup"]]
    if any(r["status"] != "exited:0" for r in rows):
        raise RuntimeError(f"snapshot run failed: {rows}")
    return {
        "partial_steps": 50000,
        "snapshot_bytes": rows[-1]["snapshot_bytes"],
        "snapshot_ms": stats_ms([r["snapshot_ns"] for r in rows]),
        "restore_ms": stats_ms([r["restore_ns"] for r in rows]),
        "fork_ms": stats_ms([r["fork_ns"] for r in rows]),
        "resume_ms": stats_ms([r["resume_ns"] for r in rows]),
        "partial_ms": stats_ms([r["partial_ns"] for r in rows]),
        "raw": rows,
    }


def run_rss() -> dict:
    noop = str(FIXTURES / "bench_noop.elf")
    cpu = str(FIXTURES / "bench_cpu.elf")
    rss = {}
    rss["dinoe_bench_noop"] = time_rss([
        str(DINOE_BENCH), "run", "--program", noop, "--warmup", "0", "--iters", "1",
    ])
    rss["dinoe_cli_noop"] = time_rss([str(DINOE), "run", noop])
    rss["dinoe_wasm_bun_noop"] = time_rss([
        BUN, "run", str(BENCH / "run_dinoe_wasm.ts"),
        "--program", noop, "--warmup", "0", "--iters", "1",
    ])
    rss["dinoe_wasm_bun_cpu"] = time_rss([
        BUN, "run", str(BENCH / "run_dinoe_wasm.ts"),
        "--program", cpu, "--warmup", "0", "--iters", "1",
    ])
    rss["bun_baseline_empty"] = time_rss([BUN, "-e", ""])
    rss["bun_baseline_import_fs"] = time_rss([BUN, "-e", "await import('node:fs/promises')"])
    return rss


def main() -> int:
    for binary in (DINOE, DINOE_BENCH):
        if not binary.exists():
            print(f"missing release binary: {binary} (run cargo build --release -p dinoe-cli -p dinoe-bench)", file=sys.stderr)
            return 2
    RESULTS.mkdir(parents=True, exist_ok=True)
    data = {
        "engine": "dinoe",
        "methodology": "host macOS arm64; release binaries; warmup + measured iterations; wall clock via std::time::Instant or Python perf_counter_ns",
        "metadata": capture_metadata(),
        "native_in_process": run_native(),
        "native_cli_end_to_end": run_cli(),
        "wasm_bun_in_process": run_wasm(),
        "snapshot_restore_fork": run_snapshot(),
        "rss": run_rss(),
    }
    out_path = RESULTS / "dinoe.json"
    out_path.write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
