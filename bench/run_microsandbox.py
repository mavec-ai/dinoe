#!/usr/bin/env python3
"""Run Dinoe Phase 0 benchmark ELFs inside local microsandbox (macOS arm64).

microsandbox is a libkrun/HVF microVM runtime. This runner measures:
- cold `msb run` wall time (fresh VM boot + one noop command)
- persistent sandbox `msb exec` wall time for canonical and large workloads
  (includes msb CLI + agentd roundtrip; noop exposes the IPC floor)
- `msb metrics` guest memory snapshot for the persistent sandbox
- `msb fork` wall time for the persistent sandbox (if supported)

The microVM runs the guest ELF natively on the host CPU, so large workloads
measure native-class throughput; canonical raw exec latency includes IPC.
"""

from __future__ import annotations

import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "bench" / "fixtures"
RESULTS = ROOT / "bench" / "results" / "raw"
MSB = Path(os.environ.get("MSB_BIN", ROOT / "target" / "phase0" / "engines" / "microsandbox" / "msb"))
MSB_LIB_DIR = MSB.parent
MSB_HOME = os.environ.get("MSB_HOME", "/tmp/msb-phase0")
SANDBOX = "dinoe-bench"
IMAGE = os.environ.get("MSB_IMAGE", "alpine")

CANONICAL = ["bench_noop", "bench_cpu", "bench_mem", "bench_sys", "bench_fork", "bench_fs"]
EXPECTED = {
    "bench_noop": "",
    "bench_cpu": "cpu=92415110974384921",
    "bench_mem": "mem=2061808586278699117",
    "bench_sys": "sys=60000",
    "bench_fork": "fork=200",
    "bench_fs": "fs=10883012126414655488",
}
LARGE = [
    ("bench_cpu", ["50000000"], "cpu=189596222737628525"),
    ("bench_mem", ["100"], "mem=5073457634440642758"),
    ("bench_sys", ["500000"], "sys=1500000"),
    ("bench_fork", ["2000"], "fork=2000"),
]


def msb_env() -> dict[str, str]:
    env = os.environ.copy()
    env["MSB_HOME"] = MSB_HOME
    existing = env.get("DYLD_LIBRARY_PATH", "")
    env["DYLD_LIBRARY_PATH"] = f"{MSB_LIB_DIR}:{existing}" if existing else str(MSB_LIB_DIR)
    return env


def msb(args: list[str], *, timeout: int = 300, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run([str(MSB), *args], capture_output=True, text=True, timeout=timeout, env=msb_env())
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"msb failed ({proc.returncode}): {args}\nstdout={proc.stdout[-1000:]}\nstderr={proc.stderr[-2000:]}"
        )
    return proc


def stats_ms(samples_ns: list[int]) -> dict:
    ms = sorted(v / 1_000_000 for v in samples_ns)
    n = len(ms)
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


def timed_exec(args: list[str], *, warmup: int, iters: int, expected: str | None = None, timeout: int = 600) -> dict:
    samples = []
    last_stdout = ""
    for i in range(warmup + iters):
        start = time.perf_counter_ns()
        proc = subprocess.run([str(MSB), *args], capture_output=True, text=True, timeout=timeout, env=msb_env())
        elapsed = time.perf_counter_ns() - start
        if proc.returncode != 0:
            raise RuntimeError(
                f"msb failed ({proc.returncode}): {args}\nstdout={proc.stdout[-1000:]}\nstderr={proc.stderr[-2000:]}"
            )
        last_stdout = proc.stdout.strip()
        if expected is not None and last_stdout != expected:
            raise RuntimeError(f"stdout mismatch for {args}: {last_stdout!r} != {expected!r}")
        if i >= warmup:
            samples.append(elapsed)
    result = stats_ms(samples)
    result["stdout"] = last_stdout
    return result


def main() -> int:
    if not MSB.exists():
        print(f"missing msb binary: {MSB} (set MSB_BIN)", file=sys.stderr)
        return 2
    RESULTS.mkdir(parents=True, exist_ok=True)
    version = msb(["--version"]).stdout.strip()
    # Ensure a clean persistent sandbox; pull/cache image once before timing.
    msb(["remove", "--force", SANDBOX], check=False)
    create_start = time.perf_counter_ns()
    msb([
        "create", "--name", SANDBOX,
        "-v", f"{FIXTURES}:/bench:ro",
        IMAGE,
    ], timeout=600)
    create_ms = (time.perf_counter_ns() - create_start) / 1_000_000

    # Warm the agent/exec path so the first measured execution is steady state.
    warm = msb(["exec", SANDBOX, "--", "/bench/bench_noop.elf"], timeout=120)
    if warm.returncode != 0:
        raise RuntimeError(f"warmup exec failed: {warm.stderr[-1000:]}")

    out = {
        "engine": "microsandbox",
        "metadata": {
            "version": version,
            "image": IMAGE,
            "image_list": msb(["image", "ls"]).stdout.strip(),
            "msb_home": MSB_HOME,
            "note": "local HVF microVM (libkrun) on macOS arm64; persistent sandbox exec includes msb CLI + agentd IPC",
        },
        "create_sandbox_ms": round(create_ms, 3),
        "canonical": {},
        "large": {},
    }
    for name in CANONICAL:
        iters = 10 if name == "bench_noop" else 5
        out["canonical"][name] = timed_exec(
            ["exec", SANDBOX, "--", f"/bench/{name}.elf"],
            warmup=2, iters=iters, expected=EXPECTED[name],
        )
    for name, args, expected in LARGE:
        out["large"][name] = timed_exec(
            ["exec", SANDBOX, "--", f"/bench/{name}.elf", *args],
            warmup=1, iters=3, expected=expected,
        )
        out["large"][name]["args"] = args

    # Cold ephemeral `msb run` (boot + command + teardown) for noop.
    out["cold_run_noop"] = timed_exec(
        ["run", "--no-tty", "--timeout", "120s", "-v", f"{FIXTURES}:/bench:ro", IMAGE, "--", "/bench/bench_noop.elf"],
        warmup=1, iters=3, expected="",
    )

    # Guest metrics and fork latency (best-effort; failures recorded).
    try:
        out["metrics"] = msb(["metrics", SANDBOX]).stdout.strip()
    except Exception as exc:
        out["metrics_error"] = str(exc)
    try:
        fork_name = "dinoe-bench-fork"
        msb(["remove", "--force", fork_name], check=False)
        samples = []
        for i in range(4):
            start = time.perf_counter_ns()
            proc = msb(["fork", SANDBOX, "--name", fork_name], timeout=180)
            elapsed = time.perf_counter_ns() - start
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr[-1000:])
            if i >= 1:
                samples.append(elapsed)
            msb(["remove", "--force", fork_name], check=False)
        out["fork_sandbox_ms"] = stats_ms(samples)
    except Exception as exc:
        out["fork_error"] = str(exc)
        msb(["remove", "--force", "dinoe-bench-fork"], check=False)

    msb(["remove", "--force", SANDBOX], check=False)
    out_path = RESULTS / "microsandbox.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
