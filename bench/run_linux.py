#!/usr/bin/env python3
"""Run Dinoe Phase 0 benchmark ELFs on a Linux arm64 host/container.

Canonical workloads use no guest arguments (same invocation across engines).
Large workloads scale arguments for native-class engines to reduce process
spawn noise when deriving normalized throughput.
"""

from __future__ import annotations

import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import time

FIXTURES = os.environ.get("BENCH_FIXTURES", "/bench/fixtures")
ENGINE = os.environ.get("BENCH_ENGINE", "linux")
COMMAND_PREFIX: list[str] = []
if ENGINE == "gvisor":
    # `runsc do` mounts the host snapshot read-only with a tmpfs overlay. cgroup
    # setup is skipped because the probe runs in a privileged Docker Desktop
    # container whose cgroup namespace is already delegated.
    COMMAND_PREFIX = ["runsc", "-ignore-cgroups", "do", "--quiet", "--"]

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


def run_case(name: str, args: list[str], expected: str, warmup: int, iters: int) -> dict:
    command = [*COMMAND_PREFIX, f"{FIXTURES}/{name}.elf", *args]
    samples: list[int] = []
    stdout = ""
    for i in range(warmup + iters):
        start = time.perf_counter_ns()
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        elapsed = time.perf_counter_ns() - start
        if proc.returncode != 0:
            raise RuntimeError(
                f"command failed rc={proc.returncode}: {command!r}\nstdout={proc.stdout!r}\nstderr={proc.stderr[-1000:]!r}"
            )
        stdout = proc.stdout.strip()
        if stdout != expected:
            raise RuntimeError(f"stdout mismatch for {command!r}: {stdout!r} != {expected!r}")
        if i >= warmup:
            samples.append(elapsed)
    result = stats_ms(samples)
    result["stdout"] = stdout
    result["command"] = command
    return result


def read_os_release() -> dict:
    path = "/etc/os-release"
    data = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if "=" in line:
                    key, value = line.rstrip("\n").split("=", 1)
                    data[key] = value.strip('"')
    except OSError:
        pass
    return data


def main() -> int:
    canonical_warmup = 2
    canonical_iters = 10 if ENGINE == "linux" else 5
    engine_version = None
    if ENGINE == "gvisor":
        proc = subprocess.run(["runsc", "--version"], capture_output=True, text=True, timeout=30)
        engine_version = proc.stdout.strip()
    out = {
        "engine": ENGINE,
        "metadata": {
            "uname": platform.uname()._asdict(),
            "os_release": read_os_release(),
            "machine": platform.machine(),
            "python": sys.version,
            "cpu_count": os.cpu_count(),
            "command_prefix": COMMAND_PREFIX,
            "engine_version": engine_version,
        },
        "canonical": {},
        "large": {},
    }
    for name in CANONICAL:
        iters = 15 if name == "bench_noop" else canonical_iters
        out["canonical"][name] = run_case(name, [], EXPECTED[name], canonical_warmup, iters)
    for name, args, expected in LARGE:
        out["large"][name] = run_case(name, args, expected, 1, 3)
        out["large"][name]["args"] = args
    try:
        max_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        out["metadata"]["children_max_rss_kb_monotonic"] = max_rss
    except Exception:
        pass
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
