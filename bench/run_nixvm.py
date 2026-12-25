#!/usr/bin/env python3
"""Run Dinoe Phase 0 benchmark ELFs through nixvm's static-ELF harness (run-elf).

Executed inside a Linux arm64 container because the pinned nixvm release
artifact is a Linux static binary. `run-elf` does not pass guest argv through
to the guest (verified: checksum matches the default-argument workload), so
only the canonical no-argument workloads are measured here.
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
RUN_ELF = os.environ.get("NIXVM_RUN_ELF", "/nixvm/bin/run-elf")
NIXVM_BIN = os.environ.get("NIXVM_BIN", "/nixvm/bin/nixvm")
CANONICAL = ["bench_noop", "bench_cpu", "bench_mem", "bench_sys", "bench_fork", "bench_fs"]
EXPECTED = {
    "bench_noop": "",
    "bench_cpu": "cpu=92415110974384921",
    "bench_mem": "mem=2061808586278699117",
    "bench_sys": "sys=60000",
    "bench_fork": "fork=200",
    "bench_fs": "fs=10883012126414655488",
}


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


def main() -> int:
    version = subprocess.run([NIXVM_BIN, "version"], capture_output=True, text=True, timeout=30)
    out = {
        "engine": "nixvm",
        "metadata": {
            "uname": platform.uname()._asdict(),
            "machine": platform.machine(),
            "version": version.stdout.strip(),
            "runner": RUN_ELF,
            "note": "run-elf rsemu backend; guest argv not forwarded; no-argument canonical workloads",
        },
        "canonical": {},
    }
    for name in CANONICAL:
        iters = 15 if name == "bench_noop" else 10
        samples = []
        last_stdout = ""
        last_stderr = ""
        for i in range(2 + iters):
            start = time.perf_counter_ns()
            proc = subprocess.run([RUN_ELF, f"{FIXTURES}/{name}.elf"], capture_output=True, text=True, timeout=300)
            elapsed = time.perf_counter_ns() - start
            if proc.returncode != 0:
                raise RuntimeError(f"run-elf failed for {name}: rc={proc.returncode} stderr={proc.stderr[-1000:]}")
            last_stdout = proc.stdout.strip()
            last_stderr = proc.stderr
            if last_stdout != EXPECTED[name]:
                raise RuntimeError(f"stdout mismatch for {name}: {last_stdout!r} != {EXPECTED[name]!r}")
            if "result = Ok(0)" not in last_stderr:
                raise RuntimeError(f"run-elf did not report Ok(0) for {name}: {last_stderr[-500:]}")
            if i >= 2:
                samples.append(elapsed)
        result = stats_ms(samples)
        result["stdout"] = last_stdout
        result["backend"] = "rsemu" if "backend rsemu" in last_stderr else "unknown"
        out["canonical"][name] = result
    try:
        out["metadata"]["children_max_rss_kb_monotonic"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    except Exception:
        pass
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
