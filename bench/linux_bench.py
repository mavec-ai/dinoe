#!/usr/bin/env python3
"""Run Dinoe Phase 0 benchmark ELFs on a Linux arm64 host/container."""
import json
import statistics
import subprocess
import sys
import time

def run_case(path, args, warmup, iters):
    rows = []
    for i in range(warmup + iters):
        t0 = time.perf_counter_ns()
        p = subprocess.run([path, *args], capture_output=True, check=False)
        dt = time.perf_counter_ns() - t0
        if p.returncode != 0:
            raise RuntimeError(f"{path} {args} rc={p.returncode} stderr={p.stderr!r}")
        if i >= warmup:
            rows.append({"ns": dt, "stdout": p.stdout.decode().strip()})
    return rows

if __name__ == "__main__":
    spec = json.loads(sys.argv[1])
    out = []
    for case in spec:
        rows = run_case(case["path"], case["args"], case.get("warmup", 2), case["iters"])
        vals = [r["ns"] for r in rows]
        out.append({
            "name": case["name"],
            "raw_ns": vals,
            "median_ns": statistics.median(vals),
            "p95_ns": sorted(vals)[max(0, int(len(vals) * 0.95) - 1)],
            "stdout": rows[-1]["stdout"],
        })
    print(json.dumps(out, indent=2))
