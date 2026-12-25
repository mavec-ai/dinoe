#!/usr/bin/env python3
"""Orchestrate the reproducible Phase 0 comparator benchmark runs.

Pinned inputs (fetched under target/phase0/engines by the documented commands):
- gVisor release-20261224.0 (linux arm64): target/phase0/engines/gvisor
- nixvm v0.0.18 (linux aarch64): target/phase0/engines/nixvm
- unkernel 0.3.0-261211-8c60aa6 (npm package): target/phase0/engines/unkernel-pkg
- microsandbox v0.8.7 (macOS arm64): target/phase0/engines/microsandbox/msb

Usage: python3 bench/run_comparators.py [linux] [gvisor] [nixvm] [unkernel] [microsandbox]
With no arguments, runs all comparators that are available locally.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
FIXTURES = BENCH / "fixtures"
RAW = BENCH / "results" / "raw"
ENGINES = ROOT / "target" / "phase0" / "engines"


def run(cmd: list[str], *, timeout: int = 900) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(cmd), file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd}\nstdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-4000:]}")
    return proc


def image_info(image: str) -> dict:
    proc = run(["docker", "image", "inspect", image, "--format", "{{.Id}}|{{index .RepoDigests 0}}"])
    image_id, _, digest = proc.stdout.strip().partition("|")
    return {"image": image, "id": image_id, "digest": digest or None}


def run_linux() -> None:
    image = "python:3.11-alpine3.22"
    raw = run([
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-v", f"{FIXTURES}:/bench/fixtures:ro",
        "-v", f"{BENCH / 'run_linux.py'}:/bench/run_linux.py:ro",
        "-e", "BENCH_ENGINE=linux",
        image, "python3", "/bench/run_linux.py",
    ], timeout=300).stdout
    data = json.loads(raw)
    data["metadata"]["container_image"] = image_info(image)
    (RAW / "linux.json").write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {RAW / 'linux.json'}")


def run_gvisor() -> None:
    image = "python:3.11-slim-bookworm"
    gvisor_dir = ENGINES / "gvisor"
    if not (gvisor_dir / "runsc").exists():
        raise RuntimeError(f"missing gVisor release at {gvisor_dir}")
    # gVisor runsc needs Linux; Docker Desktop Linux VM runs it with --privileged
    # and -ignore-cgroups (cgroups are delegated inside the outer container).
    wrapper = (
        "cp /gvisor/runsc /usr/local/bin/runsc && "
        "mkdir -p /usr/local/bin/gvisor-bin && "
        "cp /gvisor/gvisor-bin/* /usr/local/bin/gvisor-bin/ && "
        "BENCH_ENGINE=gvisor python3 /bench/run_linux.py"
    )
    raw = run([
        "docker", "run", "--rm", "--privileged", "--platform", "linux/arm64",
        "-v", f"{gvisor_dir}:/gvisor:ro",
        "-v", f"{FIXTURES}:/bench/fixtures:ro",
        "-v", f"{BENCH / 'run_linux.py'}:/bench/run_linux.py:ro",
        image, "sh", "-c", wrapper,
    ], timeout=600).stdout
    data = json.loads(raw)
    data["metadata"]["container_image"] = image_info(image)
    data["metadata"]["gvisor_release"] = "release-20261224.0"
    (RAW / "gvisor.json").write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {RAW / 'gvisor.json'}")


def run_nixvm() -> None:
    image = "python:3.11-alpine3.22"
    nixvm_dir = ENGINES / "nixvm"
    if not (nixvm_dir / "bin" / "run-elf").exists():
        raise RuntimeError(f"missing nixvm release at {nixvm_dir}")
    raw = run([
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-v", f"{nixvm_dir}:/nixvm:ro",
        "-v", f"{FIXTURES}:/bench/fixtures:ro",
        "-v", f"{BENCH / 'run_nixvm.py'}:/bench/run_nixvm.py:ro",
        image, "python3", "/bench/run_nixvm.py",
    ], timeout=600).stdout
    data = json.loads(raw)
    data["metadata"]["container_image"] = image_info(image)
    data["metadata"]["nixvm_release"] = "v0.0.18"
    (RAW / "nixvm.json").write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {RAW / 'nixvm.json'}")


def run_unkernel() -> None:
    image = "node:24-bookworm-slim"
    pkg = ENGINES / "unkernel-pkg"
    if not (pkg / "package.json").exists():
        raise RuntimeError(f"missing unkernel npm package at {pkg}")
    raw = run([
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-v", f"{pkg}:/work/node_modules/unkernel:ro",
        "-v", f"{BENCH / 'comparators' / 'unkernel.mjs'}:/work/probe.mjs:ro",
        "-v", f"{FIXTURES}:/fixtures:ro",
        image, "node", "/work/probe.mjs",
    ], timeout=600).stdout
    data = json.loads(raw[raw.index("{"):])
    data["metadata"]["container_image"] = image_info(image)
    data["metadata"]["unkernel_package"] = "unkernel@0.3.0-261211-8c60aa6"
    (RAW / "unkernel.json").write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {RAW / 'unkernel.json'}")


def run_microsandbox() -> None:
    script = BENCH / "run_microsandbox.py"
    proc = run([sys.executable, str(script)], timeout=900)
    print(proc.stdout.strip())


RUNNERS = {
    "linux": run_linux,
    "gvisor": run_gvisor,
    "nixvm": run_nixvm,
    "unkernel": run_unkernel,
    "microsandbox": run_microsandbox,
}


def main() -> int:
    RAW.mkdir(parents=True, exist_ok=True)
    targets = sys.argv[1:] or list(RUNNERS)
    for target in targets:
        if target not in RUNNERS:
            print(f"unknown comparator {target!r}; choose from {', '.join(RUNNERS)}", file=sys.stderr)
            return 2
        RUNNERS[target]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
