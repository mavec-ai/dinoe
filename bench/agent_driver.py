#!/usr/bin/env python3
"""In-container driver for representative agent workloads (Linux/gVisor/nixvm).

Runs inside an arm64 Linux container, stages the exact Alpine rootfs provided
by the host, then measures fresh guest invocations of the committed shell
workloads. Emits one JSON object on stdout; diagnostics go to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

EXPECTED = {
    "rootfs_true": "",
    "shell_math": "shell_math=22783857",
    "archive_manifest": (
        "archive_files=32\n"
        "archive_manifest=3aa45240079ad7f0ec6f4256f38eb1aa66ba3c64094615c25f96684967834680"
    ),
    "log_analyze": (
        "log_errors=143\n"
        "log_summary=143:71200\n"
        "log_top=7 tok22\n"
        "log_digest=d333780a7b7e3d9cabcbc6d3603487b5c2b197f8b2450c7f1690d2a127a6a557"
    ),
}
SCRIPTS = {
    "shell_math": "shell_math.sh",
    "archive_manifest": "archive_manifest.sh",
    "log_analyze": "log_analyze.sh",
}
WORKLOADS = ["rootfs_true", "shell_math", "archive_manifest", "log_analyze"]


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=["linux", "gvisor", "nixvm"])
    parser.add_argument("--rootfs-source", default="/src-root")
    parser.add_argument("--workdir", default="/agent-work")
    parser.add_argument("--nixvm", default="/nixvm/bin/nixvm")
    parser.add_argument("--runsc", default="/usr/local/bin/runsc")
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--iters", type=int, default=5)
    return parser.parse_args(argv)


def copy_rootfs(source: Path, target: Path) -> None:
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target, symlinks=True)


def stage_workdir(root: Path, workdir: Path) -> None:
    out = root / "work"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for item in sorted(workdir.iterdir()):
        if item.is_file():
            shutil.copy2(item, out / item.name)


def build_command(engine: str, root: Path, workdir: Path, args: argparse.Namespace,
                  workload: str) -> tuple[list[str], Path]:
    if workload == "rootfs_true":
        if engine == "linux":
            return ["chroot", str(root), "/bin/true"], Path("/")
        if engine == "gvisor":
            return [args.runsc, "-ignore-cgroups", "do", "--quiet", "--",
                    "chroot", str(root), "/bin/true"], Path("/")
        return [args.nixvm, "run", "--root", str(root), "--", "/bin/true"], workdir
    script = f"/work/{SCRIPTS[workload]}"
    if engine == "linux":
        return ["chroot", str(root), "/bin/sh", script], Path("/")
    if engine == "gvisor":
        return [args.runsc, "-ignore-cgroups", "do", "--quiet", "--",
                "chroot", str(root), "/bin/sh", script], Path("/")
    return [args.nixvm, "run", "--root", str(root), "--", "/bin/sh", script], workdir


def time_case(argv: list[str], *, expected: str, cwd: Path, warmup: int, iters: int) -> dict:
    samples: list[int] = []
    stdout = ""
    for index in range(warmup + iters):
        start = time.perf_counter_ns()
        proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=300)
        elapsed = time.perf_counter_ns() - start
        if proc.returncode != 0:
            raise RuntimeError(
                f"command failed ({proc.returncode}): {argv}\n"
                f"stdout={proc.stdout[-1000:]!r}\nstderr={proc.stderr[-2000:]!r}"
            )
        stdout = proc.stdout.strip()
        if stdout != expected:
            raise RuntimeError(
                f"stdout mismatch for {argv}: {stdout!r} != {expected!r}\n"
                f"stderr={proc.stderr[-1000:]!r}"
            )
        if index >= warmup:
            samples.append(elapsed)
    return {"samples_ns": samples, "stdout": stdout}


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    source = Path(args.rootfs_source)
    workdir = Path(args.workdir)
    root = Path("/tmp/dinoe-agent-rootfs")
    if args.engine == "gvisor":
        root = Path("/opt/dinoe-agent-rootfs")
    copy_rootfs(source, root)
    if args.engine != "nixvm":
        stage_workdir(root, workdir)
    metadata = {
        "guest_alpine_release": (source / "etc/alpine-release").read_text().strip()
        if (source / "etc/alpine-release").exists() else None,
        "driver_uname": platform.uname()._asdict(),
        "driver_python": sys.version,
        "rootfs_staged_at": str(root),
        "command_workdir": str(workdir) if args.engine == "nixvm" else "/",
    }
    env = os.environ.copy()
    env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["PATH"] = env["PATH"]
    engine_version = None
    if args.engine == "gvisor":
        version = subprocess.run([args.runsc, "--version"], capture_output=True, text=True, timeout=30)
        engine_version = version.stdout.strip()
    elif args.engine == "nixvm":
        version = subprocess.run([args.nixvm, "version"], capture_output=True, text=True, timeout=30)
        engine_version = version.stdout.strip()
    metadata["engine_version"] = engine_version
    cases = {}
    for workload in WORKLOADS:
        command, cwd = build_command(args.engine, root, workdir, args, workload)
        result = time_case(command, expected=EXPECTED[workload], cwd=cwd,
                           warmup=args.warmup, iters=args.iters)
        result["command"] = command
        cases[workload] = result
    print(json.dumps({"engine": args.engine, "metadata": metadata, "cases": cases}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
