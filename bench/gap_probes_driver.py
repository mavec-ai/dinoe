#!/usr/bin/env python3
"""In-container driver for Dinoe's comparative gap-probe battery.

Runs inside an arm64 Linux container for the Linux, gVisor and nixvm engines.
It stages the exact host Alpine rootfs, executes each committed probe script
with a fixed timeout, and emits one JSON object on stdout (diagnostics on
stderr).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gap_harness import (  # noqa: E402
    PROBES,
    PROBE_TIMEOUT_SECONDS,
    SCRIPT_FILES,
    normalize_result,
    status_for_exit,
)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=["linux", "gvisor", "nixvm"])
    parser.add_argument("--rootfs-source", default="/src-root")
    parser.add_argument("--workdir", default="/agent-work")
    parser.add_argument("--nixvm", default="/nixvm/bin/nixvm")
    parser.add_argument("--runsc", default="/usr/local/bin/runsc")
    parser.add_argument("--timeout-seconds", type=float, default=PROBE_TIMEOUT_SECONDS)
    return parser.parse_args(argv)


def copy_rootfs(source: Path, target: Path) -> None:
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target, symlinks=True)


def ensure_standard_devices(root: Path) -> None:
    """Provide /dev/null-style nodes missing from a raw exported rootfs."""
    dev = root / "dev"
    dev.mkdir(exist_ok=True)
    for name, major, minor in (
        ("null", 1, 3),
        ("zero", 1, 5),
        ("tty", 5, 0),
    ):
        path = dev / name
        if path.exists() or path.is_symlink():
            continue
        try:
            os.mknod(path, stat.S_IFCHR | 0o666, os.makedev(major, minor))
        except OSError:
            pass


def stage_workdir(root: Path, workdir: Path) -> None:
    out = root / "work"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for item in sorted(workdir.iterdir()):
        if item.is_file():
            shutil.copy2(item, out / item.name)


def timeout_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value


def run_probe(command: list[str], cwd: Path, timeout: float) -> dict:
    env = os.environ.copy()
    env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    display = " ".join(command)
    start = time.perf_counter_ns()
    try:
        proc = subprocess.Popen(
            command,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=env,
            start_new_session=True,
        )
    except OSError as exc:
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        return normalize_result(
            status="error",
            exit_code=None,
            stdout="",
            stderr=f"spawn failed: {exc}",
            duration_ms=elapsed_ms,
            command=display,
        )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        return normalize_result(
            status=status_for_exit(proc.returncode),
            exit_code=proc.returncode,
            stdout=timeout_text(stdout),
            stderr=timeout_text(stderr),
            duration_ms=elapsed_ms,
            command=display,
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            stdout, stderr = "", ""
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        return normalize_result(
            status="timeout",
            exit_code=None,
            stdout=timeout_text(stdout),
            stderr=timeout_text(stderr),
            duration_ms=elapsed_ms,
            command=display,
        )
    except (OSError, ValueError) as exc:
        try:
            proc.kill()
            proc.communicate(timeout=2)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        return normalize_result(
            status="error",
            exit_code=None,
            stdout="",
            stderr=f"probe execution failed: {exc}",
            duration_ms=elapsed_ms,
            command=display,
        )


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    source = Path(args.rootfs_source)
    workdir = Path(args.workdir)
    root = Path("/tmp/dinoe-gap-rootfs")
    if args.engine == "gvisor":
        root = Path("/opt/dinoe-gap-rootfs")
    copy_rootfs(source, root)
    if args.engine != "nixvm":
        stage_workdir(root, workdir)
        ensure_standard_devices(root)
    engine_version = None
    if args.engine == "gvisor":
        version = subprocess.run(
            [args.runsc, "--version"], capture_output=True, text=True, timeout=30
        )
        engine_version = version.stdout.strip()
    elif args.engine == "nixvm":
        version = subprocess.run(
            [args.nixvm, "version"], capture_output=True, text=True, timeout=30
        )
        engine_version = version.stdout.strip()

    cases: dict[str, dict] = {}
    for probe in PROBES:
        script = f"/work/{SCRIPT_FILES[probe]}"
        if args.engine == "linux":
            command = ["chroot", str(root), "/bin/sh", script]
            cwd = Path("/")
        elif args.engine == "gvisor":
            command = [
                args.runsc,
                "-ignore-cgroups",
                "do",
                "--quiet",
                "--",
                "chroot",
                str(root),
                "/bin/sh",
                script,
            ]
            cwd = Path("/")
        else:
            command = [args.nixvm, "run", "--root", str(root), "--", "/bin/sh", script]
            cwd = workdir
        cases[probe] = run_probe(command, cwd, args.timeout_seconds)

    metadata = {
        "guest_alpine_release": (source / "etc" / "alpine-release").read_text().strip()
        if (source / "etc" / "alpine-release").exists()
        else None,
        "driver_uname": platform.uname()._asdict(),
        "driver_python": sys.version,
        "engine_version": engine_version,
        "devices": "standard /dev null,zero,tty staged for chroot fairness"
        if args.engine in ("linux", "gvisor")
        else "guest synthetic devfs",
        "harness": "bench/gap_probes_driver.py",
    }
    print(json.dumps({"engine": args.engine, "metadata": metadata, "cases": cases}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
