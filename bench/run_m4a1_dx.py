#!/usr/bin/env python3
"""Measure Dinoe M4a1 time-to-first-task and cached-image startup latency.

Prerequisites: release `target/release/dinoe` (0.18.0), pinned Alpine 3.22.8
rootfs at `target/phase1/alpine-rootfs` matching the recorded tree digest.
The runner imports the pinned rootfs into a temporary store with
`dinoe pull alpine:3.22.8 --rootfs ... --json`, verifies cache content digests
and `dinoe doctor --json`, then times 10 sequential invocations each of:

- noop host fixture: `dinoe run guest/fixtures/hello.elf`
- cached image: `dinoe run alpine:3.22.8 -- sh -c 'echo ok'` (no --rootfs)
- manual rootfs: `dinoe run --rootfs <rootfs> <rootfs>/bin/busybox -- sh -c 'echo ok'`

Writes validated raw JSON to `bench/results/raw/m4a1_dx.json`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
RAW = BENCH / "results" / "raw" / "m4a1_dx.json"
HARNESS_PATH = BENCH / "m4a1_dx_harness.py"
SCRIPT_PATH = BENCH / "run_m4a1_dx.py"
EXPECTED_VERSION = "dinoe 0.18.0"
RUNS = 10

sys.path.insert(0, str(BENCH))

import m4a1_dx_harness as h  # noqa: E402
import run_agent_workloads as ab  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def timed_command(args: list[str], display: str) -> dict:
    start = time.perf_counter_ns()
    proc = subprocess.run(args, capture_output=True, check=False, timeout=120)
    elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
    return {
        "duration_ms": elapsed_ms,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "command": display,
    }


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def decode_stdout(proc: dict, expected: str, what: str) -> None:
    require(proc["returncode"] == 0, f"{what} exited {proc['returncode']}: {proc['stderr'][:500]!r}")
    require(proc["stderr"] == b"", f"{what} wrote stderr: {proc['stderr'][:500]!r}")
    try:
        stdout = proc["stdout"].decode("utf-8")
    except UnicodeDecodeError as err:
        raise RuntimeError(f"{what} stdout is not UTF-8: {err}") from err
    require(stdout == expected, f"{what} stdout mismatch: {stdout!r} != {expected!r}")


def git_head() -> tuple[str, bool]:
    head = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return head, bool(status.strip())


def collect_metadata() -> dict:
    rootfs_info = {
        "source": str(ab.ROOTFS.relative_to(ROOT)),
        "alpine_release": (ab.ROOTFS / "etc" / "alpine-release").read_text().strip(),
        **ab.tree_digest(ab.ROOTFS),
    }
    for field, expected in ab.EXPECTED_ROOTFS.items():
        require(
            rootfs_info[field] == expected,
            f"rootfs {field} mismatch: {rootfs_info[field]} != {expected}",
        )
    head, dirty = git_head()
    version_proc = subprocess.run(
        [str(ab.DINOE), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    version = version_proc.stdout.strip()
    require(version == EXPECTED_VERSION, f"version mismatch: {version!r} != {EXPECTED_VERSION!r}")
    return {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_brand": ab.optional(["sysctl", "-n", "machdep.cpu.brand_string"]) or "unknown",
        },
        "git_head": head,
        "git_dirty": dirty,
        "dinoe": {
            "version": version,
            "sha256": sha256_file(ab.DINOE),
            "bytes": ab.DINOE.stat().st_size,
        },
        "rootfs": rootfs_info,
        "script": {
            "path": str(SCRIPT_PATH.relative_to(ROOT)),
            "sha256": sha256_file(SCRIPT_PATH),
        },
        "harness": {
            "path": str(HARNESS_PATH.relative_to(ROOT)),
            "sha256": sha256_file(HARNESS_PATH),
        },
        "expected": {
            "hello": "hello from dinoe\n",
            "cached": "alpine:3.22.8 sh -c 'echo ok'",
            "cached_stdout": "ok\n",
        },
    }


def time_repeated(args: list[str], display: str, expected: str, what: str) -> dict:
    durations: list[float] = []
    for index in range(RUNS):
        proc = timed_command(args, display)
        decode_stdout(proc, expected, f"{what} run {index + 1}")
        durations.append(proc["duration_ms"])
    return {
        "command": display,
        "durationsMs": durations,
        "summary": h.summarize_durations(durations),
        "status": "exited",
        "exitCode": 0,
        "stdout": expected,
        "stderr": "",
    }


def main() -> int:
    require(ab.DINOE.is_file(), f"missing release binary {ab.DINOE}")
    require(ab.ROOTFS.is_dir(), f"missing pinned rootfs {ab.ROOTFS}")
    require((ab.ROOTFS / "bin" / "busybox").is_file(), "rootfs has no bin/busybox")
    sh_path = ab.ROOTFS / "bin" / "sh"
    require(sh_path.exists() or sh_path.is_symlink(), "rootfs has no bin/sh")
    ab.RAW.mkdir(parents=True, exist_ok=True)
    phase2 = ROOT / "target" / "phase2"
    phase2.mkdir(parents=True, exist_ok=True)
    store = Path(tempfile.mkdtemp(prefix="m4a1-dx-", dir=phase2))
    dinoe = str(ab.DINOE)
    rootfs = str(ab.ROOTFS)
    store_str = str(store)
    display_store = "<store>"
    try:
        metadata = collect_metadata()

        pull_display = (
            f"target/release/dinoe --store {display_store} pull alpine:3.22.8 "
            "--rootfs target/phase1/alpine-rootfs --json"
        )
        pull = timed_command(
            [
                dinoe,
                "--store",
                store_str,
                "pull",
                "alpine:3.22.8",
                "--rootfs",
                rootfs,
                "--json",
            ],
            pull_display,
        )
        require(
            pull["returncode"] == 0,
            f"pull failed ({pull['returncode']}): {pull['stderr'][:1000]!r}",
        )
        require(pull["stderr"] == b"", f"pull wrote stderr: {pull['stderr'][:500]!r}")
        info = json.loads(pull["stdout"].decode("utf-8"))
        require(
            info.get("reference") == "docker.io/library/alpine:3.22.8",
            f"unexpected cached reference: {info.get('reference')!r}",
        )
        require(info.get("architecture") == "linux/arm64", "unexpected architecture")
        require(
            info.get("provenance") == {"source": "rootfs"},
            f"unexpected provenance: {info.get('provenance')!r}",
        )
        manifest_digest = info["manifestDigest"]
        rootfs_digest = info["rootfsDigest"]
        require(
            manifest_digest.startswith("sha256:") and len(manifest_digest) == 71,
            "invalid manifest digest",
        )
        require(
            rootfs_digest.startswith("sha256:") and len(rootfs_digest) == 71,
            "invalid rootfs digest",
        )
        manifest_path = (
            store
            / "images/manifests/sha256"
            / f"{manifest_digest.removeprefix('sha256:')}.json"
        )
        blob_path = store / "images/blobs/sha256" / rootfs_digest.removeprefix("sha256:")
        require(manifest_path.is_file(), "missing cached manifest")
        require(blob_path.is_file(), "missing cached rootfs blob")
        require(
            sha256_file(manifest_path) == manifest_digest.removeprefix("sha256:"),
            "manifest digest verification failed",
        )
        require(
            sha256_file(blob_path) == rootfs_digest.removeprefix("sha256:"),
            "rootfs blob digest verification failed",
        )
        blob_bytes = blob_path.stat().st_size
        require(blob_bytes > 0, "empty cached rootfs blob")

        doctor_proc = subprocess.run(
            [dinoe, "--store", store_str, "doctor", "--json"],
            capture_output=True,
            check=False,
            timeout=120,
        )
        require(
            doctor_proc.returncode == 0,
            f"doctor failed ({doctor_proc.returncode}): {doctor_proc.stderr[:1000]!r}",
        )
        require(doctor_proc.stderr == b"", f"doctor wrote stderr: {doctor_proc.stderr[:500]!r}")
        doctor_json = json.loads(doctor_proc.stdout.decode("utf-8"))
        require(doctor_json.get("ok") is True, "doctor not ok")
        require(doctor_json.get("wasmAbi") == 9, "doctor wasmAbi != 9")
        require(doctor_json.get("snapshotVersion") == 15, "doctor snapshotVersion != 15")
        require(doctor_json.get("syscalls") == 131, "doctor syscalls != 131")
        require(doctor_json["images"]["count"] == 1, "doctor images count != 1")
        require(doctor_json["images"]["hasShell"] is True, "doctor hasShell != true")
        require(doctor_json["issues"] == [], f"doctor issues: {doctor_json['issues']!r}")
        doctor = {
            "ok": True,
            "wasmAbi": doctor_json["wasmAbi"],
            "snapshotVersion": doctor_json["snapshotVersion"],
            "syscalls": doctor_json["syscalls"],
            "imagesCount": doctor_json["images"]["count"],
            "hasShell": doctor_json["images"]["hasShell"],
            "issues": len(doctor_json["issues"]),
        }

        hello_display = "target/release/dinoe run guest/fixtures/hello.elf"
        hello_args = [dinoe, "run", "guest/fixtures/hello.elf"]
        hello = time_repeated(hello_args, hello_display, "hello from dinoe\n", "hello")

        cached_display = (
            f"target/release/dinoe --store {display_store} run alpine:3.22.8 "
            "-- sh -c 'echo ok'"
        )
        cached_args = [
            dinoe,
            "--store",
            store_str,
            "run",
            "alpine:3.22.8",
            "--",
            "sh",
            "-c",
            "echo ok",
        ]
        first_cached = timed_command(cached_args, cached_display)
        decode_stdout(first_cached, "ok\n", "cached first run")
        cached = time_repeated(cached_args, cached_display, "ok\n", "cached")

        rootfs_display = (
            "target/release/dinoe --store <store> run --rootfs "
            "target/phase1/alpine-rootfs target/phase1/alpine-rootfs/bin/busybox "
            "-- sh -c 'echo ok'"
        )
        rootfs_args = [
            dinoe,
            "--store",
            store_str,
            "run",
            "--rootfs",
            rootfs,
            str(ab.ROOTFS / "bin" / "busybox"),
            "--",
            "sh",
            "-c",
            "echo ok",
        ]
        rootfs_run = time_repeated(
            rootfs_args,
            rootfs_display,
            "ok\n",
            "manual rootfs",
        )

        json_display = (
            f"target/release/dinoe --store {display_store} run --json "
            "alpine:3.22.8 -- sh -c 'echo ok'"
        )
        json_proc = subprocess.run(
            [
                dinoe,
                "--store",
                store_str,
                "run",
                "--json",
                "alpine:3.22.8",
                "--",
                "sh",
                "-c",
                "echo ok",
            ],
            capture_output=True,
            check=False,
            timeout=120,
        )
        require(
            json_proc.returncode == 0,
            f"json cached run failed ({json_proc.returncode}): {json_proc.stderr[:500]!r}",
        )
        require(json_proc.stderr == b"", "json cached run wrote stderr")
        decoded = h.decode_run_json(json_proc.stdout)
        require(decoded["status"] == "exited", "json run status mismatch")
        require(decoded["exitCode"] == 0, "json run exitCode mismatch")
        require(decoded["unsupportedSyscalls"] == [], "json run unsupported syscalls")
        require(decoded["stdout"] == "ok\n", "json run stdout mismatch")
        require(decoded["stderr"] == "", "json run stderr mismatch")
        json_run = {
            "command": json_display,
            "status": decoded["status"],
            "exitCode": decoded["exitCode"],
            "unsupportedSyscalls": decoded["unsupportedSyscalls"],
            "stdout": decoded["stdout"],
            "stderr": decoded["stderr"],
        }

        payload = {
            "metadata": metadata,
            "cache": {
                "reference": info["reference"],
                "manifestDigest": manifest_digest,
                "rootfsDigest": rootfs_digest,
                "architecture": info["architecture"],
                "blobBytes": blob_bytes,
                "pullMs": pull["duration_ms"],
                "firstRunMs": first_cached["duration_ms"],
            },
            "runs": {
                "hello": hello,
                "cached": cached,
                "rootfs": rootfs_run,
            },
            "doctor": doctor,
            "jsonRun": json_run,
            "checks": {
                "allMatch": True,
                "exactStdout": True,
                "noUnsupportedSyscalls": True,
                "cacheDigestsVerified": True,
            },
        }
        serialized = json.dumps(payload, indent=2, sort_keys=False) + "\n"
        h.validate_payload(payload)
        RAW.write_text(serialized, encoding="utf-8")
        print(f"wrote {RAW.relative_to(ROOT)}")
        print(
            "pull_ms={:.3} cached_first_ms={:.3} "
            "hello_median_ms={:.3} cached_median_ms={:.3} rootfs_median_ms={:.3}".format(
                payload["cache"]["pullMs"],
                payload["cache"]["firstRunMs"],
                hello["summary"]["medianMs"],
                cached["summary"]["medianMs"],
                rootfs_run["summary"]["medianMs"],
            )
        )
        return 0
    finally:
        shutil.rmtree(store, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:  # noqa: BLE001 - CLI boundary
        print(f"m4a1 dx benchmark failed: {err}", file=sys.stderr)
        sys.exit(1)
