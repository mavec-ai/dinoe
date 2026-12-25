#!/usr/bin/env python3
"""Measure M4a2 offline pinned templates and host-attached PTY sessions.

Requires a clean git tree, release `target/release/dinoe` (0.19.0), the pinned
`python:3.11-alpine3.22` arm64 Docker image, and the built WASM release engine.
Builds a host-side template from the pinned image's rootfs, verifies the
content-addressed cache digests, runs Python offline from the cache, drives a
50-line scripted PTY session, and verifies CLI shell detach/attach. Writes raw
evidence to `bench/results/raw/m4a2_templates.json`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
RAW = BENCH / "results" / "raw" / "m4a2_templates.json"
HARNESS_PATH = BENCH / "m4a2_harness.py"
SCRIPT_PATH = BENCH / "run_m4a2_templates.py"
DINOE = ROOT / "target" / "release" / "dinoe"
WASM = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "dinoe_wasm.wasm"
PYTOOL = ROOT / "guest" / "fixtures" / "ptytool.elf"
DOCKER_IMAGE = "python:3.11-alpine3.22"
REPO_DIGEST = "python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489"
PYTHON_SOURCE = 'import sys; print("py-ok", sys.version_info[:2])'
PYTHON_STDOUT = "py-ok (3, 11)\n"
PTY_LINES = 50
TEMPLATE_RUNS = 5

sys.path.insert(0, str(BENCH))
import m4a2_harness as h  # noqa: E402
import run_m4a1_dx as m4a1_dx  # noqa: E402
import run_agent_workloads as ab  # noqa: E402


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_state() -> tuple[str, bool]:
    head = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    dirty = bool(
        subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    )
    return head, dirty


def run_cmd(args: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(args, capture_output=True, check=False, timeout=timeout)


def build_rootfs(target: Path) -> Path:
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    name = f"dinoe-m4a2-template-{os.getpid()}"
    info = run_cmd(
        [
            "docker",
            "image",
            "inspect",
            DOCKER_IMAGE,
            "--format",
            "{{json .RepoDigests}} {{.Architecture}}",
        ],
        timeout=30,
    )
    require(info.returncode == 0, f"docker image inspect failed: {info.stderr[:300]!r}")
    require(REPO_DIGEST.encode() in info.stdout, f"pinned image digest mismatch: {info.stdout!r}")
    require(b"arm64" in info.stdout, f"pinned image is not arm64: {info.stdout!r}")
    try:
        created = run_cmd(
            ["docker", "create", "--platform", "linux/arm64", "--name", name, DOCKER_IMAGE],
            timeout=60,
        )
        require(created.returncode == 0, f"docker create failed: {created.stderr[:300]!r}")
        archive = target.with_suffix(".tar")
        with archive.open("wb") as handle:
            exported = subprocess.run(
                ["docker", "export", name],
                stdout=handle,
                stderr=subprocess.PIPE,
                check=False,
                timeout=180,
            )
        require(exported.returncode == 0, f"docker export failed: {exported.stderr[:300]!r}")
        extracted = run_cmd(["tar", "-xf", str(archive), "-C", str(target)], timeout=180)
        require(extracted.returncode == 0, f"tar extract failed: {extracted.stderr[:300]!r}")
        archive.unlink()
    finally:
        run_cmd(["docker", "rm", "-f", name], timeout=30)
    return target


def timed_json(args: list[str]) -> tuple[dict, float]:
    start = time.perf_counter_ns()
    proc = run_cmd(args)
    elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
    require(proc.returncode == 0, f"command failed ({proc.returncode}): {proc.stderr[:400]!r}")
    require(proc.stderr == b"", f"command wrote stderr: {proc.stderr[:400]!r}")
    return json.loads(proc.stdout.decode("utf-8")), elapsed_ms


def verify_cache(store: Path, info: dict) -> tuple[int, bool]:
    manifest = info["manifestDigest"]
    rootfs = info["rootfsDigest"]
    require(manifest.startswith("sha256:") and rootfs.startswith("sha256:"), "bad cache digests")
    manifest_path = store / "images" / "manifests" / "sha256" / (manifest[7:] + ".json")
    blob_path = store / "images" / "blobs" / "sha256" / rootfs[7:]
    require(manifest_path.is_file() and blob_path.is_file(), "cache content files missing")
    manifest_ok = sha256_file(manifest_path) == manifest[7:]
    blob_ok = sha256_file(blob_path) == rootfs[7:]
    require(manifest_ok, "manifest file digest mismatch")
    require(blob_ok, "blob file digest mismatch")
    return blob_path.stat().st_size, manifest_ok and blob_ok


def inspect_wasm(path: Path) -> dict:
    script = ROOT / "scripts" / "check-wasm-abi.py"
    spec = importlib.util.spec_from_file_location("check_wasm_abi", script)
    require(spec is not None and spec.loader is not None, "cannot load check-wasm-abi.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    info = module.inspect(path)
    require(
        info.get("abi") == 10
        and info.get("imports") == 0
        and info.get("exports") == 78
        and info.get("functions") == 75,
        f"unexpected WASM ABI surface: {info!r}",
    )
    return info


def decode_dinoe_json(proc: subprocess.CompletedProcess[bytes], what: str) -> dict:
    require(proc.returncode == 0, f"{what} failed ({proc.returncode}): {proc.stderr[:300]!r}")
    require(proc.stderr == b"", f"{what} wrote stderr: {proc.stderr[:300]!r}")
    return m4a1_dx.h.decode_run_json(proc.stdout)


def main() -> int:
    require(DINOE.is_file(), f"missing release binary {DINOE}")
    require(WASM.is_file(), f"missing release WASM {WASM}")
    require(PYTOOL.is_file(), f"missing PTY fixture {PYTOOL}")
    head, dirty = git_state()
    require(not dirty, "working tree must be clean for benchmark evidence")
    version = subprocess.run([str(DINOE), "--version"], capture_output=True, text=True, check=True).stdout.strip()
    require(version == "dinoe 0.19.0", f"version mismatch: {version!r}")

    phase2 = ROOT / "target" / "phase2"
    phase2.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="m4a2-raw-", dir=phase2))
    try:
        rootfs = build_rootfs(work / "py-rootfs")
        tree = ab.tree_digest(rootfs)
        store = work / "store"
        store_str = str(store)
        pull, pull_ms = timed_json(
            [
                str(DINOE),
                "--store",
                store_str,
                "pull",
                "py:3.11",
                "--rootfs",
                str(rootfs),
                "--json",
            ]
        )
        require(pull.get("reference") == "docker.io/library/py:3.11", f"pull reference: {pull!r}")
        blob_bytes, cache_digests_verified = verify_cache(store, pull)
        wasm_info = inspect_wasm(WASM)

        doctor = json.loads(
            run_cmd([str(DINOE), "--store", store_str, "doctor", "--json"]).stdout.decode("utf-8")
        )
        require(doctor.get("ok") is True, f"doctor not ok: {doctor!r}")
        doctor_summary = {
            "ok": doctor["ok"],
            "version": doctor["version"],
            "wasmAbi": doctor["wasmAbi"],
            "snapshotVersion": doctor["snapshotVersion"],
            "syscalls": doctor["syscalls"],
            "ptySupported": doctor["pty"]["supported"],
            "imagesCount": doctor["images"]["count"],
            "sessions": doctor["store"]["sessions"],
            "limits": {"maxPtys": doctor["limits"]["maxPtys"]},
        }

        template_cmd = [
            str(DINOE),
            "--store",
            store_str,
            "run",
            "--json",
            "py:3.11",
            "--",
            "python3",
            "-S",
            "-c",
            PYTHON_SOURCE,
        ]
        durations = []
        steps = 0
        for _ in range(TEMPLATE_RUNS):
            start = time.perf_counter_ns()
            proc = run_cmd(template_cmd)
            elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
            decoded = decode_dinoe_json(proc, "template python run")
            require(decoded["status"] == "exited", f"python status {decoded['status']!r}")
            require(decoded["exitCode"] == 0, "python exit code")
            require(decoded["stdout"] == PYTHON_STDOUT, f"python stdout {decoded['stdout']!r}")
            require(decoded["stderr"] == "", "python stderr")
            require(decoded["unsupportedSyscalls"] == [], f"python unsupported {decoded['unsupportedSyscalls']!r}")
            durations.append(elapsed_ms)
            steps = decoded["steps"]
        python_run = {
            "command": "dinoe --store <store> run --json py:3.11 -- python3 -S -c '<python-stdlib-probe>'",
            "guestPath": "/usr/local/bin/python3",
            "networkFlags": [],
            "durationsMs": durations,
            "summary": h.summarize_durations(durations),
            "status": "exited",
            "exitCode": 0,
            "steps": steps,
            "stdout": PYTHON_STDOUT,
            "stderr": "",
            "unsupportedSyscalls": [],
        }

        pty_input = "".join(f"x{i}\n" for i in range(PTY_LINES)) + "exit\n"
        pty_cmd = [
            str(DINOE),
            "run",
            "--tty",
            "--stdin",
            pty_input,
            "--rows",
            "24",
            "--cols",
            "80",
            str(PYTOOL),
            "--",
            "host",
        ]
        pty_durations = []
        output_bytes = 0
        missing_lines: list[int] = []
        pty_exit = None
        for _ in range(3):
            start = time.perf_counter_ns()
            proc = run_cmd(pty_cmd)
            elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
            pty_exit = proc.returncode
            require(proc.returncode == 0, f"pty run failed: {proc.stderr[:300]!r}")
            require(proc.stderr == b"", f"pty stderr: {proc.stderr[:300]!r}")
            text = proc.stdout.decode("utf-8")
            require(text.startswith("ready tty=1 rows=24 cols=80\r\n> "), "pty prompt mismatch")
            missing = [i for i in range(PTY_LINES) if f"line:x{i}\r\n" not in text]
            missing_lines = missing
            require(not missing, f"missing pty lines: {missing[:5]}")
            pty_durations.append(elapsed_ms)
            output_bytes = len(proc.stdout)
        # All three runs above require returncode == 0; record the measured
        # process exit code only (CLI scripted --tty has no JSON run report,
        # so no guest step count or unsupported-syscall list is fabricated).
        require(pty_exit == 0, f"unexpected pty exit code {pty_exit!r}")
        pty_run = {
            "command": f"dinoe run --tty --stdin '<{PTY_LINES} lines + exit>' --rows 24 --cols 80 guest/fixtures/ptytool.elf -- host",
            "lines": PTY_LINES,
            "missingLines": missing_lines,
            "outputBytes": output_bytes,
            "durationsMs": pty_durations,
            "summary": h.summarize_durations(pty_durations),
            "exitCode": pty_exit,
            "stderr": "",
        }

        # Durable CLI shell detach/resume smoke.
        shell_root = work / "shell-root"
        (shell_root / "bin").mkdir(parents=True)
        shutil.copyfile(PYTOOL, shell_root / "bin" / "sh")
        os.chmod(shell_root / "bin" / "sh", 0o755)
        shell_store = work / "shell-store"
        created = run_cmd(
            [str(DINOE), "--store", str(shell_store), "create", "box", "--rootfs", str(shell_root)]
        )
        require(created.returncode == 0, f"shell create failed: {created.stderr[:300]!r}")
        detached = subprocess.run(
            [str(DINOE), "--store", str(shell_store), "shell", "box"],
            input=b"hello\n\x1d",
            capture_output=True,
            check=False,
            timeout=60,
        )
        require(detached.returncode == 0, f"shell detach failed: {detached.stderr[:300]!r}")
        require(b"line:hello\r\n" in detached.stdout, "shell detach missing guest line")
        require(b"detached" in detached.stderr, "shell detach missing stderr marker")
        session_file = shell_store / "sandboxes" / "box" / "session.dinoesnap"
        session_present = session_file.is_file()
        require(session_present, "shell session snapshot missing")
        session_bytes = session_file.stat().st_size
        resumed = subprocess.run(
            [str(DINOE), "--store", str(shell_store), "shell", "box"],
            input=b"again\nexit\n",
            capture_output=True,
            check=False,
            timeout=60,
        )
        require(resumed.returncode == 0, f"shell resume failed: {resumed.stderr[:300]!r}")
        resumed_line_observed = b"line:again\r\n" in resumed.stdout
        require(resumed_line_observed, "resumed shell missing guest line")
        session_removed = not session_file.exists()
        require(session_removed, "session snapshot was not removed on exit")
        shell_session = {
            "detached": session_present and b"detached" in detached.stderr,
            "sessionBytes": session_bytes,
            "resumedExit": resumed.returncode,
            "resumedLineObserved": resumed_line_observed,
            "sessionRemoved": session_removed,
        }

        payload = {
            "metadata": {
                "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "host": {
                    "platform": platform.platform(),
                    "machine": platform.machine(),
                    "cpu_brand": ab.optional(["sysctl", "-n", "machdep.cpu.brand_string"]) or "unknown",
                },
                "git_head": head,
                "git_dirty": False,
                "dinoe": {
                    "version": version,
                    "sha256": sha256_file(DINOE),
                    "bytes": DINOE.stat().st_size,
                },
                "wasm": {
                    "sha256": sha256_file(WASM),
                    "bytes": WASM.stat().st_size,
                    "abi": wasm_info["abi"],
                    "imports": wasm_info["imports"],
                    "exports": wasm_info["exports"],
                    "functions": wasm_info["functions"],
                },
                "template": {
                    "source": DOCKER_IMAGE,
                    "repo_digest": REPO_DIGEST,
                    "tree_sha256": tree["sha256"],
                    "entries": tree["entries"],
                    "file_bytes": tree["file_bytes"],
                },
                "pty_fixture": {
                    "path": "guest/fixtures/ptytool.elf",
                    "sha256": sha256_file(PYTOOL),
                    "bytes": PYTOOL.stat().st_size,
                },
                "script": {
                    "path": "bench/run_m4a2_templates.py",
                    "sha256": sha256_file(SCRIPT_PATH),
                    "bytes": SCRIPT_PATH.stat().st_size,
                },
                "harness": {
                    "path": "bench/m4a2_harness.py",
                    "sha256": sha256_file(HARNESS_PATH),
                    "bytes": HARNESS_PATH.stat().st_size,
                },
            },
            "template": {
                "pull": {
                    "reference": pull["reference"],
                    "manifestDigest": pull["manifestDigest"],
                    "rootfsDigest": pull["rootfsDigest"],
                    "blobBytes": blob_bytes,
                    "durationMs": pull_ms,
                    "cacheVerified": cache_digests_verified,
                },
                "doctor": doctor_summary,
                "pythonRun": python_run,
            },
            "pty": {
                "scripted": pty_run,
                "shellSession": shell_session,
            },
            "checks": {
                "offlineTemplate": python_run["status"] == "exited"
                and python_run["exitCode"] == 0
                and python_run["stdout"] == PYTHON_STDOUT
                and not python_run["unsupportedSyscalls"],
                "cacheDigestsVerified": cache_digests_verified,
                "ptyLinesComplete": not missing_lines
                and output_bytes > 0
                and pty_run["exitCode"] == 0,
                "shellDetachResume": shell_session["detached"]
                and shell_session["resumedExit"] == 0
                and shell_session["resumedLineObserved"]
                and shell_session["sessionRemoved"],
                "noUnsupportedSyscalls": python_run["unsupportedSyscalls"] == [],
                "noHostPaths": False,
            },
        }
        serialized = json.dumps(payload)
        leaked_fragments = h.find_host_path_fragments(serialized)
        runtime_paths = {
            str(work),
            str(rootfs),
            str(store),
            str(shell_root),
            str(shell_store),
            tempfile.gettempdir(),
        }
        leaked_runtime = sorted(path for path in runtime_paths if path and path in serialized)
        no_host_paths = not leaked_fragments and not leaked_runtime
        require(
            no_host_paths,
            f"raw payload leaks host paths: fragments={leaked_fragments} runtime={leaked_runtime}",
        )
        payload["checks"]["noHostPaths"] = no_host_paths
        h.validate_payload(payload)
        RAW.parent.mkdir(parents=True, exist_ok=True)
        RAW.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(f"wrote {RAW.relative_to(ROOT)}")
        print(
            "pull_ms={:.3} python_median_ms={:.3} pty_median_ms={:.3} session_bytes={}".format(
                pull_ms,
                python_run["summary"]["medianMs"],
                pty_run["summary"]["medianMs"],
                session_bytes,
            )
        )
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as err:  # noqa: BLE001 - benchmark CLI error boundary
        print(f"m4a2 benchmark failed: {err}", file=sys.stderr)
        raise SystemExit(1)
