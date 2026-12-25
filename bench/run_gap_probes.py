#!/usr/bin/env python3
"""Run Dinoe's comparative gap-probe battery across local engines.

Writes raw probe results to ``bench/results/raw/gap_probes.json``. The battery
is intentionally small and deterministic where possible:

- deterministic probes (shell/files/process) must match across engines;
- capability probes (tool inventory, offline package-manager behavior) record
  per-image differences verbatim;
- Dinoe-only network probes exercise the explicit literal-IP allowlist and
  hostname denial using a host loopback HTTP server.

Prerequisites mirror ``bench/run_agent_workloads.py``: release ``dinoe``,
pinned Alpine 3.22.8 rootfs, arm64 Docker context with pinned images, pinned
comparator artifacts and cached microsandbox ``alpine`` image.
"""

from __future__ import annotations

import base64
import functools
import http.server
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gap_harness as gh  # noqa: E402
import run_agent_workloads as ab  # noqa: E402

BENCH = Path(__file__).resolve().parent
PROBES_DIR = BENCH / "gap_probes"
SCRIPTS_DIR = PROBES_DIR / "scripts"
DRIVER = BENCH / "gap_probes_driver.py"
HARNESS = BENCH / "gap_harness.py"
UNKERNEL_SCRIPT = PROBES_DIR / "comparators" / "unkernel_probe.mjs"
STAGE = Path(__file__).resolve().parent.parent / "target" / "phase2" / "gap-work"
WWW = Path(__file__).resolve().parent.parent / "target" / "phase2" / "gap-www"
OUT = ab.RAW / "gap_probes.json"
PROBE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MSB_SANDBOX = "dinoe-gap-probes"
ROOT_PREFIX = str(ab.ROOT) + "/"
EXPECTED_RUNTIME_BUNDLES = {
    "gvisor_runtime": {
        "sha256": "3ada6c7c1104cf323c7d63e911056765d7254f103248cac638a92fbb2fbb297b",
        "entries": 7,
        "file_bytes": 138340878,
    },
    "unkernel_dist": {
        "sha256": "bdf8ab3d211c2396f86fc0a0ba0f37823f1bcf0024f88eb2a4716bea30a630c5",
        "entries": 19,
        "file_bytes": 18274439,
    },
}
EXPECTED_MSB_LIBKRUNFW = {
    "sha256": "ffce321daf9a1d17c4d6fe6d54104ccce45815630ae6daa81e281050d8055da7",
    "bytes": 24933536,
}


def display_command(args: list[str]) -> str:
    return gh.sanitize_command(args, ROOT_PREFIX)


def prepare_stage() -> None:
    missing = gh.validate_probe_layout(SCRIPTS_DIR)
    if missing:
        raise RuntimeError(f"missing probe scripts in {SCRIPTS_DIR}: {missing}")
    if STAGE.exists():
        shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True)
    for script in gh.SCRIPT_FILES.values():
        shutil.copyfile(SCRIPTS_DIR / script, STAGE / script)
    if WWW.exists():
        shutil.rmtree(WWW)
    WWW.mkdir(parents=True)
    (WWW / "probe.txt").write_text("gap-http-ok\n", encoding="utf-8")


def timeout_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value


def dinoe_command(
    script: str,
    *,
    net_allow: str | None = None,
    guest_env: dict[str, str] | None = None,
) -> list[str]:
    command = [
        str(ab.DINOE), "run", "--json",
        "--rootfs", str(ab.ROOTFS),
        "--max-steps", "200000000",
        "--env", f"PATH={PROBE_PATH}",
    ]
    for key, value in (guest_env or {}).items():
        command.extend(["--env", f"{key}={value}"])
    if net_allow:
        command.extend(["--net-allow", net_allow])
    command.extend([
        "--file", f"/work/{script}={STAGE / script}",
        str(ab.ROOTFS / "bin" / "busybox"), "--", "sh", f"/work/{script}",
    ])
    return command


def run_dinoe_probe(
    script: str,
    *,
    net_allow: str | None = None,
    guest_env: dict[str, str] | None = None,
) -> dict:
    command = dinoe_command(script, net_allow=net_allow, guest_env=guest_env)
    started = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, timeout=gh.PROBE_TIMEOUT_SECONDS
        )
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        parse_error = None
        stdout = proc.stdout
        stderr = proc.stderr
        steps = None
        unsupported = None
        if proc.stdout.strip():
            try:
                decoded = gh.decode_dinoe_json(proc.stdout)
                stdout = decoded["stdout"]
                stderr = decoded["stderr"]
                steps = decoded["steps"]
                unsupported = decoded["unsupported_syscalls"]
            except ValueError as exc:
                parse_error = str(exc)
                stdout = ""
                stderr = proc.stderr
                steps = None
                unsupported = None
        elif proc.returncode == 0:
            parse_error = "empty Dinoe JSON output"
            stdout = ""
        if parse_error:
            stderr = f"{proc.stderr}\nDinoe JSON decode error: {parse_error}".strip()
        status = gh.status_for_exit(proc.returncode)
        if parse_error:
            status = "error"
        return gh.normalize_result(
            status=status,
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_ms=elapsed_ms,
            steps=steps,
            unsupported_syscalls=unsupported,
            command=display_command(command),
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        return gh.normalize_result(
            status="timeout",
            exit_code=None,
            stdout=timeout_text(exc.stdout),
            stderr=timeout_text(exc.stderr),
            duration_ms=elapsed_ms,
            command=display_command(command),
        )


def run_dinoe() -> dict:
    cases = {}
    for probe in gh.PROBES:
        cases[probe] = run_dinoe_probe(gh.SCRIPT_FILES[probe])
    metadata = {
        "version": ab.run([str(ab.DINOE), "--version"]).stdout.strip(),
        "harness": "bench/run_gap_probes.py (CLI --json)",
    }
    return {"metadata": metadata, "cases": cases}


def run_docker_container(command: list[str], name: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    try:
        return ab.run(command, timeout=timeout)
    finally:
        try:
            subprocess.run(
                ["docker", "rm", "-f", name],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def run_docker_driver(engine: str) -> dict:
    extra: list[str] = []
    if engine == "linux":
        image = "python:3.11-alpine3.22"
        tail = [
            "python3", "/driver.py", "linux",
            "--timeout-seconds", str(gh.PROBE_TIMEOUT_SECONDS),
        ]
    elif engine == "gvisor":
        image = "python:3.11-slim-bookworm"
        extra = ["--privileged", "-v", f"{ab.GVISOR_DIR}:/gvisor:ro"]
        wrapper = (
            "cp /gvisor/runsc /usr/local/bin/runsc && "
            "mkdir -p /usr/local/bin/gvisor-bin && "
            "cp /gvisor/gvisor-bin/* /usr/local/bin/gvisor-bin/ && "
            f"exec python3 /driver.py gvisor --timeout-seconds {gh.PROBE_TIMEOUT_SECONDS}"
        )
        tail = ["sh", "-c", wrapper]
    elif engine == "nixvm":
        image = "python:3.11-alpine3.22"
        extra = ["-v", f"{ab.NIXVM_DIR}:/nixvm:ro"]
        tail = [
            "python3", "/driver.py", "nixvm",
            "--nixvm", "/nixvm/bin/nixvm",
            "--timeout-seconds", str(gh.PROBE_TIMEOUT_SECONDS),
        ]
    else:
        raise ValueError(f"unsupported engine {engine}")
    name = f"dinoe-gap-{engine}-{os.getpid()}-{time.time_ns()}"
    command = [
        "docker", "run", "--rm", "--name", name, "--platform", "linux/arm64", *extra,
        "-v", f"{ab.ROOTFS}:/src-root:ro",
        "-v", f"{STAGE}:/agent-work:ro",
        "-v", f"{DRIVER}:/driver.py:ro",
        "-v", f"{HARNESS}:/gap_harness.py:ro",
        image, *tail,
    ]
    proc = run_docker_container(command, name, timeout=300)
    raw = json.loads(proc.stdout)
    return {
        "metadata": {
            **raw["metadata"],
            "container_image": ab.image_info(image),
            "runner": display_command(command),
        },
        "cases": raw["cases"],
    }


def run_unkernel() -> dict:
    image = "node:24-bookworm-slim"
    name = f"dinoe-gap-unkernel-{os.getpid()}-{time.time_ns()}"
    command = [
        "docker", "run", "--rm", "--name", name, "--platform", "linux/arm64",
        "-v", f"{ab.UNKERNEL_PKG}:/work/node_modules/unkernel:ro",
        "-v", f"{UNKERNEL_SCRIPT}:/work/probe.mjs:ro",
        "-v", f"{STAGE}:/agent-work:ro",
        image, "node", "/work/probe.mjs",
    ]
    proc = run_docker_container(command, name, timeout=300)
    raw = json.loads(proc.stdout)
    return {
        "metadata": {
            **raw["metadata"],
            "container_image": ab.image_info(image),
            "runner": display_command(command),
        },
        "cases": raw["cases"],
    }


def run_microsandbox() -> dict:
    env = ab.msb_env()

    def msb(args: list[str], *, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [str(ab.MSB), *args], capture_output=True, text=True, timeout=timeout, env=env
        )
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"msb failed ({proc.returncode}): {args}\n"
                f"stdout={proc.stdout[-1000:]}\nstderr={proc.stderr[-2000:]}"
            )
        return proc

    version = msb(["--version"]).stdout.strip()
    image_list = msb(["image", "ls"]).stdout.strip()
    if ab.MSB_IMAGE_DIGEST not in image_list:
        raise RuntimeError("microsandbox alpine image digest mismatch; run msb pull alpine")
    msb(["remove", "--force", MSB_SANDBOX], check=False)
    cases = {}
    try:
        msb(["create", "--name", MSB_SANDBOX, "-v", f"{STAGE}:/work:ro", ab.MSB_IMAGE])
        for probe in gh.PROBES:
            script = gh.SCRIPT_FILES[probe]
            command = [str(ab.MSB), "exec", MSB_SANDBOX, "--", "sh", f"/work/{script}"]
            command_display = display_command(command)
            started = time.perf_counter_ns()
            try:
                proc = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=gh.PROBE_TIMEOUT_SECONDS,
                    env=env,
                )
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                cases[probe] = gh.normalize_result(
                    status=gh.status_for_exit(proc.returncode),
                    exit_code=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                    duration_ms=elapsed_ms,
                    command=command_display,
                )
            except subprocess.TimeoutExpired as exc:
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                cases[probe] = gh.normalize_result(
                    status="timeout",
                    exit_code=None,
                    stdout=timeout_text(exc.stdout),
                    stderr=timeout_text(exc.stderr),
                    duration_ms=elapsed_ms,
                    command=command_display,
                )
        guest_release = msb(["exec", MSB_SANDBOX, "--", "cat", "/etc/alpine-release"]).stdout.strip()
        guest_busybox = msb(
            ["exec", MSB_SANDBOX, "--", "sh", "-c", "busybox 2>&1 | head -n 1"]
        ).stdout.strip()
    finally:
        msb(["remove", "--force", MSB_SANDBOX], check=False)
    return {
        "metadata": {
            "version": version,
            "image": ab.MSB_IMAGE,
            "image_digest": ab.MSB_IMAGE_DIGEST,
            "image_list": image_list,
            "guest_alpine_release": guest_release,
            "guest_busybox": guest_busybox,
            "runner": "msb exec dinoe-gap-probes -- sh /work/<probe>.sh",
        },
        "cases": cases,
    }


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def run_dinoe_network_probes() -> dict:
    handler = functools.partial(QuietHandler, directory=str(WWW))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        allow = f"127.0.0.1:{port}"
        return {
            "dinoe_literal_http": run_dinoe_probe(
                gh.SCRIPT_FILES["dinoe_literal_http"],
                net_allow=allow,
                guest_env={"GAP_PROBE_PORT": str(port)},
            ),
            "dinoe_hostname_http": run_dinoe_probe(
                gh.SCRIPT_FILES["dinoe_hostname_http"],
                net_allow=allow,
                guest_env={"GAP_PROBE_PORT": str(port)},
            ),
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def expect_equal(label: str, actual: object, expected: object) -> None:
    if actual != expected:
        raise RuntimeError(f"{label} mismatch: {actual} != {expected}")


def collect_metadata() -> dict:
    docker_arch = ab.run(["docker", "info", "--format", "{{.Architecture}}"]).stdout.strip()
    expect_equal("docker architecture", docker_arch, "aarch64")
    images = {name: ab.image_info(name) for name in ab.PINNED_IMAGES}
    comparator_artifacts = {
        "gvisor_runsc": {"sha256": ab.sha256_file(ab.GVISOR_DIR / "runsc")},
        "nixvm_bin": {"sha256": ab.sha256_file(ab.NIXVM_BIN)},
        "unkernel_package": {
            "sha256": ab.sha256_file(ab.UNKERNEL_PKG / "package.json"),
            "version": json.loads((ab.UNKERNEL_PKG / "package.json").read_text()).get("version"),
        },
        "microsandbox_msb": {"sha256": ab.sha256_file(ab.MSB)},
    }
    for name, expected in ab.EXPECTED_ARTIFACTS.items():
        expect_equal(f"comparator artifact {name}", comparator_artifacts[name]["sha256"], expected)
    runtime_bundles = {
        "gvisor_runtime": ab.tree_digest(ab.GVISOR_DIR / "gvisor-bin"),
        "unkernel_dist": ab.tree_digest(ab.UNKERNEL_PKG / "dist"),
    }
    for name, expected in EXPECTED_RUNTIME_BUNDLES.items():
        for field, value in expected.items():
            expect_equal(f"runtime bundle {name}.{field}", runtime_bundles[name][field], value)
    libkrunfw = ab.MSB.parent / "libkrunfw.5.dylib"
    msb_libkrunfw = {"sha256": ab.sha256_file(libkrunfw), "bytes": libkrunfw.stat().st_size}
    for field, value in EXPECTED_MSB_LIBKRUNFW.items():
        expect_equal(f"microsandbox libkrunfw.{field}", msb_libkrunfw[field], value)
    rootfs = {
        "source": str(ab.ROOTFS.relative_to(ab.ROOT)),
        "alpine_release": (ab.ROOTFS / "etc" / "alpine-release").read_text().strip(),
        **ab.tree_digest(ab.ROOTFS),
    }
    for key, expected in ab.EXPECTED_ROOTFS.items():
        expect_equal(f"rootfs {key}", rootfs[key], expected)
    scripts = {
        name: {
            "file": script_name,
            "bytes": (STAGE / script_name).stat().st_size,
            "sha256": ab.sha256_file(STAGE / script_name),
        }
        for name, script_name in gh.SCRIPT_FILES.items()
    }
    return {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "macos": ab.optional(["sw_vers", "-productVersion"]),
            "cpu_brand": ab.optional(["sysctl", "-n", "machdep.cpu.brand_string"]),
            "kernel": platform.release(),
            "python": sys.version.split()[0],
        },
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_head": ab.optional(["git", "-C", str(ab.ROOT), "rev-parse", "HEAD"]),
        "git_dirty": bool(ab.optional(["git", "-C", str(ab.ROOT), "status", "--porcelain"])),
        "dinoe": {
            "version": ab.optional([str(ab.DINOE), "--version"]),
            "sha256": ab.sha256_file(ab.DINOE),
            "bytes": ab.DINOE.stat().st_size,
        },
        "rootfs": rootfs,
        "docker": {"architecture": docker_arch},
        "images": images,
        "comparator_artifacts": comparator_artifacts,
        "runtime_bundles": runtime_bundles,
        "microsandbox_libkrunfw": msb_libkrunfw,
        "scripts": scripts,
        "probes": list(gh.PROBES),
        "deterministic_probes": list(gh.DETERMINISTIC_PROBES),
        "deterministic_expected": gh.EXPECTED_STDOUT,
        "special_probes": list(gh.SPECIAL_PROBES),
        "probe_timeout_seconds": gh.PROBE_TIMEOUT_SECONDS,
        "methodology": (
            "Each shell probe runs once with a 20s timeout. Deterministic probes compare "
            "stripped stdout across engines; capability probes record differences verbatim. "
            "Dinoe CLI runs probes via `--json` to capture steps/unsupported syscalls; Linux/"
            "gVisor/nixvm run exact Alpine 3.22.8 rootfs in arm64 Docker containers; unkernel "
            "runs its base BusyBox image on Node 24; microsandbox runs its cached Alpine "
            "3.25.1 image on HVF. Linux/gVisor chroot drivers stage standard /dev/null,zero,tty "
            "nodes so process probes are not penalized by raw rootfs export artifacts. Special "
            "probes run only against Dinoe with a host loopback HTTP server and an explicit "
            "127.0.0.1:PORT network allowlist; hostname probes are expected to fail (no DNS)."
        ),
    }


def write_payload_if_delivered(payload: dict, out_path: Path | None = None) -> list[str]:
    target = OUT if out_path is None else out_path
    issues = gh.delivery_gate(payload)
    if not issues:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2) + "\n")
    return issues


def main() -> int:
    required = [
        ab.DINOE, ab.ROOTFS, ab.ROOTFS / "bin" / "busybox",
        ab.ROOTFS / "etc" / "alpine-release",
        SCRIPTS_DIR, DRIVER, HARNESS, UNKERNEL_SCRIPT,
        ab.MSB, ab.MSB.parent / "libkrunfw.5.dylib",
        ab.GVISOR_DIR / "runsc", ab.GVISOR_DIR / "gvisor-bin",
        ab.NIXVM_BIN, ab.UNKERNEL_PKG / "package.json", ab.UNKERNEL_PKG / "dist",
    ]
    missing = [str(path) for path in required if not Path(path).exists()]
    if missing:
        print("missing required prerequisites:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 2
    prepare_stage()
    metadata = collect_metadata()
    engines = {
        "dinoe_cli": run_dinoe(),
        "linux": run_docker_driver("linux"),
        "gvisor": run_docker_driver("gvisor"),
        "nixvm": run_docker_driver("nixvm"),
        "unkernel": run_unkernel(),
        "microsandbox": run_microsandbox(),
    }
    special_probes = run_dinoe_network_probes()
    deterministic_checks = gh.check_deterministic_outputs(
        {engine: data["cases"] for engine, data in engines.items()}
    )
    special_checks = gh.check_special_probes(special_probes)
    payload = {
        "metadata": metadata,
        "engines": engines,
        "special_probes": special_probes,
        "special_checks": special_checks,
        "deterministic_checks": deterministic_checks,
    }
    issues = write_payload_if_delivered(payload)
    if issues:
        print("gap_probe delivery gate failed:\n  " + "\n  ".join(issues), file=sys.stderr)
        return 1
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
