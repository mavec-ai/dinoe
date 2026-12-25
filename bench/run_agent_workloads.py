#!/usr/bin/env python3
"""Run representative agent workloads across Dinoe and feasible comparators.

Workloads are deterministic BusyBox shell tasks using a pinned Alpine 3.22.8
rootfs where supported (Dinoe/Linux/gVisor/nixvm); unkernel and microsandbox
run their base guest images:
- rootfs_true: baseline invocation (dynamic BusyBox startup)
- shell_math: shell arithmetic/control-flow loop
- archive_manifest: tar.gz extraction + find + sha256 manifest over 32 files
- log_analyze: grep/awk/sed/sort/uniq/sha256 pipeline over a deterministic log

Each engine runs the committed `bench/agent/scripts/*.sh` scripts with exact
stdout checks. Outputs raw per-iteration JSON to
`bench/results/raw/agent_workloads.json`.

Prerequisites (documented in bench/README.md): release `dinoe`, the pinned
Alpine rootfs at `target/phase1/alpine-rootfs`, Docker on the linux/arm64
Colima profile with the pinned images, and the pinned comparator artifacts
under `target/phase0/engines/`.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
AGENT = BENCH / "agent"
SCRIPTS = AGENT / "scripts"
DRIVER = BENCH / "agent_driver.py"
UNKERNEL_SCRIPT = AGENT / "comparators" / "unkernel_agent.mjs"
RAW = BENCH / "results" / "raw"
DINOE = ROOT / "target" / "release" / "dinoe"
DINOE_BENCH = ROOT / "target" / "release" / "dinoe-bench"
ROOTFS = ROOT / "target" / "phase1" / "alpine-rootfs"
STAGE = ROOT / "target" / "phase1" / "agent-work"
ENGINES = ROOT / "target" / "phase0" / "engines"
GVISOR_DIR = ENGINES / "gvisor"
NIXVM_DIR = ENGINES / "nixvm"
NIXVM_BIN = NIXVM_DIR / "bin" / "nixvm"
UNKERNEL_PKG = ENGINES / "unkernel-pkg"
MSB = ENGINES / "microsandbox" / "msb"
MSB_HOME = os.environ.get("MSB_HOME", "/tmp/msb-phase0")
MSB_SANDBOX = "dinoe-agent-workloads"
MSB_IMAGE = "alpine"

WARMUP = 2
ITERS = 5
MAX_STEPS = "500000000"
DINOE_PATH = "/usr/bin:/bin"

WORKLOADS = ["shell_math", "archive_manifest", "log_analyze"]
CASES = ["rootfs_true", *WORKLOADS]
SCRIPTS_BY_CASE = {
    "shell_math": "shell_math.sh",
    "archive_manifest": "archive_manifest.sh",
    "log_analyze": "log_analyze.sh",
}
FILES_BY_CASE = {
    "rootfs_true": [],
    "shell_math": ["shell_math.sh"],
    "archive_manifest": ["archive_manifest.sh", "input.tar.gz"],
    "log_analyze": ["log_analyze.sh", "input.log"],
}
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

PINNED_IMAGES = {
    "alpine:3.22.8": "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
    "python:3.11-alpine3.22": "sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489",
    "python:3.11-slim-bookworm": "sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254",
    "node:24-bookworm-slim": "sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202",
}
MSB_IMAGE_DIGEST = "sha256:b5ac4df5e99669dffdfe70f57cf3002dc86c84de66424814811c8c035428ed4a"
EXPECTED_ROOTFS = {
    "sha256": "53a025b0a3be29e2f15277abcdfb571b83b7a55a4ce7e7e660af25c012aa2a93",
    "entries": 524,
    "file_bytes": 8531961,
}
EXPECTED_ARTIFACTS = {
    "gvisor_runsc": "53e58ff275c40a44c95f98f1b4a188286c29450642e5191a4e11c1bce7cc6948",
    "nixvm_bin": "b9604ba16d4a764ffcab3b38029291a679afc764830a0abbd64351948987a8ed",
    "unkernel_package": "33aa2d4e5f2f1ac5c480b1ea90366f151e09a235234c9b0992f10f1a560e145c",
    "microsandbox_msb": "5f2392c9ff838fb6df111d9c178592b5362c57eb29401ebdb0f04c6d58fed1ac",
}


def run(cmd: list[str], *, timeout: int = 600, env: dict[str, str] | None = None,
        check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {cmd}\n"
            f"stdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def optional(cmd: list[str]) -> str | None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_archive_fixture() -> bytes:
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for index in range(32):
            lines = [
                f"file={index} row={row} value={(index * 131 + row * 17) % 100000:05d} "
                f"token=tok{(index + row) % 11:02d}\n"
                for row in range(24)
            ]
            data = "".join(lines).encode()
            info = tarfile.TarInfo(name=f"data/dir{index % 4:02d}/file{index:02d}.txt")
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.mode = 0o644
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    gzip_buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gzip_buffer, mtime=0, compresslevel=9) as handle:
        handle.write(tar_buffer.getvalue())
    return gzip_buffer.getvalue()


def build_log_fixture() -> bytes:
    rows = []
    for index in range(1000):
        kind = "ERROR" if index % 7 == 0 else ("WARN" if index % 5 == 0 else "INFO")
        token = f"tok{(index * 13) % 23:02d}"
        value = (index * 37 + 11) % 1000
        rows.append(f"{kind} seq={index:04d} num={value} token={token} msg=payload-{index % 97:02d}\n")
    return "".join(rows).encode()


def stage_work() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True)
    for name in SCRIPTS_BY_CASE.values():
        shutil.copyfile(SCRIPTS / name, STAGE / name)
    (STAGE / "input.tar.gz").write_bytes(build_archive_fixture())
    (STAGE / "input.log").write_bytes(build_log_fixture())


def tree_digest(root: Path) -> dict:
    digest = hashlib.sha256()
    entries = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        parent = Path(dirpath)
        rel_parent = parent.relative_to(root)
        for name in dirnames:
            path = parent / name
            rel = (rel_parent / name).as_posix()
            if path.is_symlink():
                digest.update(b"L\0" + rel.encode() + b"\0" + os.readlink(path).encode() + b"\n")
            else:
                digest.update(b"D\0" + rel.encode() + b"\n")
            entries += 1
        for name in filenames:
            path = parent / name
            rel = (rel_parent / name).as_posix()
            if path.is_symlink():
                digest.update(b"L\0" + rel.encode() + b"\0" + os.readlink(path).encode() + b"\n")
            else:
                file_digest = sha256_file(path)
                total_bytes += path.stat().st_size
                digest.update(b"F\0" + rel.encode() + b"\0" + file_digest.encode() + b"\n")
            entries += 1
    return {"sha256": digest.hexdigest(), "entries": entries, "file_bytes": total_bytes}


def image_info(image: str) -> dict:
    proc = run(["docker", "image", "inspect", image, "--format", "{{.Id}}|{{index .RepoDigests 0}}"])
    image_id, _, repo_digest = proc.stdout.strip().partition("|")
    digest = repo_digest.partition("@")[2] or repo_digest
    expected = PINNED_IMAGES[image]
    if digest != expected:
        raise RuntimeError(f"image {image} digest mismatch: {digest} != {expected}")
    return {"image": image, "id": image_id, "digest": digest}


def stats_from_ns(samples_ns: list[int]) -> dict:
    ms = sorted(value / 1_000_000 for value in samples_ns)
    n = len(ms)
    p95_index = min(n - 1, max(0, (95 * n + 99) // 100 - 1))
    return {
        "raw_ms": [round(value / 1_000_000, 4) for value in samples_ns],
        "median_ms": round(statistics.median(ms), 4),
        "mean_ms": round(statistics.fmean(ms), 4),
        "p95_ms": round(ms[p95_index], 4),
        "min_ms": round(ms[0], 4),
        "max_ms": round(ms[-1], 4),
        "n": n,
    }


def normalize_cases(raw_cases: dict) -> dict:
    cases = {}
    for case in CASES:
        item = raw_cases[case]
        samples_ns = item.get("samples_ns")
        if samples_ns is None:
            samples_ns = [int(round(value * 1_000_000)) for value in item["raw_ms"]]
        result = stats_from_ns(samples_ns)
        stdout = item.get("stdout", "").strip()
        if stdout != EXPECTED[case]:
            raise RuntimeError(f"stdout mismatch for {case}: {stdout!r} != {EXPECTED[case]!r}")
        result["stdout"] = stdout
        if "command" in item:
            result["command"] = item["command"]
        for extra in ("steps", "status", "exit_code", "unsupported_syscalls"):
            if extra in item:
                result[extra] = item[extra]
        cases[case] = result
    return cases


def dinoe_command(case: str, *, json_output: bool) -> list[str]:
    command = [
        str(DINOE), "run",
        "--rootfs", str(ROOTFS),
        "--max-steps", MAX_STEPS,
        "--env", f"PATH={DINOE_PATH}",
    ]
    if json_output:
        command.append("--json")
    for name in FILES_BY_CASE[case]:
        command.extend(["--file", f"/work/{name}={STAGE / name}"])
    command.extend([str(ROOTFS / "bin" / "busybox"), "--"])
    if case == "rootfs_true":
        command.append("true")
    else:
        command.extend(["sh", f"/work/{SCRIPTS_BY_CASE[case]}"])
    return command


def dinoe_json_probe(case: str) -> dict:
    proc = run(dinoe_command(case, json_output=True), timeout=300)
    data = json.loads(proc.stdout)
    stdout = base64.b64decode(data["stdout"]).decode()
    if stdout.strip() != EXPECTED[case]:
        raise RuntimeError(f"Dinoe JSON stdout mismatch for {case}: {stdout!r}")
    return {
        "steps": data["steps"],
        "status": data["status"],
        "exit_code": data["exitCode"],
        "unsupported_syscalls": data.get("unsupportedSyscalls", []),
    }


def run_dinoe() -> dict:
    cases = {}
    for case in CASES:
        command = dinoe_command(case, json_output=False)
        samples_ns = []
        stdout = ""
        for index in range(WARMUP + ITERS):
            start = time.perf_counter_ns()
            proc = run(command, timeout=300)
            elapsed = time.perf_counter_ns() - start
            stdout = proc.stdout.strip()
            if stdout != EXPECTED[case]:
                raise RuntimeError(f"Dinoe stdout mismatch for {case}: {stdout!r}")
            if index >= WARMUP:
                samples_ns.append(elapsed)
        probe = dinoe_json_probe(case)
        cases[case] = {"samples_ns": samples_ns, "stdout": stdout, "command": command, **probe}
    return {
        "metadata": {"version": run([str(DINOE), "--version"]).stdout.strip()},
        "cases": normalize_cases(cases),
    }


def run_docker_driver(engine: str) -> dict:
    extra: list[str] = []
    if engine == "linux":
        image = "python:3.11-alpine3.22"
        command_tail = ["python3", "/driver.py", "linux", "--warmup", str(WARMUP), "--iters", str(ITERS)]
    elif engine == "gvisor":
        image = "python:3.11-slim-bookworm"
        extra = ["--privileged", "-v", f"{GVISOR_DIR}:/gvisor:ro"]
        wrapper = (
            "cp /gvisor/runsc /usr/local/bin/runsc && "
            "mkdir -p /usr/local/bin/gvisor-bin && "
            "cp /gvisor/gvisor-bin/* /usr/local/bin/gvisor-bin/ && "
            f"exec python3 /driver.py gvisor --warmup {WARMUP} --iters {ITERS}"
        )
        command_tail = ["sh", "-c", wrapper]
    elif engine == "nixvm":
        image = "python:3.11-alpine3.22"
        extra = ["-v", f"{NIXVM_DIR}:/nixvm:ro"]
        command_tail = [
            "python3", "/driver.py", "nixvm",
            "--nixvm", "/nixvm/bin/nixvm",
            "--warmup", str(WARMUP), "--iters", str(ITERS),
        ]
    else:
        raise ValueError(f"unsupported driver engine {engine}")
    command = [
        "docker", "run", "--rm", "--platform", "linux/arm64", *extra,
        "-v", f"{ROOTFS}:/src-root:ro",
        "-v", f"{STAGE}:/agent-work:ro",
        "-v", f"{DRIVER}:/driver.py:ro",
        image, *command_tail,
    ]
    proc = run(command, timeout=900)
    raw = json.loads(proc.stdout)
    return {
        "metadata": {**raw["metadata"], "container_image": image_info(image)},
        "cases": normalize_cases(raw["cases"]),
    }


def run_unkernel() -> dict:
    image = "node:24-bookworm-slim"
    command = [
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-v", f"{UNKERNEL_PKG}:/work/node_modules/unkernel:ro",
        "-v", f"{UNKERNEL_SCRIPT}:/work/probe.mjs:ro",
        "-v", f"{STAGE}:/agent-work:ro",
        image, "node", "/work/probe.mjs", "--warmup", str(WARMUP), "--iters", str(ITERS),
    ]
    proc = run(command, timeout=900)
    raw = json.loads(proc.stdout)
    return {
        "metadata": {**raw["metadata"], "container_image": image_info(image)},
        "cases": normalize_cases(raw["cases"]),
    }


def msb_env() -> dict[str, str]:
    env = os.environ.copy()
    env["MSB_HOME"] = MSB_HOME
    existing = env.get("DYLD_LIBRARY_PATH", "")
    env["DYLD_LIBRARY_PATH"] = f"{MSB.parent}:{existing}" if existing else str(MSB.parent)
    return env


def run_microsandbox() -> dict:
    env = msb_env()

    def msb(args: list[str], *, check: bool = True, timeout: int = 600) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run([str(MSB), *args], capture_output=True, text=True, timeout=timeout, env=env)
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"msb failed ({proc.returncode}): {args}\nstdout={proc.stdout[-1000:]}\nstderr={proc.stderr[-2000:]}"
            )
        return proc

    version = msb(["--version"]).stdout.strip()
    image_list = msb(["image", "ls"]).stdout.strip()
    if MSB_IMAGE_DIGEST not in image_list:
        raise RuntimeError(
            f"microsandbox image {MSB_IMAGE!r} with digest {MSB_IMAGE_DIGEST} is not cached; "
            f"msb image ls:\n{image_list}"
        )
    msb(["remove", "--force", MSB_SANDBOX], check=False)
    try:
        create_start = time.perf_counter_ns()
        msb(["create", "--name", MSB_SANDBOX, "-v", f"{STAGE}:/work:ro", MSB_IMAGE])
        create_ms = (time.perf_counter_ns() - create_start) / 1_000_000
        warm = msb(["exec", MSB_SANDBOX, "--", "/bin/true"])
        if warm.returncode != 0:
            raise RuntimeError(f"warmup msb exec failed: {warm.stderr[-1000:]}")
        cases = {}
        for case in CASES:
            tail = ["/bin/true"] if case == "rootfs_true" else ["sh", f"/work/{SCRIPTS_BY_CASE[case]}"]
            command = [str(MSB), "exec", MSB_SANDBOX, "--", *tail]
            samples_ns = []
            stdout = ""
            for index in range(WARMUP + ITERS):
                start = time.perf_counter_ns()
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300, env=env)
                elapsed = time.perf_counter_ns() - start
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"msb exec failed for {case}: {proc.stderr[-2000:]}"
                    )
                stdout = proc.stdout.strip()
                if stdout != EXPECTED[case]:
                    raise RuntimeError(f"microsandbox stdout mismatch for {case}: {stdout!r}")
                if index >= WARMUP:
                    samples_ns.append(elapsed)
            cases[case] = {"samples_ns": samples_ns, "stdout": stdout, "command": command}
        guest_release = msb(["exec", MSB_SANDBOX, "--", "cat", "/etc/alpine-release"]).stdout.strip()
        guest_busybox = msb(
            ["exec", MSB_SANDBOX, "--", "sh", "-c", "busybox 2>&1 | head -n 1"]
        ).stdout.strip()
    finally:
        msb(["remove", "--force", MSB_SANDBOX], check=False)
    return {
        "metadata": {
            "version": version,
            "image": MSB_IMAGE,
            "image_digest": MSB_IMAGE_DIGEST,
            "image_list": image_list,
            "msb_home": MSB_HOME,
            "create_sandbox_ms": round(create_ms, 3),
            "guest_alpine_release": guest_release,
            "guest_busybox": guest_busybox,
        },
        "cases": normalize_cases(cases),
    }


def collect_metadata() -> dict:
    if not ROOTFS.is_dir():
        raise RuntimeError(
            f"missing rootfs {ROOTFS}; create it from pinned alpine:3.22.8:\n"
            f"  mkdir -p {ROOTFS}\n"
            "  docker create --platform linux/arm64 --name phase1-rootfs alpine:3.22.8\n"
            f"  docker export phase1-rootfs | tar -x -C {ROOTFS}\n"
            "  docker rm phase1-rootfs"
        )
    if not (ROOTFS / "bin" / "busybox").exists():
        raise RuntimeError(f"rootfs {ROOTFS} has no bin/busybox")
    docker_arch = run(["docker", "info", "--format", "{{.Architecture}}"]).stdout.strip()
    if docker_arch != "aarch64":
        raise RuntimeError(f"Docker architecture is {docker_arch}, expected aarch64 (Colima dh profile)")
    docker_info = optional(["docker", "info", "--format", "{{.OperatingSystem}}|{{.KernelVersion}}"])
    images = {name: image_info(name) for name in PINNED_IMAGES}
    fixtures = {}
    for name in sorted({name for names in FILES_BY_CASE.values() for name in names}):
        path = STAGE / name
        fixtures[name] = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
    comparator_artifacts = {
        "gvisor_runsc": {"sha256": sha256_file(GVISOR_DIR / "runsc")},
        "nixvm_bin": {"sha256": sha256_file(NIXVM_BIN)},
        "unkernel_package": {
            "sha256": sha256_file(UNKERNEL_PKG / "package.json"),
            "version": json.loads((UNKERNEL_PKG / "package.json").read_text()).get("version"),
        },
        "microsandbox_msb": {"sha256": sha256_file(MSB)},
    }
    for name, expected in EXPECTED_ARTIFACTS.items():
        actual = comparator_artifacts[name]["sha256"]
        if actual != expected:
            raise RuntimeError(
                f"comparator artifact {name} sha256 mismatch: {actual} != {expected}"
            )
    if comparator_artifacts["unkernel_package"]["version"] != "0.3.0-261211-8c60aa6":
        raise RuntimeError(
            f"unexpected unkernel package version: {comparator_artifacts['unkernel_package']['version']}"
        )
    rootfs_info = {
        "source": str(ROOTFS.relative_to(ROOT)),
        "alpine_release": (ROOTFS / "etc" / "alpine-release").read_text().strip(),
        **tree_digest(ROOTFS),
    }
    for field, expected in EXPECTED_ROOTFS.items():
        actual = rootfs_info[field]
        if actual != expected:
            raise RuntimeError(
                f"rootfs {field} mismatch: {actual} != {expected} (re-extract pinned alpine:3.22.8)"
            )
    dinoe_version = optional([str(DINOE), "--version"])
    binaries = {
        "dinoe": {
            "path": str(DINOE.relative_to(ROOT)),
            "sha256": sha256_file(DINOE),
            "bytes": DINOE.stat().st_size,
            "version": dinoe_version,
        },
        "dinoe_bench": {
            "path": str(DINOE_BENCH.relative_to(ROOT)),
            "sha256": sha256_file(DINOE_BENCH),
            "bytes": DINOE_BENCH.stat().st_size,
        },
    }
    return {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "macos": optional(["sw_vers", "-productVersion"]),
            "cpu_brand": optional(["sysctl", "-n", "machdep.cpu.brand_string"]),
            "kernel": platform.release(),
            "cpu_count": os.cpu_count(),
        },
        "git_head": optional(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "git_dirty": bool(optional(["git", "-C", str(ROOT), "status", "--porcelain"])),
        "dinoe_version": dinoe_version,
        "binaries": binaries,
        "rootfs": rootfs_info,
        "docker": {"architecture": docker_arch, "info": docker_info, "images": images},
        "comparator_artifacts": comparator_artifacts,
        "fixtures": fixtures,
        "expected": EXPECTED,
        "workloads": list(WORKLOADS),
        "cases": list(CASES),
        "warmup": WARMUP,
        "iters": ITERS,
        "methodology": (
            "Fresh CLI/process per measured invocation for Dinoe CLI, Linux chroot, gVisor runsc do, "
            "nixvm run, and microsandbox exec; unkernel times warm vm.exec calls inside one booted VM. "
            "Every workload stdout must equal the committed expected output after stripping trailing "
            "whitespace; all times are wall clock."
        ),
    }


def main() -> int:
    required = [DINOE, DINOE_BENCH, DRIVER, GVISOR_DIR / "runsc", NIXVM_BIN,
                UNKERNEL_PKG / "package.json", UNKERNEL_SCRIPT, MSB, SCRIPTS / "shell_math.sh"]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        print("missing required prerequisites:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 2
    stage_work()
    metadata = collect_metadata()
    engines = {
        "dinoe_cli": run_dinoe(),
        "linux": run_docker_driver("linux"),
        "gvisor": run_docker_driver("gvisor"),
        "nixvm": run_docker_driver("nixvm"),
        "unkernel": run_unkernel(),
        "microsandbox": run_microsandbox(),
    }
    checks = {"all_match": True, "details": []}
    for engine, data in engines.items():
        for case in CASES:
            actual = data["cases"][case]["stdout"].strip()
            if actual != EXPECTED[case]:
                checks["all_match"] = False
                checks["details"].append(f"{engine} {case}: {actual!r}")
    payload = {
        "metadata": metadata,
        "engines": engines,
        "output_checks": checks,
    }
    RAW.mkdir(parents=True, exist_ok=True)
    out_path = RAW / "agent_workloads.json"
    out_path.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"wrote {out_path}")
    if not checks["all_match"]:
        print("ERROR: agent workload output mismatch", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
