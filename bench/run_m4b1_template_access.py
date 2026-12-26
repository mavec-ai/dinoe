#!/usr/bin/env python3
"""Measure M4b1 cached-template access parity across CLI, MCP and TypeScript.

Requires a clean git tree, release `target/release/dinoe` reporting
`dinoe 0.21.0`, release `target/wasm32-unknown-unknown/release/dinoe_wasm.wasm`
with ABI 11 (0 imports, 82 exports = 79 functions + memory + 2 globals), the
built TypeScript SDK embedded module byte-identical to the release WASM, Bun,
and the pinned `python:3.11-alpine3.22` arm64 Docker image. Pulls the pinned
template once through the CLI, validates the cache, then exercises cached
create/exec through CLI, MCP and TypeScript against the same store. Writes raw
evidence to `bench/results/raw/m4b1_template_access.json` only after every
check passes.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import importlib.util
import json
import os
import platform
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
RAW = BENCH / "results" / "raw" / "m4b1_template_access.json"
HARNESS_PATH = BENCH / "m4b1_harness.py"
SCRIPT_PATH = BENCH / "run_m4b1_template_access.py"
TS_PROBE_PATH = BENCH / "m4b1_ts_probe.ts"
ABI_SCRIPT = ROOT / "scripts" / "check-wasm-abi.py"
DINOE = ROOT / "target" / "release" / "dinoe"
WASM = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "dinoe_wasm.wasm"
SDK_WASM_GENERATED = ROOT / "sdk" / "typescript" / "src" / "wasm.generated.ts"
SDK_WASM = ROOT / "sdk" / "typescript" / "dinoe_wasm.wasm"
ECHO = ROOT / "guest" / "fixtures" / "echo.elf"
ABI_FIXTURE = ROOT / "guest" / "fixtures" / "abi.elf"

DOCKER_IMAGE = "python:3.11-alpine3.22"
REPO_DIGEST = (
    "python@sha256:"
    "a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489"
)
TEMPLATE_REFERENCE = "docker.io/library/py:3.11"
TEMPLATE_SOURCE = 'import sys; print("py-ok", sys.version_info[:2])'
TEMPLATE_STDOUT = "py-ok (3, 11)\n"
OVERLAY_CONTENT = "overlay-m4b1\n"
MISSING_IMAGE = "m4b1-missing"
INVALID_IMAGE = "https://example.test/a"

RUNS = 3
MAX_MCP_LINE_BYTES = 32 * 1024 * 1024
MAX_IMAGE_REFS_BYTES = 512 * 1024
MAX_IMAGE_MANIFEST_BYTES = 16 * 1024
MAX_ENCODED_FILESYSTEM_BYTES = 384 * 1024 * 1024

CLI_PULL_COMMAND = "dinoe --store <store> pull py:3.11 --rootfs <rootfs> --json"
CLI_BASE_COMMAND = (
    "dinoe --store <store> create cli-py --image py:3.11 --json"
)
CLI_OVERLAY_COMMAND = (
    "dinoe --store <store> create cli-overlay --image py:3.11 "
    "--dir /opt/m4b1-dir --file /etc/m4b1=<tmp>/overlay-m4b1.txt "
    "--symlink /opt/m4b1-link=/etc/m4b1 --json"
)
CLI_EXEC_COMMAND = (
    "dinoe --store <store> exec --json cli-py /usr/local/bin/python3 "
    "-- -S -c '<python-stdlib-probe>'"
)
CLI_MISSING_COMMAND = (
    "dinoe --store <store> create cli-missing --image m4b1-missing --json"
)
CLI_INVALID_COMMAND = (
    "dinoe --store <store> create cli-invalid "
    "--image https://example.test/a --json"
)
MCP_COMMAND = "dinoe --store <store> mcp"
MCP_IMAGE_LS_COMMAND = "tools/call image_ls {}"
MCP_BASE_COMMAND = (
    'tools/call sandbox_create {"name":"mcp-py","image":"py:3.11"}'
)
MCP_OVERLAY_COMMAND = (
    "tools/call sandbox_create "
    '{"name":"mcp-overlay","image":"py:3.11",'
    '"dirs":["/opt/m4b1-dir"],'
    '"files":[{"path":"/etc/m4b1","content":"overlay-m4b1\\n"}],'
    '"symlinks":[{"path":"/opt/m4b1-link","target":"/etc/m4b1"}]}'
)
MCP_EXEC_COMMAND = (
    "tools/call sandbox_exec "
    '{"name":"mcp-py","program":"/usr/local/bin/python3",'
    '"args":["-S","-c","<python-stdlib-probe>"]}'
)
TS_COMMAND = (
    "bun bench/m4b1_ts_probe.ts --store <store> --image py:3.11"
)
TS_LIST_COMMAND = "LocalImageCache.list()"
TS_INFO_COMMAND = 'LocalImageCache.info("py:3.11")'
TS_GET_COMMAND = 'LocalImageCache.get("py:3.11")'
TS_BASE_COMMAND = 'LocalSandboxStore.create("ts-py", { image: "py:3.11" })'
TS_OVERLAY_COMMAND = (
    'LocalSandboxStore.create("ts-overlay", { image: "py:3.11", '
    'dirs: ["/opt/m4b1-dir"], files: { "/etc/m4b1": "overlay-m4b1\\n" }, '
    'symlinks: { "/opt/m4b1-link": "/etc/m4b1" } })'
)
TS_EXEC_COMMAND = (
    'LocalSandboxStore.exec("ts-py", "/usr/local/bin/python3", '
    '{ args: ["-S", "-c", "<python-stdlib-probe>"] })'
)

CLI_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache'
)
CLI_MISSING_HINT = (
    "pull the image with `dinoe pull docker.io/library/m4b1-missing:latest "
    "--rootfs <DIR>` or `--oci <DIR>` (or an allowlisted registry), or list "
    "cached images with `dinoe image ls`"
)
RUST_INVALID_MESSAGE = (
    'invalid image reference "https://example.test/a": reference must not '
    "include a URL scheme; pass host/repository[:tag][@digest]"
)
CLI_INVALID_HINT = (
    "image references use registry/repository[:tag][@sha256:...]; provenance "
    "must be bounded printable metadata without host paths"
)
MCP_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache; list '
    "cached images with `image_ls` or pull host-side with `dinoe pull "
    'docker.io/library/m4b1-missing:latest`'
)
TS_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache'
)
TS_INVALID_MESSAGE = (
    "invalid OCI image reference: reference must not include a URL scheme; "
    "pass host/repository[:tag][@digest]"
)

sys.path.insert(0, str(BENCH))
import m4b1_harness as h  # noqa: E402


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_b64_utf8(value: object, what: str) -> str:
    require(isinstance(value, str), f"{what} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True).decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError) as err:
        raise RuntimeError(f"{what} is invalid base64 UTF-8: {err}") from err


def inspect_embedded_wasm(release_bytes: bytes, release_sha256: str) -> dict:
    """Validate the TS SDK embedded module and compare it to the release WASM."""
    require(
        SDK_WASM_GENERATED.is_file(),
        f"missing TS SDK generated module {SDK_WASM_GENERATED.relative_to(ROOT)}",
    )
    require(
        SDK_WASM.is_file(),
        f"missing TS SDK wasm copy {SDK_WASM.relative_to(ROOT)}",
    )
    generated_bytes = SDK_WASM_GENERATED.read_bytes()
    try:
        generated_text = generated_bytes.decode("utf-8")
    except UnicodeDecodeError as err:
        raise RuntimeError(f"TS SDK generated module is not UTF-8: {err}") from err
    base64_match = re.search(
        r'^export const WASM_BASE64 = "([A-Za-z0-9+/=]+)";$',
        generated_text,
        re.MULTILINE,
    )
    bytes_match = re.search(
        r"^export const WASM_BYTES = (\d+);$",
        generated_text,
        re.MULTILINE,
    )
    sha_match = re.search(
        r'^export const WASM_SHA256 = "([0-9a-f]{64})";$',
        generated_text,
        re.MULTILINE,
    )
    require(
        base64_match is not None
        and bytes_match is not None
        and sha_match is not None,
        "TS SDK wasm.generated.ts is missing WASM_BASE64/WASM_BYTES/WASM_SHA256",
    )
    assert base64_match is not None
    assert bytes_match is not None
    assert sha_match is not None
    constants_bytes = int(bytes_match.group(1))
    constants_sha256 = sha_match.group(1)
    try:
        module_bytes = base64.b64decode(base64_match.group(1), validate=True)
    except (ValueError, binascii.Error) as err:
        raise RuntimeError(f"TS SDK WASM_BASE64 is invalid base64: {err}") from err
    module_sha256 = sha256_bytes(module_bytes)
    sdk_wasm_bytes = SDK_WASM.read_bytes()
    sdk_wasm_sha256 = sha256_bytes(sdk_wasm_bytes)
    matches_release = (
        module_bytes == release_bytes
        and module_sha256 == release_sha256
        and len(module_bytes) == len(release_bytes)
        and constants_sha256 == release_sha256
        and constants_bytes == len(release_bytes)
        and sdk_wasm_bytes == release_bytes
        and sdk_wasm_sha256 == release_sha256
        and len(sdk_wasm_bytes) == len(release_bytes)
    )
    return {
        "path": "sdk/typescript/src/wasm.generated.ts",
        "sha256": sha256_bytes(generated_bytes),
        "bytes": len(generated_bytes),
        "module_sha256": module_sha256,
        "module_bytes": len(module_bytes),
        "constants_sha256": constants_sha256,
        "constants_bytes": constants_bytes,
        "sdk_wasm_path": "sdk/typescript/dinoe_wasm.wasm",
        "sdk_wasm_sha256": sdk_wasm_sha256,
        "sdk_wasm_bytes": len(sdk_wasm_bytes),
        "matches_release": matches_release,
    }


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


def run_cmd(
    args: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        args,
        input=input_bytes,
        capture_output=True,
        check=False,
        timeout=timeout,
        cwd=ROOT,
    )


def timed_run(
    args: list[str],
    *,
    timeout: int = 300,
) -> tuple[subprocess.CompletedProcess[bytes], float]:
    start = time.perf_counter_ns()
    proc = run_cmd(args, timeout=timeout)
    elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
    return proc, elapsed_ms


def require_ok_json(proc: subprocess.CompletedProcess[bytes], what: str) -> dict:
    require(
        proc.returncode == 0,
        f"{what} failed ({proc.returncode}): {proc.stderr[:500]!r}",
    )
    require(proc.stderr == b"", f"{what} wrote stderr: {proc.stderr[:500]!r}")
    try:
        value = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"{what} emitted invalid JSON: {err}") from err
    require(isinstance(value, dict), f"{what} JSON must be an object")
    return value


def inspect_wasm(path: Path) -> dict:
    spec = importlib.util.spec_from_file_location("check_wasm_abi", ABI_SCRIPT)
    require(spec is not None and spec.loader is not None, "cannot load check-wasm-abi.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    info = module.inspect(path)
    require(
        info.get("abi") == h.EXPECTED_ABI
        and info.get("imports") == h.EXPECTED_IMPORTS
        and info.get("exports") == h.EXPECTED_EXPORTS
        and info.get("functions") == h.EXPECTED_FUNCTIONS,
        f"unexpected WASM ABI surface: {info!r}",
    )
    return info


def cpu_brand() -> str:
    try:
        proc = subprocess.run(
            ["sysctl", "-n", "machdep.cpu.brand_string"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def file_meta(path: Path, logical_path: str) -> dict:
    require(path.is_file(), f"missing input file {logical_path}")
    return {
        "path": logical_path,
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }


def build_rootfs(target: Path) -> Path:
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    name = f"dinoe-m4b1-template-{os.getpid()}"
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
    require(
        REPO_DIGEST.encode() in info.stdout,
        f"pinned image digest mismatch: {info.stdout!r}",
    )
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


def parse_sha256_digest(value: object, what: str) -> str:
    require(
        isinstance(value, str)
        and value.startswith("sha256:")
        and len(value) == len("sha256:") + 64
        and all(ch in "0123456789abcdef" for ch in value[len("sha256:") :]),
        f"{what} is not sha256:<64 hex>: {value!r}",
    )
    assert isinstance(value, str)
    return value[len("sha256:") :]


def cache_snapshot(store: Path) -> dict:
    images = store / "images"
    require(images.is_dir(), "cache images directory is missing")
    snapshot: dict[str, dict] = {}
    for path in sorted(images.rglob("*")):
        require(not path.is_symlink(), f"cache contains symlink {path.name}")
        if path.is_dir():
            continue
        require(path.is_file(), f"cache contains non-regular file {path.name}")
        rel = path.relative_to(store).as_posix()
        snapshot[rel] = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
    return snapshot


def inspect_cache(store: Path, info: dict) -> dict:
    require(
        info.get("reference") == TEMPLATE_REFERENCE,
        f"unexpected cached reference: {info.get('reference')!r}",
    )
    require(
        info.get("architecture") == "linux/arm64",
        f"unexpected cached architecture: {info.get('architecture')!r}",
    )
    require(
        info.get("provenance") == {"source": "rootfs"},
        f"unexpected cached provenance: {info.get('provenance')!r}",
    )
    manifest_hex = parse_sha256_digest(info.get("manifestDigest"), "manifestDigest")
    rootfs_hex = parse_sha256_digest(info.get("rootfsDigest"), "rootfsDigest")
    snapshot = cache_snapshot(store)
    refs_rel = "images/refs.json"
    manifest_rel = f"images/manifests/sha256/{manifest_hex}.json"
    blob_rel = f"images/blobs/sha256/{rootfs_hex}"
    require(
        set(snapshot) == {refs_rel, manifest_rel, blob_rel},
        f"unexpected cache files: {sorted(snapshot)!r}",
    )
    refs_path = store / refs_rel
    manifest_path = store / manifest_rel
    blob_path = store / blob_rel
    refs_bytes = refs_path.read_bytes()
    manifest_bytes = manifest_path.read_bytes()
    blob_bytes = blob_path.read_bytes()
    require(len(refs_bytes) <= MAX_IMAGE_REFS_BYTES, "refs.json exceeds bound")
    require(
        len(manifest_bytes) <= MAX_IMAGE_MANIFEST_BYTES,
        "manifest exceeds bound",
    )
    require(
        0 < len(blob_bytes) <= MAX_ENCODED_FILESYSTEM_BYTES,
        "blob exceeds bound",
    )
    try:
        refs_doc = json.loads(refs_bytes.decode("utf-8"))
        manifest_doc = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"cache JSON invalid: {err}") from err
    require(
        refs_doc
        == {
            "format": 1,
            "refs": [{"reference": TEMPLATE_REFERENCE, "digest": f"sha256:{manifest_hex}"}],
        },
        f"refs.json content mismatch: {refs_doc!r}",
    )
    require(
        manifest_doc
        == {
            "format": 1,
            "architecture": "linux/arm64",
            "rootfs": f"sha256:{rootfs_hex}",
            "provenance": {"source": "rootfs"},
        },
        f"manifest content mismatch: {manifest_doc!r}",
    )
    manifest_sha = sha256_bytes(manifest_bytes)
    blob_sha = sha256_bytes(blob_bytes)
    require(manifest_sha == manifest_hex, "manifest SHA-256 digest mismatch")
    require(blob_sha == rootfs_hex, "rootfs blob SHA-256 digest mismatch")
    require(
        len(blob_bytes) >= 10 and blob_bytes[:8] == b"DINOEFS\x00",
        "rootfs blob is not DINOEFS",
    )
    blob_version = struct.unpack_from("<H", blob_bytes, 8)[0]
    require(blob_version == 3, f"rootfs blob version {blob_version} != 3")
    return {
        "refsBytes": len(refs_bytes),
        "refsSha256": sha256_bytes(refs_bytes),
        "manifestBytes": len(manifest_bytes),
        "manifestSha256": manifest_sha,
        "blobBytes": len(blob_bytes),
        "blobSha256": blob_sha,
        "totalBytes": len(refs_bytes) + len(manifest_bytes) + len(blob_bytes),
        "refCount": len(refs_doc["refs"]),
        "refsValid": True,
        "digestsVerified": True,
        "blobVersion": blob_version,
        "unchanged": True,
    }


def sandbox_fs_meta(store: Path, name: str) -> dict:
    path = store / "sandboxes" / name / "fs.dinoefs"
    require(path.is_file(), f"missing sandbox filesystem for {name}")
    return {"fsSha256": sha256_file(path), "fsBytes": path.stat().st_size}


def sandbox_record(
    proc: subprocess.CompletedProcess[bytes],
    elapsed_ms: float,
    command: str,
    result: dict,
    fs: dict,
) -> dict:
    return {
        "command": command,
        "durationsMs": [elapsed_ms],
        "summary": h.summarize_durations([elapsed_ms]),
        "exitCode": proc.returncode,
        "stderr": proc.stderr.decode("utf-8"),
        "sandbox": result["name"],
        "seed": result["seed"],
        "snapshots": result["snapshots"],
        **fs,
    }


def mcp_sandbox_record(elapsed_ms: float, command: str, result: dict, fs: dict) -> dict:
    return {
        "command": command,
        "durationsMs": [elapsed_ms],
        "summary": h.summarize_durations([elapsed_ms]),
        "sandbox": result["name"],
        "seed": result["seed"],
        "snapshots": result["snapshots"],
        **fs,
    }


def cli_default_max_steps() -> int:
    proc = run_cmd([str(DINOE), "exec", "--help"], timeout=30)
    require(proc.returncode == 0, f"dinoe exec --help failed: {proc.stderr[:300]!r}")
    require(proc.stderr == b"", "dinoe exec --help wrote stderr")
    text = proc.stdout.decode("utf-8")
    match = re.search(r"--max-steps\b[^\n]*\[default:\s*([0-9]+)\]", text)
    require(match is not None, "cannot find exec --max-steps default in help")
    assert match is not None
    return int(match.group(1))


def run_cli_rejection(
    store: Path,
    name: str,
    image: str,
    command: str,
    expected_kind: str,
    expected_message: str,
    expected_hint: str,
) -> dict:
    proc = run_cmd(
        [str(DINOE), "--store", str(store), "create", name, "--image", image, "--json"]
    )
    require(proc.returncode == 1, f"CLI rejection {name} exited {proc.returncode}")
    require(proc.stderr == b"", f"CLI rejection {name} wrote stderr")
    try:
        report = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"CLI rejection {name} emitted invalid JSON: {err}") from err
    require(isinstance(report, dict), f"CLI rejection {name} must be an object")
    error = report.get("error")
    require(
        report.get("status") == "error" and isinstance(error, dict),
        f"CLI rejection {name} report mismatch: {report!r}",
    )
    assert isinstance(error, dict)
    require(error.get("kind") == expected_kind, f"CLI rejection {name} kind: {error!r}")
    require(
        error.get("message") == expected_message,
        f"CLI rejection {name} message: {error!r}",
    )
    require(error.get("hint") == expected_hint, f"CLI rejection {name} hint: {error!r}")
    created = (store / "sandboxes" / name).exists()
    require(not created, f"CLI rejection {name} created a sandbox")
    return {
        "command": command,
        "exitCode": proc.returncode,
        "stderr": proc.stderr.decode("utf-8"),
        "status": report["status"],
        "errorKind": error["kind"],
        "message": error["message"],
        "hint": error["hint"],
        "sandboxCreated": created,
    }


def run_cli_cache(
    work: Path,
    store: Path,
    rootfs: Path,
) -> tuple[dict, dict]:
    store_str = str(store)
    dinoe = str(DINOE)

    pull_proc, pull_ms = timed_run(
        [
            dinoe,
            "--store",
            store_str,
            "pull",
            "py:3.11",
            "--rootfs",
            str(rootfs),
            "--json",
        ]
    )
    info = require_ok_json(pull_proc, "dinoe pull --rootfs")
    require(
        info.get("reference") == TEMPLATE_REFERENCE,
        f"pull reference mismatch: {info!r}",
    )
    cache = inspect_cache(store, info)
    cache_before = cache_snapshot(store)
    pull = {
        "command": CLI_PULL_COMMAND,
        "durationsMs": [pull_ms],
        "summary": h.summarize_durations([pull_ms]),
        "exitCode": pull_proc.returncode,
        "stderr": pull_proc.stderr.decode("utf-8"),
        "info": info,
    }

    create_proc, create_ms = timed_run(
        [dinoe, "--store", store_str, "create", "cli-py", "--image", "py:3.11", "--json"]
    )
    create_result = require_ok_json(create_proc, "dinoe create --image")
    create_fs = sandbox_fs_meta(store, "cli-py")
    require(
        create_fs["fsSha256"] == info["rootfsDigest"][len("sha256:") :]
        and create_fs["fsBytes"] == cache["blobBytes"],
        "CLI cached create filesystem does not equal the cached rootfs blob",
    )
    create_base = sandbox_record(
        create_proc, create_ms, CLI_BASE_COMMAND, create_result, create_fs
    )

    overlay_file = work / "overlay-m4b1.txt"
    overlay_file.write_bytes(OVERLAY_CONTENT.encode("utf-8"))
    os.chmod(overlay_file, 0o644)
    overlay_proc, overlay_ms = timed_run(
        [
            dinoe,
            "--store",
            store_str,
            "create",
            "cli-overlay",
            "--image",
            "py:3.11",
            "--dir",
            "/opt/m4b1-dir",
            "--file",
            f"/etc/m4b1={overlay_file}",
            "--symlink",
            "/opt/m4b1-link=/etc/m4b1",
            "--json",
        ]
    )
    overlay_result = require_ok_json(overlay_proc, "dinoe create --image overlay")
    overlay_fs = sandbox_fs_meta(store, "cli-overlay")
    require(
        overlay_fs["fsSha256"] != cache["blobSha256"]
        and overlay_fs["fsBytes"] != cache["blobBytes"],
        "CLI overlay filesystem unexpectedly equals the cached blob",
    )
    create_overlay = sandbox_record(
        overlay_proc, overlay_ms, CLI_OVERLAY_COMMAND, overlay_result, overlay_fs
    )

    exec_cmd = [
        dinoe,
        "--store",
        store_str,
        "exec",
        "--json",
        "cli-py",
        "/usr/local/bin/python3",
        "--",
        "-S",
        "-c",
        TEMPLATE_SOURCE,
    ]
    # Run once on the pristine sandbox: `exec` persists Python bytecode writes,
    # so a second run in the same sandbox executes fewer startup steps.
    exec_proc, exec_ms = timed_run(exec_cmd, timeout=600)
    report = require_ok_json(exec_proc, "dinoe exec python3")
    require(
        report.get("status") == "exited"
        and report.get("exitCode") == 0
        and report.get("fault") is None,
        f"CLI Python exec status mismatch: {report!r}",
    )
    unsupported = report.get("unsupportedSyscalls")
    require(unsupported == [], f"CLI Python unsupported syscalls: {unsupported!r}")
    stdout = decode_b64_utf8(report.get("stdout"), "CLI Python stdout")
    stderr = decode_b64_utf8(report.get("stderr"), "CLI Python stderr")
    require(stdout == TEMPLATE_STDOUT, f"CLI Python stdout mismatch: {stdout!r}")
    require(stderr == "", f"CLI Python stderr mismatch: {stderr!r}")
    steps = report.get("steps")
    require(is_int(steps) and steps > 0, f"CLI Python steps: {steps!r}")
    default_max_steps = cli_default_max_steps()
    exec_python = {
        "command": CLI_EXEC_COMMAND,
        "durationsMs": [exec_ms],
        "summary": h.summarize_durations([exec_ms]),
        "exitCode": exec_proc.returncode,
        "stderr": exec_proc.stderr.decode("utf-8"),
        "status": report["status"],
        "guestExitCode": report["exitCode"],
        "stdout": stdout,
        "stderrOutput": stderr,
        "steps": steps,
        "unsupportedSyscalls": unsupported,
        "defaultMaxSteps": default_max_steps,
    }

    rejections = {
        "missingImage": run_cli_rejection(
            store,
            "cli-missing",
            MISSING_IMAGE,
            CLI_MISSING_COMMAND,
            "not_found",
            CLI_MISSING_MESSAGE,
            CLI_MISSING_HINT,
        ),
        "invalidImage": run_cli_rejection(
            store,
            "cli-invalid",
            INVALID_IMAGE,
            CLI_INVALID_COMMAND,
            "invalid_input",
            RUST_INVALID_MESSAGE,
            CLI_INVALID_HINT,
        ),
    }

    cli = {
        "pull": pull,
        "cache": cache,
        "createBase": create_base,
        "createOverlay": create_overlay,
        "execPython": exec_python,
        "rejections": rejections,
    }
    return cli, cache_before


class McpClient:
    def __init__(self, argv: list[str]) -> None:
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=ROOT,
            bufsize=0,
        )
        self._buffer = b""
        self._next_id = 0
        self._closed = False

    def _read_line(self, timeout: float = 120.0) -> bytes:
        deadline = time.monotonic() + timeout
        while b"\n" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("timed out waiting for MCP response")
            assert self.proc.stdout is not None
            ready, _, _ = select.select([self.proc.stdout], [], [], remaining)
            if not ready:
                raise RuntimeError("timed out waiting for MCP response")
            chunk = os.read(self.proc.stdout.fileno(), 65_536)
            if not chunk:
                raise RuntimeError("MCP server closed stdout unexpectedly")
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        require(
            len(line) <= MAX_MCP_LINE_BYTES,
            "MCP response exceeds 32 MiB line bound",
        )
        return line

    def _send(self, message: dict) -> None:
        require(self.proc.stdin is not None, "MCP stdin closed")
        data = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        view = memoryview(data)
        while view:
            written = self.proc.stdin.write(view)
            if written is None or written <= 0:
                raise RuntimeError("MCP stdin write made no progress")
            view = view[written:]
        self.proc.stdin.flush()

    def notify(self, method: str, params: dict | None = None) -> None:
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        request_id = self._next_id
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)
        raw = self._read_line()
        try:
            response = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            raise RuntimeError(f"invalid MCP JSON response: {err}") from err
        require(isinstance(response, dict), "MCP response must be an object")
        require(
            response.get("jsonrpc") == "2.0" and response.get("id") == request_id,
            f"MCP response id mismatch: {response!r}",
        )
        require(
            "error" not in response,
            f"MCP {method} returned JSON-RPC error: {response.get('error')!r}",
        )
        result = response.get("result")
        require(isinstance(result, dict), f"MCP {method} result must be an object")
        return result

    def tool(self, name: str, arguments: dict) -> tuple[dict | None, bool, str]:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        is_error = result.get("isError")
        require(isinstance(is_error, bool), f"MCP {name} isError missing")
        content = result.get("content")
        require(
            isinstance(content, list)
            and bool(content)
            and isinstance(content[0], dict)
            and isinstance(content[0].get("text"), str),
            f"MCP {name} content text missing",
        )
        text = content[0]["text"]
        if is_error:
            return None, True, text
        structured = result.get("structuredContent")
        require(isinstance(structured, dict), f"MCP {name} structuredContent missing")
        try:
            parsed_text = json.loads(text)
        except json.JSONDecodeError as err:
            raise RuntimeError(f"MCP {name} text content is not JSON: {err}") from err
        require(parsed_text == structured, f"MCP {name} text/structuredContent mismatch")
        return structured, False, text

    def close(self) -> tuple[int, bytes]:
        if self._closed:
            return self.proc.returncode or 0, b""
        self._closed = True
        if self.proc.stdin is not None:
            self.proc.stdin.close()
        try:
            returncode = self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
            raise RuntimeError("MCP server did not exit after stdin close") from None
        stderr = self.proc.stderr.read() if self.proc.stderr is not None else b""
        return returncode, stderr

    def ensure_stopped(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass


def mcp_ok(client: McpClient, name: str, arguments: dict) -> dict:
    structured, is_error, text = client.tool(name, arguments)
    require(not is_error, f"MCP {name} failed: {text}")
    assert structured is not None
    return structured


def mcp_error(client: McpClient, name: str, arguments: dict) -> str:
    structured, is_error, text = client.tool(name, arguments)
    require(is_error, f"MCP {name} unexpectedly succeeded: {structured!r}")
    return text


def run_mcp_access(store: Path, info: dict, cache: dict) -> dict:
    client = McpClient([str(DINOE), "--store", str(store), "mcp"])
    try:
        init = client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "m4b1-evidence", "version": "1.0"},
            },
        )
        require(
            init.get("protocolVersion") == "2025-06-18"
            and init.get("serverInfo", {}).get("name") == "dinoe",
            f"MCP initialize mismatch: {init!r}",
        )
        client.notify("notifications/initialized")
        tools_result = client.request("tools/list", {})
        tools = tools_result.get("tools")
        require(isinstance(tools, list), "MCP tools/list result missing tools")
        require(
            len(tools) == h.EXPECTED_MCP_TOOL_COUNT,
            f"MCP exposed {len(tools)} tools, expected {h.EXPECTED_MCP_TOOL_COUNT}",
        )
        names = [tool.get("name") for tool in tools if isinstance(tool, dict)]
        require("image_ls" in names, "MCP tools/list missing image_ls")
        exec_tool = next(
            (tool for tool in tools if isinstance(tool, dict) and tool.get("name") == "sandbox_exec"),
            None,
        )
        require(isinstance(exec_tool, dict), "MCP tools/list missing sandbox_exec")
        assert isinstance(exec_tool, dict)
        schema = exec_tool.get("inputSchema", {})
        require(isinstance(schema, dict), "MCP sandbox_exec inputSchema missing")
        max_steps = schema.get("properties", {}).get("maxSteps", {}).get("maximum")
        require(
            is_int(max_steps) and max_steps == h.EXPECTED_TEMPLATE_BUDGET,
            f"MCP sandbox_exec maxSteps schema maximum mismatch: {max_steps!r}",
        )

        ls_durations: list[float] = []
        images: list = []
        for _ in range(RUNS):
            start = time.perf_counter_ns()
            listed = mcp_ok(client, "image_ls", {})
            elapsed = round((time.perf_counter_ns() - start) / 1_000_000, 4)
            require(
                isinstance(listed.get("images"), list),
                f"MCP image_ls images missing: {listed!r}",
            )
            images = listed["images"]
            ls_durations.append(elapsed)
        require(images == [info], f"MCP image_ls mismatch: {images!r}")
        image_ls = {
            "command": MCP_IMAGE_LS_COMMAND,
            "durationsMs": ls_durations,
            "summary": h.summarize_durations(ls_durations),
            "images": images,
        }

        start = time.perf_counter_ns()
        created_base = mcp_ok(
            client,
            "sandbox_create",
            {"name": "mcp-py", "image": "py:3.11"},
        )
        base_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
        require(
            created_base.get("name") == "mcp-py",
            f"MCP sandbox_create base mismatch: {created_base!r}",
        )
        base_fs = sandbox_fs_meta(store, "mcp-py")
        require(
            base_fs["fsSha256"] == cache["blobSha256"]
            and base_fs["fsBytes"] == cache["blobBytes"],
            "MCP cached create filesystem does not equal the cached rootfs blob",
        )
        create_base = mcp_sandbox_record(
            base_ms, MCP_BASE_COMMAND, created_base, base_fs
        )

        overlay_args = {
            "name": "mcp-overlay",
            "image": "py:3.11",
            "dirs": ["/opt/m4b1-dir"],
            "files": [{"path": "/etc/m4b1", "content": OVERLAY_CONTENT}],
            "symlinks": [{"path": "/opt/m4b1-link", "target": "/etc/m4b1"}],
        }
        start = time.perf_counter_ns()
        created_overlay = mcp_ok(client, "sandbox_create", overlay_args)
        overlay_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
        require(
            created_overlay.get("name") == "mcp-overlay",
            f"MCP sandbox_create overlay mismatch: {created_overlay!r}",
        )
        overlay_fs = sandbox_fs_meta(store, "mcp-overlay")
        require(
            overlay_fs["fsSha256"] != cache["blobSha256"]
            and overlay_fs["fsBytes"] != cache["blobBytes"],
            "MCP overlay filesystem unexpectedly equals the cached blob",
        )
        create_overlay = mcp_sandbox_record(
            overlay_ms, MCP_OVERLAY_COMMAND, created_overlay, overlay_fs
        )

        # Single pristine-sandbox run: `sandbox_exec` persists guest writes.
        start = time.perf_counter_ns()
        result = mcp_ok(
            client,
            "sandbox_exec",
            {
                "name": "mcp-py",
                "program": "/usr/local/bin/python3",
                "args": ["-S", "-c", TEMPLATE_SOURCE],
            },
        )
        exec_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
        require(
            result.get("sandbox") == "mcp-py"
            and result.get("status") == "exited"
            and result.get("exitCode") == 0
            and result.get("fault") is None,
            f"MCP sandbox_exec status mismatch: {result!r}",
        )
        require(
            result.get("unsupportedSyscalls") == [],
            f"MCP Python unsupported syscalls: {result.get('unsupportedSyscalls')!r}",
        )
        stdout = decode_b64_utf8(result.get("stdout"), "MCP Python stdout")
        stderr = decode_b64_utf8(result.get("stderr"), "MCP Python stderr")
        require(stdout == TEMPLATE_STDOUT, f"MCP Python stdout mismatch: {stdout!r}")
        require(stderr == "", f"MCP Python stderr mismatch: {stderr!r}")
        steps = result.get("steps")
        require(is_int(steps) and steps > 0, f"MCP Python steps: {steps!r}")
        exec_python = {
            "command": MCP_EXEC_COMMAND,
            "durationsMs": [exec_ms],
            "summary": h.summarize_durations([exec_ms]),
            "status": result["status"],
            "exitCode": result["exitCode"],
            "stdout": stdout,
            "stderrOutput": stderr,
            "steps": steps,
            "unsupportedSyscalls": result["unsupportedSyscalls"],
            "maxStepsSchemaMaximum": max_steps,
        }

        missing_args = {"name": "mcp-missing", "image": MISSING_IMAGE}
        missing_message = mcp_error(client, "sandbox_create", missing_args)
        require(
            missing_message == MCP_MISSING_MESSAGE,
            f"MCP missing image message mismatch: {missing_message!r}",
        )
        require(
            not (store / "sandboxes" / "mcp-missing").exists(),
            "MCP missing image created a sandbox",
        )
        invalid_args = {"name": "mcp-invalid", "image": INVALID_IMAGE}
        invalid_message = mcp_error(client, "sandbox_create", invalid_args)
        require(
            invalid_message == RUST_INVALID_MESSAGE,
            f"MCP invalid image message mismatch: {invalid_message!r}",
        )
        require(
            not (store / "sandboxes" / "mcp-invalid").exists(),
            "MCP invalid image created a sandbox",
        )

        returncode, stderr = client.close()
        require(returncode == 0, f"MCP server exited {returncode}: {stderr[:300]!r}")
        require(stderr == b"", f"MCP server wrote stderr: {stderr[:300]!r}")
    finally:
        client.ensure_stopped()

    return {
        "command": "dinoe --store <store> mcp",
        "toolCount": len(tools),
        "imageLs": image_ls,
        "createBase": create_base,
        "createOverlay": create_overlay,
        "execPython": exec_python,
        "rejections": {
            "missingImage": {
                "tool": "sandbox_create",
                "arguments": missing_args,
                "isError": True,
                "message": missing_message,
                "sandboxCreated": False,
            },
            "invalidImage": {
                "tool": "sandbox_create",
                "arguments": invalid_args,
                "isError": True,
                "message": invalid_message,
                "sandboxCreated": False,
            },
        },
    }


def run_ts_access(store: Path, info: dict, cache: dict) -> dict:
    require(shutil.which("bun") is not None, "bun was not found on PATH")
    proc = run_cmd(
        [
            "bun",
            str(TS_PROBE_PATH),
            "--store",
            str(store),
            "--image",
            "py:3.11",
        ],
        timeout=600,
    )
    require(
        proc.returncode == 0,
        f"TS probe failed ({proc.returncode}): {proc.stderr[:500]!r}",
    )
    require(proc.stderr == b"", f"TS probe wrote stderr: {proc.stderr[:500]!r}")
    try:
        results = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"TS probe emitted invalid JSON: {err}") from err
    require(isinstance(results, dict), "TS probe JSON must be an object")
    probe_cache = results.get("cache")
    probe_store = results.get("store")
    require(isinstance(probe_cache, dict), "TS probe cache section missing")
    require(isinstance(probe_store, dict), "TS probe store section missing")
    assert isinstance(probe_cache, dict)
    assert isinstance(probe_store, dict)

    def timing_section(raw: object, logical_command: str, what: str) -> dict:
        require(isinstance(raw, dict), f"TS probe {what} missing")
        assert isinstance(raw, dict)
        durations = raw.get("durationsMs")
        require(
            isinstance(durations, list) and bool(durations),
            f"TS probe {what} durations missing",
        )
        assert isinstance(durations, list)
        return {
            "command": logical_command,
            "durationsMs": durations,
            "summary": h.summarize_durations(durations),
        }

    list_raw = probe_cache.get("list")
    info_raw = probe_cache.get("info")
    get_raw = probe_cache.get("get")
    require(isinstance(list_raw, dict), "TS probe cache.list missing")
    require(isinstance(info_raw, dict), "TS probe cache.info missing")
    require(isinstance(get_raw, dict), "TS probe cache.get missing")
    assert isinstance(list_raw, dict)
    assert isinstance(info_raw, dict)
    assert isinstance(get_raw, dict)
    ts_cache = {
        "list": {
            **timing_section(list_raw, TS_LIST_COMMAND, "cache.list"),
            "images": list_raw.get("images"),
        },
        "info": {
            **timing_section(info_raw, TS_INFO_COMMAND, "cache.info"),
            "info": info_raw.get("info"),
        },
        "get": {
            **timing_section(get_raw, TS_GET_COMMAND, "cache.get"),
            "info": get_raw.get("info"),
            "bytes": get_raw.get("bytes"),
            "sha256": get_raw.get("sha256"),
        },
    }

    def ts_create(
        raw: object,
        logical_command: str,
        what: str,
        sandbox_name: str,
        *,
        verify_disk: bool,
    ) -> dict:
        require(isinstance(raw, dict), f"TS probe {what} missing")
        assert isinstance(raw, dict)
        sandbox = raw.get("sandbox")
        require(isinstance(sandbox, dict), f"TS probe {what}.sandbox missing")
        assert isinstance(sandbox, dict)
        probe_fs = {
            "fsSha256": raw.get("fsSha256"),
            "fsBytes": raw.get("fsBytes"),
        }
        if verify_disk:
            disk_fs = sandbox_fs_meta(store, sandbox_name)
            require(
                probe_fs == disk_fs,
                f"TS probe {what} filesystem fingerprint does not match disk",
            )
            fs = disk_fs
        else:
            # `store.exec` persists guest writes (Python bytecode caches) into
            # the base sandbox, so the pristine fingerprint is captured by the
            # probe immediately after creation.
            fs = probe_fs
        return {
            **timing_section(raw, logical_command, what),
            "sandbox": sandbox.get("name"),
            "seed": sandbox.get("seed"),
            "snapshots": sandbox.get("snapshots"),
            **fs,
        }

    create_base = ts_create(
        probe_store.get("createBase"),
        TS_BASE_COMMAND,
        "store.createBase",
        "ts-py",
        verify_disk=False,
    )
    create_overlay = ts_create(
        probe_store.get("createOverlay"),
        TS_OVERLAY_COMMAND,
        "store.createOverlay",
        "ts-overlay",
        verify_disk=True,
    )
    require(
        create_base["fsSha256"] == cache["blobSha256"]
        and create_base["fsBytes"] == cache["blobBytes"],
        "TS base create filesystem does not equal the cached rootfs blob",
    )
    require(
        create_overlay["fsSha256"] != cache["blobSha256"]
        and create_overlay["fsBytes"] != cache["blobBytes"],
        "TS overlay filesystem unexpectedly equals the cached blob",
    )

    exec_raw = probe_store.get("exec")
    budgets = probe_store.get("budgets")
    require(isinstance(exec_raw, dict), "TS probe store.exec missing")
    require(isinstance(budgets, dict), "TS probe store.budgets missing")
    assert isinstance(exec_raw, dict)
    assert isinstance(budgets, dict)
    stdout = decode_b64_utf8(exec_raw.get("stdoutBase64"), "TS Python stdout")
    stderr = decode_b64_utf8(exec_raw.get("stderrBase64"), "TS Python stderr")
    require(stdout == TEMPLATE_STDOUT, f"TS Python stdout mismatch: {stdout!r}")
    require(stderr == "", f"TS Python stderr mismatch: {stderr!r}")
    exec_python = {
        **timing_section(exec_raw, TS_EXEC_COMMAND, "store.exec"),
        "status": exec_raw.get("status"),
        "exitCode": exec_raw.get("exitCode"),
        "stdout": stdout,
        "stderrOutput": stderr,
        "steps": exec_raw.get("steps"),
        "unsupportedSyscalls": exec_raw.get("unsupportedSyscalls"),
        "templateDefaultMaxSteps": budgets.get("templateDefaultMaxSteps"),
        "coreDefaultMaxSteps": budgets.get("coreDefaultMaxSteps"),
    }

    rejections_raw = probe_store.get("rejections")
    require(isinstance(rejections_raw, dict), "TS probe store.rejections missing")
    assert isinstance(rejections_raw, dict)
    ts_rejections: dict[str, dict] = {}
    for key, sandbox_name, expected_message in (
        ("missingImage", "ts-missing", TS_MISSING_MESSAGE),
        ("invalidImage", "ts-invalid", TS_INVALID_MESSAGE),
    ):
        item = rejections_raw.get(key)
        require(isinstance(item, dict), f"TS probe rejection {key} missing")
        assert isinstance(item, dict)
        require(
            item.get("message") == expected_message,
            f"TS rejection {key} message mismatch: {item.get('message')!r}",
        )
        created = (store / "sandboxes" / sandbox_name).exists()
        require(not created, f"TS rejection {key} created a sandbox")
        ts_rejections[key] = {
            "operation": item.get("operation"),
            "message": item.get("message"),
            "sandboxCreated": created,
        }

    return {
        "command": TS_COMMAND,
        "exitCode": proc.returncode,
        "stderr": proc.stderr.decode("utf-8"),
        "cache": ts_cache,
        "createBase": create_base,
        "createOverlay": create_overlay,
        "execPython": exec_python,
        "rejections": ts_rejections,
    }


def derive_checks(
    cli: dict,
    mcp: dict,
    ts: dict,
    metadata: dict,
    no_host_paths: bool,
) -> dict:
    info = cli["pull"]["info"]
    cache = cli["cache"]
    rootfs_hex = info["rootfsDigest"][len("sha256:") :]
    manifest_hex = info["manifestDigest"][len("sha256:") :]
    template = metadata["template"]
    wasm = metadata["wasm"]
    embedded = wasm["embedded"]

    cache_read_only = (
        cache["unchanged"] is True
        and cache["refsValid"] is True
        and cache["digestsVerified"] is True
        and cache["blobVersion"] == 3
        and cache["refCount"] == 1
        and cache["refsBytes"] > 0
        and cache["manifestBytes"] > 0
        and cache["blobBytes"] > 0
        and cache["manifestSha256"] == manifest_hex
        and cache["blobSha256"] == rootfs_hex
        and cache["totalBytes"]
        == cache["refsBytes"] + cache["manifestBytes"] + cache["blobBytes"]
    )
    cli_parity = (
        template["reference"] == info["reference"]
        and template["architecture"] == info["architecture"]
        and template["provenance"] == info["provenance"]
        and template["manifest_digest"] == info["manifestDigest"]
        and template["rootfs_digest"] == info["rootfsDigest"]
        and cli["createBase"]["fsSha256"] == rootfs_hex
        and cli["createBase"]["fsSha256"] == cache["blobSha256"]
        and cli["createBase"]["fsBytes"] == cache["blobBytes"]
        and cli["execPython"]["defaultMaxSteps"] == h.EXPECTED_TEMPLATE_BUDGET
    )
    mcp_parity = (
        mcp["command"] == MCP_COMMAND
        and mcp["toolCount"] == h.EXPECTED_MCP_TOOL_COUNT
        and mcp["imageLs"]["images"] == [info]
        and mcp["createBase"]["fsSha256"] == rootfs_hex
        and mcp["createBase"]["fsSha256"] == cache["blobSha256"]
        and mcp["createBase"]["fsBytes"] == cache["blobBytes"]
        and mcp["execPython"]["maxStepsSchemaMaximum"] == h.EXPECTED_TEMPLATE_BUDGET
    )
    ts_parity = (
        ts["command"] == TS_COMMAND
        and ts["cache"]["list"]["images"] == [info]
        and ts["cache"]["info"]["info"] == info
        and ts["cache"]["get"]["info"] == info
        and ts["cache"]["get"]["bytes"] == cache["blobBytes"]
        and ts["cache"]["get"]["sha256"] == rootfs_hex
        and ts["createBase"]["fsSha256"] == rootfs_hex
        and ts["createBase"]["fsSha256"] == cache["blobSha256"]
        and ts["createBase"]["fsBytes"] == cache["blobBytes"]
        and ts["execPython"]["templateDefaultMaxSteps"]
        == h.EXPECTED_TEMPLATE_BUDGET
        and ts["execPython"]["coreDefaultMaxSteps"]
        == h.EXPECTED_CORE_DEFAULT_MAX_STEPS
    )
    cli_overlay = cli["createOverlay"]
    mcp_overlay = mcp["createOverlay"]
    ts_overlay = ts["createOverlay"]
    overlay_parity = (
        cli_overlay["fsSha256"]
        == mcp_overlay["fsSha256"]
        == ts_overlay["fsSha256"]
        and cli_overlay["fsBytes"]
        == mcp_overlay["fsBytes"]
        == ts_overlay["fsBytes"]
        and cli_overlay["fsSha256"] != rootfs_hex
        and cli_overlay["fsSha256"] != cache["blobSha256"]
        and cli_overlay["fsBytes"] != cache["blobBytes"]
    )

    def python_run_ok(run: dict, exit_key: str) -> bool:
        return (
            run["status"] == "exited"
            and run[exit_key] == 0
            and run["stdout"] == h.EXPECTED_TEMPLATE_STDOUT
            and run["stderrOutput"] == ""
            and run["unsupportedSyscalls"] == []
            and is_int(run["steps"])
            and run["steps"] > 0
        )

    cli_exec = cli["execPython"]
    mcp_exec = mcp["execPython"]
    ts_exec = ts["execPython"]
    template_python_parity = (
        python_run_ok(cli_exec, "guestExitCode")
        and python_run_ok(mcp_exec, "exitCode")
        and python_run_ok(ts_exec, "exitCode")
        and cli_exec["steps"] == mcp_exec["steps"] == ts_exec["steps"]
    )
    steps = cli_exec["steps"]
    template_budget = (
        cli_exec["defaultMaxSteps"] == h.EXPECTED_TEMPLATE_BUDGET
        and mcp_exec["maxStepsSchemaMaximum"] == h.EXPECTED_TEMPLATE_BUDGET
        and ts_exec["templateDefaultMaxSteps"] == h.EXPECTED_TEMPLATE_BUDGET
        and ts_exec["coreDefaultMaxSteps"] == h.EXPECTED_CORE_DEFAULT_MAX_STEPS
        and is_int(steps)
        and h.EXPECTED_CORE_DEFAULT_MAX_STEPS < steps <= h.EXPECTED_TEMPLATE_BUDGET
    )

    cli_rejections = cli["rejections"]
    mcp_rejections = mcp["rejections"]
    ts_rejections = ts["rejections"]
    invalid_rejected = (
        cli_rejections["missingImage"]["errorKind"] == "not_found"
        and cli_rejections["missingImage"]["message"] == CLI_MISSING_MESSAGE
        and cli_rejections["missingImage"]["hint"] == CLI_MISSING_HINT
        and cli_rejections["missingImage"]["sandboxCreated"] is False
        and cli_rejections["invalidImage"]["errorKind"] == "invalid_input"
        and cli_rejections["invalidImage"]["message"] == RUST_INVALID_MESSAGE
        and cli_rejections["invalidImage"]["hint"] == CLI_INVALID_HINT
        and cli_rejections["invalidImage"]["sandboxCreated"] is False
        and mcp_rejections["missingImage"]["isError"] is True
        and mcp_rejections["missingImage"]["message"] == MCP_MISSING_MESSAGE
        and mcp_rejections["missingImage"]["sandboxCreated"] is False
        and mcp_rejections["invalidImage"]["isError"] is True
        and mcp_rejections["invalidImage"]["message"] == RUST_INVALID_MESSAGE
        and mcp_rejections["invalidImage"]["sandboxCreated"] is False
        and ts_rejections["missingImage"]["message"] == TS_MISSING_MESSAGE
        and ts_rejections["missingImage"]["sandboxCreated"] is False
        and ts_rejections["invalidImage"]["message"] == TS_INVALID_MESSAGE
        and ts_rejections["invalidImage"]["sandboxCreated"] is False
    )
    abi_surface = (
        wasm["abi"] == h.EXPECTED_ABI
        and wasm["imports"] == h.EXPECTED_IMPORTS
        and wasm["exports"] == h.EXPECTED_EXPORTS
        and wasm["functions"] == h.EXPECTED_FUNCTIONS
        and embedded["matches_release"] is True
        and embedded["module_sha256"] == wasm["sha256"]
        and embedded["module_bytes"] == wasm["bytes"]
        and embedded["constants_sha256"] == wasm["sha256"]
        and embedded["constants_bytes"] == wasm["bytes"]
        and embedded["sdk_wasm_sha256"] == wasm["sha256"]
        and embedded["sdk_wasm_bytes"] == wasm["bytes"]
    )
    return {
        "cacheReadOnly": cache_read_only,
        "cliCacheParity": cli_parity,
        "mcpImageParity": mcp_parity,
        "tsImageParity": ts_parity,
        "overlayParity": overlay_parity,
        "templatePythonParity": template_python_parity,
        "templateBudget": template_budget,
        "invalidRejected": invalid_rejected,
        "noHostPaths": no_host_paths,
        "abiSurface": abi_surface,
    }


def main() -> int:
    require(DINOE.is_file(), f"missing release binary {DINOE}")
    require(WASM.is_file(), f"missing release WASM {WASM}")
    require(ECHO.is_file(), f"missing echo fixture {ECHO}")
    require(ABI_FIXTURE.is_file(), f"missing abi fixture {ABI_FIXTURE}")
    require(ABI_SCRIPT.is_file(), f"missing ABI checker {ABI_SCRIPT}")
    require(TS_PROBE_PATH.is_file(), f"missing TS probe {TS_PROBE_PATH}")
    require(HARNESS_PATH.is_file(), f"missing harness {HARNESS_PATH}")

    head, dirty = git_state()
    require(not dirty, "working tree must be clean for benchmark evidence")
    version_proc = run_cmd([str(DINOE), "--version"])
    require(
        version_proc.returncode == 0,
        f"dinoe --version failed: {version_proc.stderr[:300]!r}",
    )
    version = version_proc.stdout.decode("utf-8").strip()
    require(
        version == h.EXPECTED_VERSION,
        f"version mismatch: {version!r}, expected {h.EXPECTED_VERSION!r}",
    )

    release_wasm_bytes = WASM.read_bytes()
    release_wasm_sha256 = sha256_bytes(release_wasm_bytes)
    wasm_info = inspect_wasm(WASM)
    embedded_wasm = inspect_embedded_wasm(release_wasm_bytes, release_wasm_sha256)
    require(
        embedded_wasm["matches_release"] is True,
        f"TS SDK embedded WASM does not match release WASM: {embedded_wasm!r}",
    )

    phase2 = ROOT / "target" / "phase2"
    phase2.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="m4b1-raw-", dir=phase2))
    try:
        rootfs = build_rootfs(work / "rootfs")
        store = work / "store"

        cli, cache_before = run_cli_cache(work, store, rootfs)
        info = cli["pull"]["info"]
        cache = cli["cache"]
        mcp = run_mcp_access(store, info, cache)
        ts = run_ts_access(store, info, cache)
        cache_after = cache_snapshot(store)
        cache["unchanged"] = cache_before == cache_after
        require(cache["unchanged"], "image cache was modified by cached-template consumers")

        metadata = {
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "host": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "cpu_brand": cpu_brand(),
            },
            "git_head": head,
            "git_dirty": False,
            "dinoe": {
                "version": version,
                "sha256": sha256_file(DINOE),
                "bytes": DINOE.stat().st_size,
            },
            "wasm": {
                "sha256": release_wasm_sha256,
                "bytes": len(release_wasm_bytes),
                "abi": wasm_info["abi"],
                "imports": wasm_info["imports"],
                "exports": wasm_info["exports"],
                "functions": wasm_info["functions"],
                "embedded": embedded_wasm,
            },
            "echo_fixture": file_meta(ECHO, "guest/fixtures/echo.elf"),
            "abi_fixture": file_meta(ABI_FIXTURE, "guest/fixtures/abi.elf"),
            "abi_script": file_meta(ABI_SCRIPT, "scripts/check-wasm-abi.py"),
            "script": file_meta(SCRIPT_PATH, "bench/run_m4b1_template_access.py"),
            "harness": file_meta(HARNESS_PATH, "bench/m4b1_harness.py"),
            "ts_probe": file_meta(TS_PROBE_PATH, "bench/m4b1_ts_probe.ts"),
            "template": {
                "source": DOCKER_IMAGE,
                "repo_digest": REPO_DIGEST,
                "reference": info["reference"],
                "manifest_digest": info["manifestDigest"],
                "rootfs_digest": info["rootfsDigest"],
                "architecture": info["architecture"],
                "provenance": info["provenance"],
            },
        }
        payload_sections = {
            "metadata": metadata,
            "cliCache": cli,
            "mcpAccess": mcp,
            "tsAccess": ts,
        }
        serialized_sections = json.dumps(payload_sections, ensure_ascii=False)
        runtime_paths = {
            str(work),
            str(rootfs),
            str(store),
            str(work / "overlay-m4b1.txt"),
            str(ROOT),
            str(Path.home()),
            tempfile.gettempdir(),
        }
        leaked_fragments = h.find_host_path_fragments(serialized_sections)
        leaked_runtime = sorted(
            path for path in runtime_paths if path and path in serialized_sections
        )
        no_host_paths = not leaked_fragments and not leaked_runtime
        require(
            no_host_paths,
            "payload leaks host paths: "
            f"fragments={leaked_fragments} runtime={leaked_runtime}",
        )
        checks = derive_checks(cli, mcp, ts, metadata, no_host_paths)
        payload = {**payload_sections, "checks": checks}
        serialized = json.dumps(payload, ensure_ascii=False)
        final_fragments = h.find_host_path_fragments(serialized)
        final_runtime = sorted(
            path for path in runtime_paths if path and path in serialized
        )
        require(
            not final_fragments and not final_runtime,
            f"payload leaks host paths: fragments={final_fragments} runtime={final_runtime}",
        )
        h.validate_payload(payload)
        RAW.parent.mkdir(parents=True, exist_ok=True)
        RAW.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {RAW.relative_to(ROOT)}")
        print(
            "steps={} cli_pull_median_ms={:.3f} cli_exec_median_ms={:.3f} "
            "mcp_exec_median_ms={:.3f} ts_exec_median_ms={:.3f}".format(
                cli["execPython"]["steps"],
                cli["pull"]["summary"]["medianMs"],
                cli["execPython"]["summary"]["medianMs"],
                mcp["execPython"]["summary"]["medianMs"],
                ts["execPython"]["summary"]["medianMs"],
            )
        )
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as err:  # noqa: BLE001 - benchmark CLI error boundary
        print(f"m4b1 benchmark failed: {err}", file=sys.stderr)
        raise SystemExit(1)
