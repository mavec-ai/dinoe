#!/usr/bin/env python3
"""Measure M4a3 live `.dinoesnap` artifact parity across CLI, TS/WASM and MCP.

Requires a clean git tree, release `target/release/dinoe` reporting
`dinoe 0.20.0`, release `target/wasm32-unknown-unknown/release/dinoe_wasm.wasm`
with ABI 11 (0 imports, 82 exports = 79 functions + memory + 2 globals), the
built TypeScript SDK embedded module, and Bun. Writes raw evidence to
`bench/results/raw/m4a3_live_snapshot.json` only after every check passes.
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
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
RAW = BENCH / "results" / "raw" / "m4a3_live_snapshot.json"
HARNESS_PATH = BENCH / "m4a3_harness.py"
SCRIPT_PATH = BENCH / "run_m4a3_live_snapshot.py"
TS_PROBE_PATH = BENCH / "m4a3_ts_probe.ts"
ABI_SCRIPT = ROOT / "scripts" / "check-wasm-abi.py"
DINOE = ROOT / "target" / "release" / "dinoe"
WASM = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "dinoe_wasm.wasm"
SDK_WASM_GENERATED = ROOT / "sdk" / "typescript" / "src" / "wasm.generated.ts"
SDK_WASM = ROOT / "sdk" / "typescript" / "dinoe_wasm.wasm"
PTYTOOL = ROOT / "guest" / "fixtures" / "ptytool.elf"
ECHO = ROOT / "guest" / "fixtures" / "echo.elf"

CLI_RUNS = 3
MCP_RUNS = 3
MCP_CHUNK_BYTES = 512 * 1024
MAX_MCP_LINE_BYTES = 32 * 1024 * 1024

sys.path.insert(0, str(BENCH))
import m4a3_harness as h  # noqa: E402


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    input_bytes: bytes | None = None,
    timeout: int = 300,
) -> tuple[subprocess.CompletedProcess[bytes], float]:
    start = time.perf_counter_ns()
    proc = run_cmd(args, input_bytes=input_bytes, timeout=timeout)
    elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
    return proc, elapsed_ms


def require_ok_json(
    proc: subprocess.CompletedProcess[bytes],
    what: str,
) -> dict:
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


def sandbox_stats(store: Path, name: str) -> dict:
    base = store / "sandboxes" / name
    session = base / "session.dinoesnap"
    image = base / "fs.dinoefs"
    manifest = base / "meta.json"
    for path in (session, image, manifest):
        require(path.is_file(), f"missing sandbox state file for {name}: {path.name}")
    session_bytes = session.read_bytes()
    env = h.inspect_artifact_bytes(session_bytes)
    files = [path for path in base.rglob("*") if path.is_file()]
    return {
        "sessionBytes": len(session_bytes),
        "sessionSha256": env["sha256"],
        "imageBytes": image.stat().st_size,
        "manifestBytes": manifest.stat().st_size,
        "fileCount": len(files),
        "totalBytes": sum(path.stat().st_size for path in files),
    }


def list_sandbox_count(store: Path) -> int:
    proc = run_cmd([str(DINOE), "--store", str(store), "ls", "--json"])
    require(
        proc.returncode == 0 and proc.stderr == b"",
        f"dinoe ls failed: {proc.stderr[:300]!r}",
    )
    try:
        infos = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"dinoe ls emitted invalid JSON: {err}") from err
    require(isinstance(infos, list), "dinoe ls JSON must be a list")
    return len(infos)


def run_cli_workflow(
    work: Path,
    rootfs: Path,
    store: Path,
) -> tuple[dict, Path, bytes, dict, str]:
    store_str = str(store)
    dinoe = str(DINOE)

    create_proc, create_ms = timed_run(
        [dinoe, "--store", store_str, "create", "box", "--rootfs", str(rootfs), "--json"]
    )
    create_result = require_ok_json(create_proc, "dinoe create")
    require(create_result.get("name") == "box", f"create name: {create_result!r}")
    require(
        isinstance(create_result.get("seed"), str) and create_result["seed"].isdigit(),
        f"create seed: {create_result!r}",
    )
    require(create_result.get("snapshots") == [], f"create snapshots: {create_result!r}")
    create = {
        "command": "dinoe --store <store> create box --rootfs <rootfs> --json",
        "durationsMs": [create_ms],
        "summary": h.summarize_durations([create_ms]),
        "exitCode": create_proc.returncode,
        "stderr": create_proc.stderr.decode("utf-8"),
        "sandbox": create_result["name"],
        "seed": create_result["seed"],
        "snapshots": create_result["snapshots"],
    }

    shell_proc, shell_ms = timed_run(
        [dinoe, "--store", store_str, "shell", "box", "--rows", "24", "--cols", "80"],
        input_bytes=b"cli-ok\n\x1d",
    )
    require(
        shell_proc.returncode == 0,
        f"dinoe shell detach failed ({shell_proc.returncode}): {shell_proc.stderr[:300]!r}",
    )
    shell_stdout = shell_proc.stdout.decode("utf-8")
    shell_stderr = shell_proc.stderr.decode("utf-8")
    require(
        shell_stdout == h.EXPECTED_CLI_SHELL_STDOUT,
        f"shell detach stdout mismatch: {shell_stdout!r}",
    )
    require("detached" in shell_stderr, f"shell detach missing marker: {shell_stderr!r}")
    shell_detach = {
        "command": "dinoe --store <store> shell box --rows 24 --cols 80",
        "inputLabel": "cli-ok\\n<detach>",
        "durationsMs": [shell_ms],
        "summary": h.summarize_durations([shell_ms]),
        "exitCode": shell_proc.returncode,
        "stderr": shell_stderr,
        "detached": True,
        "stdout": shell_stdout,
    }

    stored_path = store / "sandboxes" / "box" / "session.dinoesnap"
    require(stored_path.is_file(), "shell detach did not write session.dinoesnap")
    stored_bytes = stored_path.read_bytes()
    stored_env = h.inspect_artifact_bytes(stored_bytes)

    artifact_path = work / "cli.dinoesnap"
    export_durations: list[float] = []
    export_report: dict | None = None
    export_exit_code = 0
    artifact_bytes = b""
    artifact_env: dict = {}
    for _ in range(CLI_RUNS):
        export_proc, export_ms = timed_run(
            [
                dinoe,
                "--store",
                store_str,
                "snapshot",
                "export",
                "box",
                str(artifact_path),
                "--force",
                "--json",
            ]
        )
        export_report = require_ok_json(export_proc, "dinoe snapshot export")
        export_exit_code = export_proc.returncode
        export_durations.append(export_ms)
        artifact_bytes = artifact_path.read_bytes()
        artifact_env = h.inspect_artifact_bytes(artifact_bytes)
        require(artifact_bytes == stored_bytes, "exported artifact must equal stored session")
        require(
            export_report.get("sandbox") == "box"
            and export_report.get("formatVersion") == artifact_env["formatVersion"]
            and export_report.get("kind") == artifact_env["kind"]
            and export_report.get("snapshotVersion") == artifact_env["snapshotVersion"]
            and export_report.get("snapshotBytes") == artifact_env["snapshotBytes"]
            and export_report.get("artifactBytes") == artifact_env["artifactBytes"]
            and export_report.get("sha256") == artifact_env["sha256"],
            f"snapshot export report mismatch: {export_report!r}",
        )
    assert export_report is not None
    artifact = {
        "label": "<tmp>/cli.dinoesnap",
        **artifact_env,
        "storedSessionBytes": len(stored_bytes),
        "storedSessionSha256": stored_env["sha256"],
    }
    export = {
        "command": (
            "dinoe --store <store> snapshot export box <tmp>/cli.dinoesnap --force --json"
        ),
        "durationsMs": export_durations,
        "summary": h.summarize_durations(export_durations),
        "exitCode": export_exit_code,
        "stderr": "",
        "sandbox": export_report["sandbox"],
        "formatVersion": export_report["formatVersion"],
        "kind": export_report["kind"],
        "snapshotVersion": export_report["snapshotVersion"],
        "snapshotBytes": export_report["snapshotBytes"],
        "artifactBytes": export_report["artifactBytes"],
        "sha256": export_report["sha256"],
    }

    inspect_durations: list[float] = []
    inspect_report: dict | None = None
    inspect_exit_code = 0
    for _ in range(CLI_RUNS):
        inspect_proc, inspect_ms = timed_run(
            [dinoe, "snapshot", "inspect", str(artifact_path), "--json"]
        )
        inspect_report = require_ok_json(inspect_proc, "dinoe snapshot inspect")
        inspect_exit_code = inspect_proc.returncode
        inspect_durations.append(inspect_ms)
        require(
            inspect_report.get("formatVersion") == artifact_env["formatVersion"]
            and inspect_report.get("kind") == artifact_env["kind"]
            and inspect_report.get("snapshotVersion") == artifact_env["snapshotVersion"]
            and inspect_report.get("snapshotBytes") == artifact_env["snapshotBytes"]
            and inspect_report.get("artifactBytes") == artifact_env["artifactBytes"]
            and inspect_report.get("sha256") == artifact_env["sha256"]
            and inspect_report.get("authenticated") is False,
            f"snapshot inspect report mismatch: {inspect_report!r}",
        )
    assert inspect_report is not None
    inspect = {
        "command": "dinoe snapshot inspect <tmp>/cli.dinoesnap --json",
        "durationsMs": inspect_durations,
        "summary": h.summarize_durations(inspect_durations),
        "exitCode": inspect_exit_code,
        "stderr": "",
        "formatVersion": inspect_report["formatVersion"],
        "kind": inspect_report["kind"],
        "snapshotVersion": inspect_report["snapshotVersion"],
        "snapshotBytes": inspect_report["snapshotBytes"],
        "artifactBytes": inspect_report["artifactBytes"],
        "sha256": inspect_report["sha256"],
        "authenticated": inspect_report["authenticated"],
    }

    restore_durations: list[float] = []
    restore_outputs: list[str] = []
    restore_exit_codes: list[int] = []
    for _ in range(CLI_RUNS):
        restore_proc, restore_ms = timed_run(
            [dinoe, "snapshot", "restore", str(artifact_path)],
            input_bytes=h.EXPECTED_TTY_INPUT.encode("utf-8"),
        )
        require(
            restore_proc.returncode == 0,
            f"snapshot restore failed ({restore_proc.returncode}): {restore_proc.stderr[:300]!r}",
        )
        require(restore_proc.stderr == b"", f"snapshot restore stderr: {restore_proc.stderr[:300]!r}")
        output = restore_proc.stdout.decode("utf-8")
        require(output == h.EXPECTED_TTY_OUTPUT, f"snapshot restore stdout: {output!r}")
        restore_durations.append(restore_ms)
        restore_outputs.append(output)
        restore_exit_codes.append(restore_proc.returncode)
    restore = {
        "command": "dinoe snapshot restore <tmp>/cli.dinoesnap",
        "input": h.EXPECTED_TTY_INPUT,
        "durationsMs": restore_durations,
        "summary": h.summarize_durations(restore_durations),
        "exitCode": restore_exit_codes[0],
        "exitCodes": restore_exit_codes,
        "stderr": "",
        "stdout": restore_outputs[0],
        "outputs": restore_outputs,
    }

    import_proc, import_ms = timed_run(
        [
            dinoe,
            "--store",
            store_str,
            "snapshot",
            "import",
            str(artifact_path),
            "imported",
            "--json",
        ]
    )
    import_report = require_ok_json(import_proc, "dinoe snapshot import")
    require(
        import_report.get("name") == "imported"
        and import_report.get("seed") == create_result["seed"]
        and import_report.get("snapshots") == [],
        f"snapshot import report mismatch: {import_report!r}",
    )
    imported_stats = sandbox_stats(store, "imported")
    require(
        imported_stats["sessionBytes"] == artifact_env["artifactBytes"]
        and imported_stats["sessionSha256"] == artifact_env["sha256"],
        "imported session does not match artifact",
    )
    imported_count = list_sandbox_count(store)
    require(imported_count == 2, f"unexpected sandbox count after import: {imported_count}")
    imported = {
        "command": (
            "dinoe --store <store> snapshot import <tmp>/cli.dinoesnap imported --json"
        ),
        "durationsMs": [import_ms],
        "summary": h.summarize_durations([import_ms]),
        "exitCode": import_proc.returncode,
        "stderr": import_proc.stderr.decode("utf-8"),
        "sandbox": import_report["name"],
        "seed": import_report["seed"],
        "snapshots": import_report["snapshots"],
        "sandboxCount": imported_count,
        **imported_stats,
    }

    source_before = sandbox_stats(store, "imported")
    fork_proc, fork_ms = timed_run(
        [
            dinoe,
            "--store",
            store_str,
            "snapshot",
            "fork",
            "imported",
            "forked",
            "--json",
        ]
    )
    fork_report = require_ok_json(fork_proc, "dinoe snapshot fork")
    require(
        fork_report.get("name") == "forked"
        and fork_report.get("seed") == create_result["seed"]
        and fork_report.get("snapshots") == [],
        f"snapshot fork report mismatch: {fork_report!r}",
    )
    source_after = sandbox_stats(store, "imported")
    require(source_before == source_after, "snapshot fork mutated source sandbox")
    forked_stats = sandbox_stats(store, "forked")
    require(
        forked_stats["sessionBytes"] == artifact_env["artifactBytes"]
        and forked_stats["sessionSha256"] == artifact_env["sha256"],
        "forked session does not match artifact",
    )
    forked_count = list_sandbox_count(store)
    require(forked_count == 3, f"unexpected sandbox count after fork: {forked_count}")
    fork = {
        "command": "dinoe --store <store> snapshot fork imported forked --json",
        "durationsMs": [fork_ms],
        "summary": h.summarize_durations([fork_ms]),
        "exitCode": fork_proc.returncode,
        "stderr": fork_proc.stderr.decode("utf-8"),
        "source": "imported",
        "sandbox": fork_report["name"],
        "seed": fork_report["seed"],
        "snapshots": fork_report["snapshots"],
        "sandboxCount": forked_count,
        **forked_stats,
        "sourceUnchanged": source_before == source_after,
        "sourceSessionSha256": source_after["sessionSha256"],
    }

    corrupt_bytes = bytearray(artifact_bytes)
    corrupt_bytes[-1] ^= 0xFF
    corrupt_path = work / "corrupt.dinoesnap"
    corrupt_path.write_bytes(bytes(corrupt_bytes))
    foreign_bytes = b"not a dinoe snapshot artifact" + b"\x00" * 64
    foreign_path = work / "foreign.dinoesnap"
    foreign_path.write_bytes(foreign_bytes)

    rejections = {
        "corrupt": run_inspect_rejection(
            corrupt_path,
            "<tmp>/corrupt.dinoesnap",
            h.EXPECTED_CORRUPT_MESSAGE,
        ),
        "foreign": run_inspect_rejection(
            foreign_path,
            "<tmp>/foreign.dinoesnap",
            h.EXPECTED_FOREIGN_MESSAGE,
        ),
    }

    cli = {
        "create": create,
        "shellDetach": shell_detach,
        "artifact": artifact,
        "inspect": inspect,
        "export": export,
        "restore": restore,
        "import": imported,
        "fork": fork,
        "rejections": rejections,
    }
    return cli, artifact_path, artifact_bytes, artifact_env, create_result["seed"]


def run_inspect_rejection(path: Path, label: str, expected_message: str) -> dict:
    proc = run_cmd([str(DINOE), "snapshot", "inspect", str(path), "--json"])
    require(
        proc.returncode == 1,
        f"snapshot inspect rejection {label} returned {proc.returncode}, expected 1",
    )
    require(proc.stderr == b"", f"snapshot inspect rejection {label} wrote stderr")
    try:
        report = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"snapshot inspect rejection {label} invalid JSON: {err}") from err
    require(isinstance(report, dict), f"snapshot inspect rejection {label} not object")
    error = report.get("error")
    require(isinstance(error, dict), f"snapshot inspect rejection {label} missing error")
    require(
        report.get("status") == "error"
        and error.get("kind") == "invalid_snapshot"
        and error.get("message") == expected_message,
        f"snapshot inspect rejection {label} mismatch: {report!r}",
    )
    return {
        "command": f"dinoe snapshot inspect {label} --json",
        "exitCode": proc.returncode,
        "stderr": "",
        "status": report["status"],
        "errorKind": error["kind"],
        "message": error["message"],
    }


def run_ts_probe(
    work: Path,
    artifact_path: Path,
    artifact_bytes: bytes,
    artifact_env: dict,
) -> tuple[dict, Path, dict, Path, dict]:
    require(shutil.which("bun") is not None, "bun was not found on PATH")
    results_path = work / "ts-results.json"
    final_path = work / "ts-final.dinoesnap"
    nontty_path = work / "ts-nontty.dinoesnap"
    proc = run_cmd(
        [
            "bun",
            str(TS_PROBE_PATH),
            "--artifact",
            str(artifact_path),
            "--echo",
            str(ECHO),
            "--out",
            str(results_path),
            "--out-artifact",
            str(final_path),
            "--out-nontty-artifact",
            str(nontty_path),
        ],
        timeout=180,
    )
    require(
        proc.returncode == 0,
        f"TS probe failed ({proc.returncode}): {proc.stderr[:500]!r}",
    )
    require(proc.stderr == b"", f"TS probe wrote stderr: {proc.stderr[:500]!r}")
    try:
        results = json.loads(results_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        raise RuntimeError(f"TS probe results unreadable: {err}") from err
    require(isinstance(results, dict), "TS probe results must be an object")
    require(
        results.get("cliArtifact")
        == {"bytes": artifact_env["artifactBytes"], "sha256": artifact_env["sha256"]},
        f"TS probe CLI artifact summary mismatch: {results.get('cliArtifact')!r}",
    )

    final_bytes = final_path.read_bytes()
    final_env = h.inspect_artifact_bytes(final_bytes)
    require(
        results.get("finalArtifact")
        == {"bytes": final_env["artifactBytes"], "sha256": final_env["sha256"]},
        f"TS probe final artifact mismatch: {results.get('finalArtifact')!r}",
    )
    nontty_bytes = nontty_path.read_bytes()
    nontty_env = h.inspect_artifact_bytes(nontty_bytes)
    nontty_probe = results.get("nonTty")
    require(isinstance(nontty_probe, dict), "TS probe nonTty must be an object")
    require(
        nontty_probe.get("artifact")
        == {"bytes": nontty_env["artifactBytes"], "sha256": nontty_env["sha256"]},
        f"TS probe non-tty artifact mismatch: {nontty_probe.get('artifact')!r}",
    )

    cli_nontty = run_cli_nontty_restore(nontty_path)
    non_tty = {
        "stdin": nontty_probe.get("stdin"),
        "artifact": {"label": "<tmp>/ts-nontty.dinoesnap", **nontty_env},
        "restoreByteEqual": nontty_probe.get("restoreByteEqual"),
        "resnapshotByteEqual": nontty_probe.get("resnapshotByteEqual"),
        "status": nontty_probe.get("status"),
        "exitCode": nontty_probe.get("exitCode"),
        "stdout": nontty_probe.get("stdout"),
        "stderr": nontty_probe.get("stderr"),
        "cliRestore": cli_nontty,
    }

    cli_reimport = run_cli_reimport_export(work, final_path, final_env)

    restore_durations = results.get("restoreDurationsMs")
    snapshot_durations = results.get("snapshotDurationsMs")
    fork_durations = results.get("forkDurationsMs")
    require(
        isinstance(restore_durations, list)
        and isinstance(snapshot_durations, list)
        and isinstance(fork_durations, list),
        "TS probe timing arrays missing",
    )
    forks = results.get("forks")
    require(isinstance(forks, dict), "TS probe forks missing")
    wasm_ts = {
        "probe": {
            "command": (
                "bun bench/m4a3_ts_probe.ts --artifact <tmp>/cli.dinoesnap "
                "--echo guest/fixtures/echo.elf --out <tmp>/ts-results.json "
                "--out-artifact <tmp>/ts-final.dinoesnap "
                "--out-nontty-artifact <tmp>/ts-nontty.dinoesnap"
            ),
            "exitCode": proc.returncode,
            "stderr": proc.stderr.decode("utf-8"),
        },
        "restore": {
            "durationsMs": restore_durations,
            "summary": h.summarize_durations(restore_durations),
            "byteEqual": results.get("restoredSnapshotByteEqual"),
            "snapshotBytes": results.get("restoredSnapshotBytes"),
            "snapshotSha256": results.get("restoredSnapshotSha256"),
        },
        "snapshot": {
            "durationsMs": snapshot_durations,
            "summary": h.summarize_durations(snapshot_durations),
            "bytes": results.get("restoredSnapshotBytes"),
            "sha256": results.get("restoredSnapshotSha256"),
            "byteEqual": results.get("restoredSnapshotByteEqual"),
        },
        "tty": results.get("tty"),
        "fork": {
            "durationsMs": fork_durations,
            "summary": h.summarize_durations(fork_durations),
            "baselineByteEqual": results.get("forkBaselineByteEqual"),
            "independent": results.get("forkIndependent"),
            "branchA": forks.get("a"),
            "branchB": forks.get("b"),
        },
        "invalidRestore": results.get("invalidRestore"),
        "finalArtifact": {"label": "<tmp>/ts-final.dinoesnap", **final_env},
        "nonTty": non_tty,
        "cliReimportExport": cli_reimport,
    }
    return wasm_ts, final_path, final_env, nontty_path, nontty_env


def run_cli_nontty_restore(nontty_path: Path) -> dict:
    durations: list[float] = []
    outputs: list[str] = []
    error_outputs: list[str] = []
    statuses: list[str] = []
    exit_codes: list[int] = []
    steps_list: list[int] = []
    for _ in range(CLI_RUNS):
        proc, elapsed_ms = timed_run(
            [str(DINOE), "snapshot", "restore", str(nontty_path), "--json"]
        )
        report = require_ok_json(proc, "dinoe snapshot restore --json")
        require(
            report.get("status") == "exited" and report.get("exitCode") == 0,
            f"non-tty restore status mismatch: {report!r}",
        )
        require(report.get("unsupportedSyscalls") == [], f"non-tty restore unsupported: {report!r}")
        require(report.get("fault") is None, f"non-tty restore fault: {report!r}")
        try:
            stdout = base64.b64decode(report["stdout"], validate=True).decode("utf-8")
            stderr = base64.b64decode(report["stderr"], validate=True).decode("utf-8")
        except (KeyError, ValueError, UnicodeDecodeError) as err:
            raise RuntimeError(f"non-tty restore base64 output invalid: {err}") from err
        require(stdout == h.EXPECTED_NONTY_OUTPUT, f"non-tty restore stdout: {stdout!r}")
        require(stderr == "", f"non-tty restore stderr: {stderr!r}")
        steps = report.get("steps")
        require(
            isinstance(steps, int) and not isinstance(steps, bool) and steps > 0,
            f"non-tty restore steps: {steps!r}",
        )
        durations.append(elapsed_ms)
        outputs.append(stdout)
        error_outputs.append(stderr)
        statuses.append(report["status"])
        exit_codes.append(report["exitCode"])
        steps_list.append(steps)
    require(
        len(set(steps_list)) == 1,
        f"non-tty restore steps not deterministic: {steps_list!r}",
    )
    return {
        "command": "dinoe snapshot restore <tmp>/ts-nontty.dinoesnap --json",
        "durationsMs": durations,
        "summary": h.summarize_durations(durations),
        "exitCode": 0,
        "exitCodes": exit_codes,
        "statuses": statuses,
        "steps": steps_list[0],
        "outputs": outputs,
        "errorOutputs": error_outputs,
        "stdout": outputs[0],
        "stderrOutput": error_outputs[0],
        "unsupportedSyscalls": [],
        "stderr": "",
    }


def run_cli_reimport_export(
    work: Path,
    final_path: Path,
    final_env: dict,
) -> dict:
    store = work / "store"
    store_str = str(store)
    dinoe = str(DINOE)
    final_bytes = final_path.read_bytes()

    import_proc, import_ms = timed_run(
        [
            dinoe,
            "--store",
            store_str,
            "snapshot",
            "import",
            str(final_path),
            "ts-imported",
            "--json",
        ]
    )
    import_report = require_ok_json(import_proc, "dinoe snapshot import ts-imported")
    create_seed = json.loads((store / "sandboxes" / "box" / "meta.json").read_text())["seed"]
    require(
        import_report.get("name") == "ts-imported"
        and import_report.get("seed") == create_seed
        and import_report.get("snapshots") == [],
        f"ts-imported report mismatch: {import_report!r}",
    )
    stored_session = store / "sandboxes" / "ts-imported" / "session.dinoesnap"
    require(stored_session.is_file(), "ts-imported did not store session.dinoesnap")
    stored_bytes = stored_session.read_bytes()
    require(stored_bytes == final_bytes, "ts-imported stored session bytes changed")
    stored_env = h.inspect_artifact_bytes(stored_bytes)
    require(
        stored_env["sha256"] == final_env["sha256"]
        and stored_env["artifactBytes"] == final_env["artifactBytes"],
        "ts-imported stored session metadata mismatch",
    )
    reimport = {
        "command": (
            "dinoe --store <store> snapshot import <tmp>/ts-final.dinoesnap ts-imported --json"
        ),
        "durationsMs": [import_ms],
        "summary": h.summarize_durations([import_ms]),
        "exitCode": import_proc.returncode,
        "stderr": import_proc.stderr.decode("utf-8"),
        "sandbox": import_report["name"],
        "seed": import_report["seed"],
        "snapshots": import_report["snapshots"],
        "sessionBytes": stored_env["artifactBytes"],
        "sessionSha256": stored_env["sha256"],
        "byteEqual": stored_bytes == final_bytes,
    }

    reexport_path = work / "ts-reexport.dinoesnap"
    export_proc, export_ms = timed_run(
        [
            dinoe,
            "--store",
            store_str,
            "snapshot",
            "export",
            "ts-imported",
            str(reexport_path),
            "--force",
            "--json",
        ]
    )
    export_report = require_ok_json(export_proc, "dinoe snapshot export ts-imported")
    exported_bytes = reexport_path.read_bytes()
    exported_env = h.inspect_artifact_bytes(exported_bytes)
    require(exported_bytes == final_bytes, "re-exported artifact bytes changed")
    require(
        export_report.get("sandbox") == "ts-imported"
        and export_report.get("formatVersion") == exported_env["formatVersion"]
        and export_report.get("kind") == exported_env["kind"]
        and export_report.get("snapshotVersion") == exported_env["snapshotVersion"]
        and export_report.get("snapshotBytes") == exported_env["snapshotBytes"]
        and export_report.get("artifactBytes") == exported_env["artifactBytes"]
        and export_report.get("sha256") == exported_env["sha256"]
        and exported_env["formatVersion"] == final_env["formatVersion"]
        and exported_env["kind"] == final_env["kind"]
        and exported_env["snapshotVersion"] == final_env["snapshotVersion"]
        and exported_env["snapshotBytes"] == final_env["snapshotBytes"]
        and exported_env["artifactBytes"] == final_env["artifactBytes"]
        and exported_env["sha256"] == final_env["sha256"],
        f"ts-imported export report mismatch: {export_report!r}",
    )
    reexport = {
        "command": (
            "dinoe --store <store> snapshot export ts-imported "
            "<tmp>/ts-reexport.dinoesnap --force --json"
        ),
        "durationsMs": [export_ms],
        "summary": h.summarize_durations([export_ms]),
        "exitCode": export_proc.returncode,
        "stderr": export_proc.stderr.decode("utf-8"),
        "sandbox": export_report["sandbox"],
        "formatVersion": export_report["formatVersion"],
        "kind": export_report["kind"],
        "snapshotVersion": export_report["snapshotVersion"],
        "snapshotBytes": export_report["snapshotBytes"],
        "artifactBytes": export_report["artifactBytes"],
        "sha256": export_report["sha256"],
        "exportedBytes": exported_env["artifactBytes"],
        "exportedSha256": exported_env["sha256"],
        "byteEqual": exported_bytes == final_bytes,
    }
    return {"import": reimport, "export": reexport}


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


def mcp_import_artifact(
    client: McpClient,
    data: bytes,
) -> tuple[dict, float, int]:
    chunks = [
        data[offset : offset + MCP_CHUNK_BYTES]
        for offset in range(0, len(data), MCP_CHUNK_BYTES)
    ]
    require(bool(chunks), "cannot import empty artifact over MCP")
    start = time.perf_counter_ns()
    session = mcp_ok(
        client,
        "sandbox_snapshot_import_start",
        {"totalBytes": len(data)},
    )
    require(
        session.get("totalBytes") == len(data)
        and session.get("chunkBytes") == MCP_CHUNK_BYTES,
        f"MCP import start mismatch: {session!r}",
    )
    transfer_id = session.get("transferId")
    require(isinstance(transfer_id, str) and bool(transfer_id), "MCP transferId missing")
    offset = 0
    for chunk in chunks:
        encoded = base64.b64encode(chunk).decode("ascii")
        written = mcp_ok(
            client,
            "sandbox_snapshot_import_write",
            {"transferId": transfer_id, "offset": offset, "data": encoded},
        )
        require(
            written.get("transferId") == transfer_id
            and written.get("receivedBytes") == offset + len(chunk)
            and written.get("totalBytes") == len(data),
            f"MCP import write mismatch: {written!r}",
        )
        offset += len(chunk)
    finished = mcp_ok(
        client,
        "sandbox_snapshot_import_finish",
        {"transferId": transfer_id},
    )
    elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
    require(
        finished.get("sandbox") is None
        and finished.get("formatVersion") == h.EXPECTED_FORMAT_VERSION
        and finished.get("snapshotVersion") == h.EXPECTED_SNAPSHOT_VERSION
        and isinstance(finished.get("sessionId"), str)
        and bool(finished["sessionId"]),
        f"MCP import finish mismatch: {finished!r}",
    )
    return finished, elapsed_ms, len(chunks)


def run_mcp_parity(store: Path, artifact_bytes: bytes, artifact_env: dict) -> dict:
    client = McpClient([str(DINOE), "--store", str(store), "mcp"])
    try:
        init = client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "m4a3-evidence", "version": "1.0"},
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

        import_durations: list[float] = []
        chunk_counts: list[int] = []
        send_durations: list[float] = []
        outputs: list[str] = []
        statuses: list[str] = []
        exit_codes: list[int] = []
        last_finish: dict = {}
        last_sent: dict = {}
        for _ in range(MCP_RUNS):
            finished, import_ms, chunks = mcp_import_artifact(client, artifact_bytes)
            last_finish = finished
            import_durations.append(import_ms)
            chunk_counts.append(chunks)
            session_id = finished["sessionId"]
            start = time.perf_counter_ns()
            sent = mcp_ok(
                client,
                "sandbox_session_send",
                {"sessionId": session_id, "input": h.EXPECTED_MCP_INPUT},
            )
            send_ms = round((time.perf_counter_ns() - start) / 1_000_000, 4)
            last_sent = sent
            send_durations.append(send_ms)
            require(
                sent.get("sandbox") is None
                and sent.get("status") == "exited"
                and sent.get("exitCode") == 0
                and sent.get("outputTruncated") is False
                and sent.get("pendingInputBytes") == 0
                and sent.get("fault") is None,
                f"MCP restored session result mismatch: {sent!r}",
            )
            try:
                output = base64.b64decode(sent["output"], validate=True).decode("utf-8")
            except (KeyError, ValueError, UnicodeDecodeError) as err:
                raise RuntimeError(f"MCP session output invalid base64: {err}") from err
            require(
                output == h.EXPECTED_MCP_OUTPUT,
                f"MCP restored session output mismatch: {output!r}",
            )
            outputs.append(output)
            statuses.append(sent["status"])
            exit_codes.append(sent["exitCode"])
        require(
            len(set(chunk_counts)) == 1,
            f"MCP chunk counts changed across runs: {chunk_counts!r}",
        )
        chunk_count = chunk_counts[0]
        expected_chunks = (
            len(artifact_bytes) + MCP_CHUNK_BYTES - 1
        ) // MCP_CHUNK_BYTES
        require(
            chunk_count == expected_chunks,
            f"MCP chunk count {chunk_count} != expected {expected_chunks}",
        )

        start = mcp_ok(
            client,
            "sandbox_snapshot_import_start",
            {"totalBytes": len(artifact_bytes)},
        )
        abort_id = start.get("transferId")
        require(isinstance(abort_id, str) and bool(abort_id), "MCP abort transferId missing")
        aborted = mcp_ok(
            client,
            "sandbox_snapshot_transfer_abort",
            {"transferId": abort_id},
        )
        require(
            aborted.get("transferId") == abort_id and aborted.get("aborted") is True,
            f"MCP abort result mismatch: {aborted!r}",
        )
        release_message = mcp_error(
            client,
            "sandbox_snapshot_transfer_abort",
            {"transferId": abort_id},
        )
        released = "unknown transfer" in release_message
        require(released, f"MCP aborted transfer not released: {release_message!r}")

        invalid_bytes = b"not a dinoe snapshot artifact" + b"\x00" * 64
        invalid_start = mcp_ok(
            client,
            "sandbox_snapshot_import_start",
            {"totalBytes": len(invalid_bytes)},
        )
        invalid_id = invalid_start.get("transferId")
        require(isinstance(invalid_id, str) and bool(invalid_id), "MCP invalid transferId missing")
        invalid_write = mcp_ok(
            client,
            "sandbox_snapshot_import_write",
            {
                "transferId": invalid_id,
                "offset": 0,
                "data": base64.b64encode(invalid_bytes).decode("ascii"),
            },
        )
        require(
            invalid_write.get("receivedBytes") == len(invalid_bytes),
            f"MCP invalid write mismatch: {invalid_write!r}",
        )
        invalid_message = mcp_error(
            client,
            "sandbox_snapshot_import_finish",
            {"transferId": invalid_id},
        )
        require(
            invalid_message == h.EXPECTED_MCP_INVALID_MESSAGE,
            f"MCP invalid artifact message mismatch: {invalid_message!r}",
        )
        consume_message = mcp_error(
            client,
            "sandbox_snapshot_transfer_abort",
            {"transferId": invalid_id},
        )
        consumed = "unknown transfer" in consume_message
        require(consumed, f"MCP invalid transfer not consumed: {consume_message!r}")

        returncode, stderr = client.close()
        require(returncode == 0, f"MCP server exited {returncode}: {stderr[:300]!r}")
        require(stderr == b"", f"MCP server wrote stderr: {stderr[:300]!r}")
    finally:
        client.ensure_stopped()

    return {
        "command": "dinoe --store <store> mcp",
        "toolCount": len(tools),
        "import": {
            "artifactBytes": artifact_env["artifactBytes"],
            "artifactSha256": artifact_env["sha256"],
            "totalBytes": len(artifact_bytes),
            "chunkBytes": MCP_CHUNK_BYTES,
            "chunkCount": chunk_count,
            "durationsMs": import_durations,
            "summary": h.summarize_durations(import_durations),
            "formatVersion": last_finish["formatVersion"],
            "snapshotVersion": last_finish["snapshotVersion"],
            "sandbox": last_finish["sandbox"],
        },
        "session": {
            "input": h.EXPECTED_MCP_INPUT,
            "durationsMs": send_durations,
            "summary": h.summarize_durations(send_durations),
            "status": statuses[0],
            "exitCode": exit_codes[0],
            "statuses": statuses,
            "exitCodes": exit_codes,
            "output": outputs[0],
            "outputs": outputs,
            "outputBytes": len(outputs[0].encode("utf-8")),
            "outputTruncated": last_sent["outputTruncated"],
            "pendingInputBytes": last_sent["pendingInputBytes"],
        },
        "rejections": {
            "abort": {
                "tool": "sandbox_snapshot_transfer_abort",
                "aborted": aborted["aborted"],
                "released": released,
                "releaseMessage": release_message,
            },
            "invalidArtifact": {
                "tool": "sandbox_snapshot_import_finish",
                "isError": True,
                "message": invalid_message,
                "transferConsumed": consumed,
                "consumeMessage": consume_message,
            },
        },
    }


def derive_checks(
    cli: dict,
    wasm_ts: dict,
    mcp: dict,
    artifact_env: dict,
    final_env: dict,
    nontty_env: dict,
    wasm_info: dict,
    embedded_wasm: dict,
    release_wasm_sha256: str,
    release_wasm_bytes: int,
    no_host_paths: bool,
) -> dict:
    tty_outputs = cli["restore"]["outputs"]
    def artifact_valid(env: dict) -> bool:
        return (
            env["formatVersion"] == h.EXPECTED_FORMAT_VERSION
            and env["kind"] == "live-machine"
            and env["snapshotVersion"] == h.EXPECTED_SNAPSHOT_VERSION
            and env["snapshotBytes"] > 0
            and env["artifactBytes"]
            == 24 + env["manifestBytes"] + env["snapshotBytes"] + 32
        )

    artifact_format_valid = (
        artifact_valid(artifact_env)
        and artifact_valid(final_env)
        and artifact_valid(nontty_env)
        and cli["inspect"]["sha256"] == artifact_env["sha256"]
        and cli["export"]["sha256"] == artifact_env["sha256"]
        and cli["artifact"]["storedSessionSha256"] == artifact_env["sha256"]
    )
    cli_wasm_byte_equal = (
        wasm_ts["restore"]["byteEqual"] is True
        and wasm_ts["restore"]["snapshotBytes"] == artifact_env["artifactBytes"]
        and wasm_ts["restore"]["snapshotSha256"] == artifact_env["sha256"]
        and wasm_ts["snapshot"]["byteEqual"] is True
        and wasm_ts["snapshot"]["bytes"] == artifact_env["artifactBytes"]
        and wasm_ts["snapshot"]["sha256"] == artifact_env["sha256"]
        and wasm_ts["fork"]["baselineByteEqual"] is True
        and wasm_ts["cliReimportExport"]["import"]["byteEqual"] is True
        and wasm_ts["cliReimportExport"]["import"]["sessionSha256"] == final_env["sha256"]
        and wasm_ts["cliReimportExport"]["export"]["byteEqual"] is True
        and wasm_ts["cliReimportExport"]["export"]["exportedSha256"] == final_env["sha256"]
    )
    cli_wasm_tty_parity = (
        len(tty_outputs) == len(cli["restore"]["durationsMs"])
        and all(output == h.EXPECTED_TTY_OUTPUT for output in tty_outputs)
        and cli["restore"]["stdout"] == h.EXPECTED_TTY_OUTPUT
        and wasm_ts["tty"]["input"] == h.EXPECTED_TTY_INPUT
        and wasm_ts["tty"]["status"] == "pty_wait"
        and wasm_ts["tty"]["output"] == h.EXPECTED_TTY_OUTPUT
        and cli["restore"]["stdout"] == wasm_ts["tty"]["output"]
    )
    fork_independent = (
        wasm_ts["fork"]["baselineByteEqual"] is True
        and wasm_ts["fork"]["independent"] is True
        and wasm_ts["fork"]["branchA"]["output"] == h.EXPECTED_FORK_A_OUTPUT
        and wasm_ts["fork"]["branchB"]["output"] == h.EXPECTED_FORK_B_OUTPUT
        and wasm_ts["fork"]["branchA"]["output"] != wasm_ts["fork"]["branchB"]["output"]
        and wasm_ts["fork"]["branchA"]["exit"]["status"] == "exited"
        and wasm_ts["fork"]["branchA"]["exit"]["exitCode"] == 0
        and wasm_ts["fork"]["branchB"]["exit"]["status"] == "exited"
        and wasm_ts["fork"]["branchB"]["exit"]["exitCode"] == 0
    )
    mcp_parity = (
        mcp["import"]["artifactSha256"] == artifact_env["sha256"]
        and mcp["import"]["artifactBytes"] == artifact_env["artifactBytes"]
        and mcp["import"]["totalBytes"] == artifact_env["artifactBytes"]
        and mcp["import"]["chunkBytes"] == MCP_CHUNK_BYTES
        and mcp["import"]["chunkCount"]
        == (artifact_env["artifactBytes"] + MCP_CHUNK_BYTES - 1) // MCP_CHUNK_BYTES
        and mcp["import"]["sandbox"] is None
        and mcp["session"]["status"] == "exited"
        and mcp["session"]["exitCode"] == 0
        and mcp["session"]["output"] == h.EXPECTED_MCP_OUTPUT
        and all(output == h.EXPECTED_MCP_OUTPUT for output in mcp["session"]["outputs"])
        and mcp["session"]["outputTruncated"] is False
        and mcp["session"]["pendingInputBytes"] == 0
    )
    invalid_rejected = (
        cli["rejections"]["corrupt"]["errorKind"] == "invalid_snapshot"
        and cli["rejections"]["corrupt"]["message"] == h.EXPECTED_CORRUPT_MESSAGE
        and cli["rejections"]["foreign"]["errorKind"] == "invalid_snapshot"
        and cli["rejections"]["foreign"]["message"] == h.EXPECTED_FOREIGN_MESSAGE
        and wasm_ts["invalidRestore"]["corruptMessage"] == h.EXPECTED_CORRUPT_MESSAGE
        and wasm_ts["invalidRestore"]["foreignMessage"] == h.EXPECTED_FOREIGN_MESSAGE
        and mcp["rejections"]["abort"]["aborted"] is True
        and mcp["rejections"]["abort"]["released"] is True
        and mcp["rejections"]["invalidArtifact"]["isError"] is True
        and mcp["rejections"]["invalidArtifact"]["message"] == h.EXPECTED_MCP_INVALID_MESSAGE
        and mcp["rejections"]["invalidArtifact"]["transferConsumed"] is True
    )
    abi_surface = (
        wasm_info.get("abi") == h.EXPECTED_ABI
        and wasm_info.get("imports") == h.EXPECTED_IMPORTS
        and wasm_info.get("exports") == h.EXPECTED_EXPORTS
        and wasm_info.get("functions") == h.EXPECTED_FUNCTIONS
        and embedded_wasm["matches_release"] is True
        and embedded_wasm["module_sha256"] == release_wasm_sha256
        and embedded_wasm["module_bytes"] == release_wasm_bytes
        and embedded_wasm["constants_sha256"] == release_wasm_sha256
        and embedded_wasm["constants_bytes"] == release_wasm_bytes
        and embedded_wasm["sdk_wasm_sha256"] == release_wasm_sha256
        and embedded_wasm["sdk_wasm_bytes"] == release_wasm_bytes
    )
    return {
        "artifactFormatValid": artifact_format_valid,
        "cliWasmByteEqual": cli_wasm_byte_equal,
        "cliWasmTtyParity": cli_wasm_tty_parity,
        "forkIndependent": fork_independent,
        "mcpParity": mcp_parity,
        "invalidRejected": invalid_rejected,
        "noHostPaths": no_host_paths,
        "abiSurface": abi_surface,
    }


def main() -> int:
    require(DINOE.is_file(), f"missing release binary {DINOE}")
    require(WASM.is_file(), f"missing release WASM {WASM}")
    require(PTYTOOL.is_file(), f"missing PTY fixture {PTYTOOL}")
    require(ECHO.is_file(), f"missing echo fixture {ECHO}")
    require(ABI_SCRIPT.is_file(), f"missing ABI checker {ABI_SCRIPT}")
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
    work = Path(tempfile.mkdtemp(prefix="m4a3-raw-", dir=phase2))
    try:
        rootfs = work / "rootfs"
        (rootfs / "bin").mkdir(parents=True)
        shutil.copyfile(PTYTOOL, rootfs / "bin" / "sh")
        os.chmod(rootfs / "bin" / "sh", 0o755)
        store = work / "store"

        cli, artifact_path, artifact_bytes, artifact_env, create_seed = run_cli_workflow(
            work, rootfs, store
        )
        wasm_ts, final_path, final_env, nontty_path, nontty_env = run_ts_probe(
            work,
            artifact_path,
            artifact_bytes,
            artifact_env,
        )
        require(
            wasm_ts["cliReimportExport"]["import"]["seed"] == create_seed,
            "ts-imported seed mismatch",
        )
        mcp = run_mcp_parity(store, artifact_bytes, artifact_env)

        metadata = {
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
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
            "pty_fixture": file_meta(PTYTOOL, "guest/fixtures/ptytool.elf"),
            "echo_fixture": file_meta(ECHO, "guest/fixtures/echo.elf"),
            "abi_script": file_meta(ABI_SCRIPT, "scripts/check-wasm-abi.py"),
            "script": file_meta(SCRIPT_PATH, "bench/run_m4a3_live_snapshot.py"),
            "harness": file_meta(HARNESS_PATH, "bench/m4a3_harness.py"),
            "ts_probe": file_meta(TS_PROBE_PATH, "bench/m4a3_ts_probe.ts"),
        }
        payload_sections = {
            "metadata": metadata,
            "cliWorkflow": cli,
            "wasmTsParity": wasm_ts,
            "mcpParity": mcp,
        }
        serialized_sections = json.dumps(payload_sections, ensure_ascii=False)
        leaked_fragments = h.find_host_path_fragments(serialized_sections)
        runtime_paths = {
            str(work),
            str(rootfs),
            str(store),
            str(artifact_path),
            str(final_path),
            str(nontty_path),
            str(work / "ts-reexport.dinoesnap"),
            str(work / "ts-results.json"),
            str(ROOT),
            str(Path.home()),
            tempfile.gettempdir(),
        }
        leaked_runtime = sorted(
            path for path in runtime_paths if path and path in serialized_sections
        )
        no_host_paths = not leaked_fragments and not leaked_runtime
        require(
            no_host_paths,
            f"raw payload leaks host paths: fragments={leaked_fragments} runtime={leaked_runtime}",
        )
        checks = derive_checks(
            cli,
            wasm_ts,
            mcp,
            artifact_env,
            final_env,
            nontty_env,
            wasm_info,
            embedded_wasm,
            release_wasm_sha256,
            len(release_wasm_bytes),
            no_host_paths,
        )
        payload = {**payload_sections, "checks": checks}
        serialized = json.dumps(payload, ensure_ascii=False)
        final_fragments = h.find_host_path_fragments(serialized)
        final_runtime = sorted(
            path for path in runtime_paths if path and path in serialized
        )
        require(
            not final_fragments and not final_runtime,
            f"raw payload leaks host paths: fragments={final_fragments} runtime={final_runtime}",
        )
        h.validate_payload(payload)
        RAW.parent.mkdir(parents=True, exist_ok=True)
        RAW.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {RAW.relative_to(ROOT)}")
        artifact = payload["cliWorkflow"]["artifact"]
        print(
            "artifact_bytes={} export_median_ms={:.3f} restore_median_ms={:.3f} "
            "mcp_import_median_ms={:.3f}".format(
                artifact["artifactBytes"],
                payload["cliWorkflow"]["export"]["summary"]["medianMs"],
                payload["cliWorkflow"]["restore"]["summary"]["medianMs"],
                payload["mcpParity"]["import"]["summary"]["medianMs"],
            )
        )
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as err:  # noqa: BLE001 - benchmark CLI error boundary
        print(f"m4a3 benchmark failed: {err}", file=sys.stderr)
        raise SystemExit(1)
