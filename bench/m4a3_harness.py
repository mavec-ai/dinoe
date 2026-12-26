"""Pure validation helpers for the M4a3 live snapshot artifact benchmark."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import statistics
import struct

SHA256_ALPHABET = frozenset("0123456789abcdef")
FORBIDDEN_SUBSTRINGS = (
    "/Users/",
    "/home/",
    "/private/var/",
    "/var/folders/",
    "/tmp/",
    "/var/tmp/",
    "target/phase2/m4a3-raw-",
    "m4a3-raw-",
)
EXPECTED_VERSION = "dinoe 0.20.0"
EXPECTED_ABI = 11
EXPECTED_IMPORTS = 0
EXPECTED_EXPORTS = 82
EXPECTED_FUNCTIONS = 79
EXPECTED_SNAPSHOT_VERSION = 17
EXPECTED_FORMAT_VERSION = 1
MAX_SNAPSHOT_BYTES = 384 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
ARTIFACT_OVERHEAD_BYTES = 24 + MAX_MANIFEST_BYTES + 32
MAX_ARTIFACT_BYTES = MAX_SNAPSHOT_BYTES + ARTIFACT_OVERHEAD_BYTES
MCP_CHUNK_BYTES = 512 * 1024
EXPECTED_MCP_TOOL_COUNT = 16

EXPECTED_CLI_SHELL_STDOUT = "ready tty=1 rows=24 cols=80\r\n> cli-ok\r\nline:cli-ok\r\n> "
EXPECTED_TTY_INPUT = "ts-ok\n"
EXPECTED_TTY_OUTPUT = "ts-ok\r\nline:ts-ok\r\n> "
EXPECTED_FORK_A_INPUT = "fork-a\n"
EXPECTED_FORK_A_OUTPUT = "fork-a\r\nline:fork-a\r\n> "
EXPECTED_FORK_B_INPUT = "fork-b\n"
EXPECTED_FORK_B_OUTPUT = "fork-b\r\nline:fork-b\r\n> "
EXPECTED_FORK_EXIT_INPUT = "exit\n"
EXPECTED_FORK_EXIT_OUTPUT = "exit\r\n"
EXPECTED_NONTY_STDIN = "hello\n"
EXPECTED_NONTY_OUTPUT = "echo:hello\n"
EXPECTED_MCP_INPUT = "mcp-ok\nexit\n"
EXPECTED_MCP_OUTPUT = "mcp-ok\r\nline:mcp-ok\r\n> exit\r\n"

EXPECTED_CORRUPT_MESSAGE = "artifact SHA-256 integrity check failed"
EXPECTED_FOREIGN_MESSAGE = "artifact magic must be DINOSNAP"
EXPECTED_MCP_INVALID_MESSAGE = "invalid snapshot artifact: artifact magic must be DINOSNAP"

EXPECTED_CHECKS = (
    "artifactFormatValid",
    "cliWasmByteEqual",
    "cliWasmTtyParity",
    "forkIndependent",
    "mcpParity",
    "invalidRejected",
    "noHostPaths",
    "abiSurface",
)

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ARTIFACT_MAGIC = b"DINOSNAP"
SNAPSHOT_MAGIC = b"DINOESNP"
ARTIFACT_HEADER_LEN = 24
ARTIFACT_TRAILER_LEN = 32
ARTIFACT_MANIFEST_KEYS = ("format", "kind", "snapshotVersion", "snapshotBytes")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _is_hex(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(ch in SHA256_ALPHABET for ch in value)
    )


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _is_utc_timestamp(value: object) -> bool:
    if not isinstance(value, str) or TIMESTAMP_RE.fullmatch(value) is None:
        return False
    try:
        dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def find_host_path_fragments(text: str) -> list[str]:
    """Return forbidden host-path fragments present in serialized evidence."""
    return [fragment for fragment in FORBIDDEN_SUBSTRINGS if fragment in text]


def summarize_durations(values_ms: list | tuple) -> dict:
    _require(
        isinstance(values_ms, (list, tuple)) and len(values_ms) >= 1,
        "durations must be a non-empty list",
    )
    clean: list[float] = []
    for value in values_ms:
        _require(_is_number(value) and value >= 0, f"invalid duration {value!r}")
        clean.append(float(value))
    return {
        "runs": len(clean),
        "minMs": round(min(clean), 4),
        "medianMs": round(statistics.median(clean), 4),
        "maxMs": round(max(clean), 4),
    }


def inspect_artifact_bytes(data: bytes) -> dict:
    """Validate a canonical `.dinoesnap` envelope and return its metadata."""
    _require(isinstance(data, (bytes, bytearray)), "artifact must be bytes")
    data = bytes(data)
    total = len(data)
    _require(total >= ARTIFACT_HEADER_LEN + ARTIFACT_TRAILER_LEN, "artifact is truncated")
    _require(total <= MAX_ARTIFACT_BYTES, "artifact exceeds maximum size")
    _require(data[:8] == ARTIFACT_MAGIC, EXPECTED_FOREIGN_MESSAGE)
    format_version, flags, manifest_len, snapshot_len = struct.unpack_from(
        "<HHIQ", data, 8
    )
    _require(
        format_version == EXPECTED_FORMAT_VERSION,
        f"unsupported artifact format version {format_version}",
    )
    _require(flags == 0, f"unsupported artifact flags {flags}")
    _require(
        1 <= manifest_len <= MAX_MANIFEST_BYTES,
        f"invalid artifact manifest length {manifest_len}",
    )
    _require(
        1 <= snapshot_len <= MAX_SNAPSHOT_BYTES,
        f"invalid artifact snapshot length {snapshot_len}",
    )
    expected_total = (
        ARTIFACT_HEADER_LEN + manifest_len + snapshot_len + ARTIFACT_TRAILER_LEN
    )
    _require(total == expected_total, "artifact length does not match header")
    trailer_start = total - ARTIFACT_TRAILER_LEN
    digest = hashlib.sha256(data[:trailer_start]).digest()
    _require(data[trailer_start:] == digest, EXPECTED_CORRUPT_MESSAGE)

    manifest_raw = data[ARTIFACT_HEADER_LEN : ARTIFACT_HEADER_LEN + manifest_len]
    try:
        pairs = json.loads(
            manifest_raw.decode("utf-8"),
            object_pairs_hook=lambda items: items,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError(f"invalid artifact manifest: {err}") from err
    _require(
        isinstance(pairs, list)
        and all(
            isinstance(item, tuple)
            and len(item) == 2
            and isinstance(item[0], str)
            for item in pairs
        ),
        "artifact manifest must be an object",
    )
    keys = tuple(key for key, _ in pairs)
    _require(
        keys == ARTIFACT_MANIFEST_KEYS,
        "artifact manifest fields/order are not canonical",
    )
    manifest = dict(pairs)
    _require(
        _is_int(manifest["format"]) and manifest["format"] == EXPECTED_FORMAT_VERSION,
        "artifact manifest format",
    )
    _require(manifest["kind"] == "live-machine", "artifact manifest kind")
    _require(
        _is_int(manifest["snapshotVersion"])
        and manifest["snapshotVersion"] == EXPECTED_SNAPSHOT_VERSION,
        "artifact manifest snapshotVersion",
    )
    _require(
        _is_int(manifest["snapshotBytes"]) and manifest["snapshotBytes"] == snapshot_len,
        "artifact manifest snapshotBytes",
    )
    canonical = json.dumps(
        manifest, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    _require(canonical == manifest_raw, "artifact manifest is not canonical JSON")

    payload_start = ARTIFACT_HEADER_LEN + manifest_len
    _require(
        payload_start + snapshot_len == trailer_start,
        "artifact payload/trailer bounds",
    )
    payload = data[payload_start:trailer_start]
    _require(len(payload) >= 10, "artifact payload is truncated")
    _require(payload[:8] == SNAPSHOT_MAGIC, "artifact payload magic must be DINOESNP")
    payload_version = struct.unpack_from("<H", payload, 8)[0]
    _require(
        payload_version == EXPECTED_SNAPSHOT_VERSION,
        f"unsupported snapshot version {payload_version}",
    )
    return {
        "formatVersion": format_version,
        "kind": manifest["kind"],
        "snapshotVersion": manifest["snapshotVersion"],
        "snapshotBytes": snapshot_len,
        "manifestBytes": manifest_len,
        "artifactBytes": total,
        "sha256": digest.hex(),
    }


def _validate_timing_list(name: str, run: object) -> None:
    _require(isinstance(run, dict), f"{name} must be an object")
    durations = run.get("durationsMs")
    _require(
        isinstance(durations, list) and len(durations) >= 1,
        f"{name}.durationsMs must be a non-empty list",
    )
    _require(
        all(_is_number(value) and value >= 0 for value in durations),
        f"{name}.durationsMs values",
    )
    _require(
        run.get("summary") == summarize_durations(durations),
        f"{name}.summary does not match durationsMs",
    )


def _validate_timing_run(
    name: str,
    run: object,
    *,
    allow_stderr: bool = False,
) -> None:
    _validate_timing_list(name, run)
    assert isinstance(run, dict)
    _require(
        _is_int(run.get("exitCode")) and run["exitCode"] == 0,
        f"{name}.exitCode",
    )
    stderr = run.get("stderr")
    _require(isinstance(stderr, str), f"{name}.stderr must be a string")
    if not allow_stderr:
        _require(stderr == "", f"{name}.stderr must be empty")
    _require(
        isinstance(run.get("command"), str) and bool(run["command"]),
        f"{name}.command",
    )


def _validate_file_meta(name: str, meta: object, expected_path: str) -> None:
    _require(isinstance(meta, dict), f"{name} must be an object")
    _require(meta.get("path") == expected_path, f"{name}.path")
    _require(_is_hex(meta.get("sha256"), 64), f"{name}.sha256")
    _require(
        _is_int(meta.get("bytes")) and meta["bytes"] > 0,
        f"{name}.bytes",
    )


def _validate_artifact(name: str, artifact: object, expected_label: str) -> dict:
    _require(isinstance(artifact, dict), f"{name} must be an object")
    _require(artifact.get("label") == expected_label, f"{name}.label")
    _require(
        _is_int(artifact.get("formatVersion"))
        and artifact["formatVersion"] == EXPECTED_FORMAT_VERSION,
        f"{name}.formatVersion",
    )
    _require(artifact.get("kind") == "live-machine", f"{name}.kind")
    _require(
        _is_int(artifact.get("snapshotVersion"))
        and artifact["snapshotVersion"] == EXPECTED_SNAPSHOT_VERSION,
        f"{name}.snapshotVersion",
    )
    snapshot_bytes = artifact.get("snapshotBytes")
    manifest_bytes = artifact.get("manifestBytes")
    artifact_bytes = artifact.get("artifactBytes")
    _require(
        _is_int(snapshot_bytes)
        and 1 <= snapshot_bytes <= MAX_SNAPSHOT_BYTES,
        f"{name}.snapshotBytes",
    )
    _require(
        _is_int(manifest_bytes) and 1 <= manifest_bytes <= MAX_MANIFEST_BYTES,
        f"{name}.manifestBytes",
    )
    expected_artifact_bytes = (
        ARTIFACT_HEADER_LEN
        + manifest_bytes
        + snapshot_bytes
        + ARTIFACT_TRAILER_LEN
    )
    _require(
        _is_int(artifact_bytes)
        and artifact_bytes == expected_artifact_bytes
        and artifact_bytes <= MAX_ARTIFACT_BYTES,
        f"{name}.artifactBytes",
    )
    _require(_is_hex(artifact.get("sha256"), 64), f"{name}.sha256")
    return artifact


def _validate_rejection(
    name: str,
    rejection: object,
    expected_message: str,
) -> None:
    _require(isinstance(rejection, dict), f"{name} must be an object")
    command = rejection.get("command")
    _require(
        isinstance(command, str) and "snapshot inspect" in command,
        f"{name}.command",
    )
    _require(
        _is_int(rejection.get("exitCode")) and rejection["exitCode"] == 1,
        f"{name}.exitCode",
    )
    _require(rejection.get("stderr") == "", f"{name}.stderr must be empty")
    _require(rejection.get("status") == "error", f"{name}.status")
    _require(rejection.get("errorKind") == "invalid_snapshot", f"{name}.errorKind")
    _require(rejection.get("message") == expected_message, f"{name}.message")


def _validate_embedded_wasm(wasm: dict) -> None:
    embedded = wasm.get("embedded")
    _require(isinstance(embedded, dict), "metadata.wasm.embedded must be an object")
    _require(
        embedded.get("path") == "sdk/typescript/src/wasm.generated.ts",
        "metadata.wasm.embedded.path",
    )
    _require(
        _is_hex(embedded.get("sha256"), 64),
        "metadata.wasm.embedded.sha256",
    )
    _require(
        _is_int(embedded.get("bytes")) and embedded["bytes"] > 0,
        "metadata.wasm.embedded.bytes",
    )
    for key in (
        "module_sha256",
        "constants_sha256",
        "sdk_wasm_sha256",
    ):
        _require(
            _is_hex(embedded.get(key), 64),
            f"metadata.wasm.embedded.{key}",
        )
        _require(
            embedded.get(key) == wasm["sha256"],
            f"metadata.wasm.embedded.{key} must equal release WASM sha256",
        )
    for key in ("module_bytes", "constants_bytes", "sdk_wasm_bytes"):
        _require(
            _is_int(embedded.get(key)) and embedded.get(key) == wasm["bytes"],
            f"metadata.wasm.embedded.{key} must equal release WASM bytes",
        )
    _require(
        embedded.get("sdk_wasm_path") == "sdk/typescript/dinoe_wasm.wasm",
        "metadata.wasm.embedded.sdk_wasm_path",
    )
    _require(
        embedded.get("matches_release") is True,
        "metadata.wasm.embedded.matches_release must be true",
    )


def _validate_metadata(metadata: object) -> dict:
    _require(isinstance(metadata, dict), "metadata must be an object")
    for key in (
        "timestamp_utc",
        "host",
        "git_head",
        "git_dirty",
        "dinoe",
        "wasm",
        "pty_fixture",
        "echo_fixture",
        "abi_script",
        "script",
        "harness",
        "ts_probe",
    ):
        _require(key in metadata, f"metadata is missing {key!r}")
    _require(
        _is_utc_timestamp(metadata.get("timestamp_utc")),
        "metadata.timestamp_utc",
    )
    host = metadata["host"]
    _require(isinstance(host, dict), "metadata.host must be an object")
    for key in ("platform", "machine", "cpu_brand"):
        _require(
            isinstance(host.get(key), str) and bool(host[key]),
            f"metadata.host.{key}",
        )
    _require(
        isinstance(metadata.get("git_head"), str)
        and _is_hex(metadata["git_head"], 40),
        "metadata.git_head",
    )
    _require(
        metadata.get("git_dirty") is False,
        "metadata.git_dirty must be false for recorded evidence",
    )
    dinoe = metadata["dinoe"]
    _require(isinstance(dinoe, dict), "metadata.dinoe must be an object")
    _require(dinoe.get("version") == EXPECTED_VERSION, "metadata.dinoe.version")
    _require(_is_hex(dinoe.get("sha256"), 64), "metadata.dinoe.sha256")
    _require(
        _is_int(dinoe.get("bytes")) and dinoe["bytes"] > 0,
        "metadata.dinoe.bytes",
    )
    wasm = metadata["wasm"]
    _require(isinstance(wasm, dict), "metadata.wasm must be an object")
    _require(_is_hex(wasm.get("sha256"), 64), "metadata.wasm.sha256")
    _require(
        _is_int(wasm.get("bytes")) and wasm["bytes"] > 0,
        "metadata.wasm.bytes",
    )
    _require(
        _is_int(wasm.get("abi")) and wasm["abi"] == EXPECTED_ABI,
        "metadata.wasm.abi",
    )
    _require(
        _is_int(wasm.get("imports")) and wasm["imports"] == EXPECTED_IMPORTS,
        "metadata.wasm.imports",
    )
    _require(
        _is_int(wasm.get("exports")) and wasm["exports"] == EXPECTED_EXPORTS,
        "metadata.wasm.exports",
    )
    _require(
        _is_int(wasm.get("functions")) and wasm["functions"] == EXPECTED_FUNCTIONS,
        "metadata.wasm.functions",
    )
    _validate_embedded_wasm(wasm)
    _validate_file_meta(
        "metadata.pty_fixture",
        metadata["pty_fixture"],
        "guest/fixtures/ptytool.elf",
    )
    _validate_file_meta(
        "metadata.echo_fixture",
        metadata["echo_fixture"],
        "guest/fixtures/echo.elf",
    )
    _validate_file_meta(
        "metadata.abi_script",
        metadata["abi_script"],
        "scripts/check-wasm-abi.py",
    )
    _validate_file_meta(
        "metadata.script",
        metadata["script"],
        "bench/run_m4a3_live_snapshot.py",
    )
    _validate_file_meta(
        "metadata.harness",
        metadata["harness"],
        "bench/m4a3_harness.py",
    )
    _validate_file_meta(
        "metadata.ts_probe",
        metadata["ts_probe"],
        "bench/m4a3_ts_probe.ts",
    )
    return metadata


def _validate_cli_workflow(cli: object) -> dict:
    _require(isinstance(cli, dict), "cliWorkflow must be an object")
    for key in (
        "create",
        "shellDetach",
        "artifact",
        "inspect",
        "export",
        "restore",
        "import",
        "fork",
        "rejections",
    ):
        _require(key in cli, f"cliWorkflow is missing {key!r}")
    create = cli["create"]
    _validate_timing_run("cliWorkflow.create", create)
    assert isinstance(create, dict)
    _require(create.get("sandbox") == "box", "cliWorkflow.create.sandbox")
    seed = create.get("seed")
    _require(
        isinstance(seed, str) and seed.isdigit(),
        "cliWorkflow.create.seed",
    )
    _require(create.get("snapshots") == [], "cliWorkflow.create.snapshots")

    shell = cli["shellDetach"]
    _validate_timing_run("cliWorkflow.shellDetach", shell, allow_stderr=True)
    assert isinstance(shell, dict)
    _require(shell.get("detached") is True, "cliWorkflow.shellDetach.detached")
    _require(
        "detached" in shell.get("stderr", ""),
        "cliWorkflow.shellDetach.stderr must mention detach",
    )
    _require(
        shell.get("stdout") == EXPECTED_CLI_SHELL_STDOUT,
        "cliWorkflow.shellDetach.stdout",
    )
    _require(
        isinstance(shell.get("inputLabel"), str) and bool(shell["inputLabel"]),
        "cliWorkflow.shellDetach.inputLabel",
    )

    artifact = _validate_artifact(
        "cliWorkflow.artifact",
        cli["artifact"],
        "<tmp>/cli.dinoesnap",
    )
    _require(
        artifact.get("storedSessionBytes") == artifact["artifactBytes"],
        "cliWorkflow.artifact.storedSessionBytes",
    )
    _require(
        artifact.get("storedSessionSha256") == artifact["sha256"],
        "cliWorkflow.artifact.storedSessionSha256",
    )

    inspect = cli["inspect"]
    _validate_timing_run("cliWorkflow.inspect", inspect)
    assert isinstance(inspect, dict)
    _require(
        "snapshot inspect" in inspect.get("command", ""),
        "cliWorkflow.inspect.command",
    )
    for key in (
        "formatVersion",
        "kind",
        "snapshotVersion",
        "snapshotBytes",
        "artifactBytes",
        "sha256",
    ):
        _require(
            inspect.get(key) == artifact[key],
            f"cliWorkflow.inspect.{key} must match artifact",
        )
    _require(
        inspect.get("authenticated") is False,
        "cliWorkflow.inspect.authenticated must be false",
    )

    export = cli["export"]
    _validate_timing_run("cliWorkflow.export", export)
    assert isinstance(export, dict)
    _require(
        "snapshot export" in export.get("command", ""),
        "cliWorkflow.export.command",
    )
    _require(export.get("sandbox") == "box", "cliWorkflow.export.sandbox")
    for key in (
        "formatVersion",
        "kind",
        "snapshotVersion",
        "snapshotBytes",
        "artifactBytes",
        "sha256",
    ):
        _require(
            export.get(key) == artifact[key],
            f"cliWorkflow.export.{key} must match artifact",
        )

    restore = cli["restore"]
    _validate_timing_run("cliWorkflow.restore", restore)
    assert isinstance(restore, dict)
    _require(
        "snapshot restore" in restore.get("command", ""),
        "cliWorkflow.restore.command",
    )
    _require(restore.get("input") == EXPECTED_TTY_INPUT, "cliWorkflow.restore.input")
    _require(
        restore.get("stdout") == EXPECTED_TTY_OUTPUT,
        "cliWorkflow.restore.stdout",
    )
    outputs = restore.get("outputs")
    durations = restore.get("durationsMs")
    _require(
        isinstance(outputs, list)
        and len(outputs) == len(durations)
        and all(output == restore["stdout"] for output in outputs),
        "cliWorkflow.restore.outputs must match stdout deterministically",
    )
    exit_codes = restore.get("exitCodes")
    _require(
        isinstance(exit_codes, list)
        and len(exit_codes) == len(durations)
        and all(_is_int(code) and code == 0 for code in exit_codes),
        "cliWorkflow.restore.exitCodes",
    )

    imported = cli["import"]
    _validate_timing_run("cliWorkflow.import", imported)
    assert isinstance(imported, dict)
    _require(
        "snapshot import" in imported.get("command", ""),
        "cliWorkflow.import.command",
    )
    _require(imported.get("sandbox") == "imported", "cliWorkflow.import.sandbox")
    _require(imported.get("seed") == seed, "cliWorkflow.import.seed")
    _require(imported.get("snapshots") == [], "cliWorkflow.import.snapshots")
    _require(imported.get("sandboxCount") == 2, "cliWorkflow.import.sandboxCount")
    _require(
        imported.get("sessionBytes") == artifact["artifactBytes"],
        "cliWorkflow.import.sessionBytes",
    )
    _require(
        imported.get("sessionSha256") == artifact["sha256"],
        "cliWorkflow.import.sessionSha256",
    )
    _require(
        _is_int(imported.get("imageBytes")) and imported["imageBytes"] > 0,
        "cliWorkflow.import.imageBytes",
    )
    _require(
        _is_int(imported.get("manifestBytes")) and imported["manifestBytes"] > 0,
        "cliWorkflow.import.manifestBytes",
    )
    _require(
        _is_int(imported.get("fileCount")) and imported["fileCount"] >= 3,
        "cliWorkflow.import.fileCount",
    )
    _require(
        imported.get("totalBytes")
        == imported["sessionBytes"] + imported["imageBytes"] + imported["manifestBytes"],
        "cliWorkflow.import.totalBytes",
    )

    fork = cli["fork"]
    _validate_timing_run("cliWorkflow.fork", fork)
    assert isinstance(fork, dict)
    _require("snapshot fork" in fork.get("command", ""), "cliWorkflow.fork.command")
    _require(fork.get("source") == "imported", "cliWorkflow.fork.source")
    _require(fork.get("sandbox") == "forked", "cliWorkflow.fork.sandbox")
    _require(fork.get("seed") == seed, "cliWorkflow.fork.seed")
    _require(fork.get("snapshots") == [], "cliWorkflow.fork.snapshots")
    _require(fork.get("sandboxCount") == 3, "cliWorkflow.fork.sandboxCount")
    _require(
        fork.get("sessionBytes") == artifact["artifactBytes"],
        "cliWorkflow.fork.sessionBytes",
    )
    _require(
        fork.get("sessionSha256") == artifact["sha256"],
        "cliWorkflow.fork.sessionSha256",
    )
    _require(
        _is_int(fork.get("imageBytes")) and fork["imageBytes"] > 0,
        "cliWorkflow.fork.imageBytes",
    )
    _require(
        _is_int(fork.get("manifestBytes")) and fork["manifestBytes"] > 0,
        "cliWorkflow.fork.manifestBytes",
    )
    _require(
        _is_int(fork.get("fileCount")) and fork["fileCount"] >= 3,
        "cliWorkflow.fork.fileCount",
    )
    _require(
        fork.get("totalBytes")
        == fork["sessionBytes"] + fork["imageBytes"] + fork["manifestBytes"],
        "cliWorkflow.fork.totalBytes",
    )
    _require(fork.get("sourceUnchanged") is True, "cliWorkflow.fork.sourceUnchanged")
    _require(
        fork.get("sourceSessionSha256") == artifact["sha256"],
        "cliWorkflow.fork.sourceSessionSha256",
    )

    rejections = cli["rejections"]
    _require(isinstance(rejections, dict), "cliWorkflow.rejections must be an object")
    _require(
        set(rejections) == {"corrupt", "foreign"},
        "cliWorkflow.rejections keys must be exact",
    )
    _validate_rejection(
        "cliWorkflow.rejections.corrupt",
        rejections["corrupt"],
        EXPECTED_CORRUPT_MESSAGE,
    )
    _validate_rejection(
        "cliWorkflow.rejections.foreign",
        rejections["foreign"],
        EXPECTED_FOREIGN_MESSAGE,
    )
    return cli


def _validate_wasm_ts_parity(section: object, cli: dict) -> dict:
    _require(isinstance(section, dict), "wasmTsParity must be an object")
    for key in (
        "probe",
        "restore",
        "snapshot",
        "tty",
        "fork",
        "invalidRestore",
        "finalArtifact",
        "nonTty",
        "cliReimportExport",
    ):
        _require(key in section, f"wasmTsParity is missing {key!r}")
    artifact = cli["artifact"]
    seed = cli["create"]["seed"]

    probe = section["probe"]
    _require(isinstance(probe, dict), "wasmTsParity.probe must be an object")
    command = probe.get("command")
    _require(
        isinstance(command, str) and "bun bench/m4a3_ts_probe.ts" in command,
        "wasmTsParity.probe.command",
    )
    _require(
        _is_int(probe.get("exitCode")) and probe["exitCode"] == 0,
        "wasmTsParity.probe.exitCode",
    )
    _require(probe.get("stderr") == "", "wasmTsParity.probe.stderr must be empty")

    restore = section["restore"]
    _validate_timing_list("wasmTsParity.restore", restore)
    assert isinstance(restore, dict)
    _require(restore.get("byteEqual") is True, "wasmTsParity.restore.byteEqual")
    _require(
        restore.get("snapshotBytes") == artifact["artifactBytes"],
        "wasmTsParity.restore.snapshotBytes",
    )
    _require(
        restore.get("snapshotSha256") == artifact["sha256"],
        "wasmTsParity.restore.snapshotSha256",
    )

    snapshot = section["snapshot"]
    _validate_timing_list("wasmTsParity.snapshot", snapshot)
    assert isinstance(snapshot, dict)
    _require(snapshot.get("byteEqual") is True, "wasmTsParity.snapshot.byteEqual")
    _require(
        snapshot.get("bytes") == artifact["artifactBytes"],
        "wasmTsParity.snapshot.bytes",
    )
    _require(
        snapshot.get("sha256") == artifact["sha256"],
        "wasmTsParity.snapshot.sha256",
    )

    tty = section["tty"]
    _require(isinstance(tty, dict), "wasmTsParity.tty must be an object")
    _require(tty.get("input") == EXPECTED_TTY_INPUT, "wasmTsParity.tty.input")
    _require(tty.get("status") == "pty_wait", "wasmTsParity.tty.status")
    _require(tty.get("exitCode") is None, "wasmTsParity.tty.exitCode")
    _require(tty.get("output") == EXPECTED_TTY_OUTPUT, "wasmTsParity.tty.output")

    fork = section["fork"]
    _validate_timing_list("wasmTsParity.fork", fork)
    assert isinstance(fork, dict)
    _require(
        fork.get("baselineByteEqual") is True,
        "wasmTsParity.fork.baselineByteEqual",
    )
    _require(fork.get("independent") is True, "wasmTsParity.fork.independent")
    for key, input_value, output_value in (
        ("branchA", EXPECTED_FORK_A_INPUT, EXPECTED_FORK_A_OUTPUT),
        ("branchB", EXPECTED_FORK_B_INPUT, EXPECTED_FORK_B_OUTPUT),
    ):
        branch = fork.get(key)
        _require(isinstance(branch, dict), f"wasmTsParity.fork.{key}")
        _require(
            branch.get("input") == input_value,
            f"wasmTsParity.fork.{key}.input",
        )
        _require(
            branch.get("status") == "pty_wait",
            f"wasmTsParity.fork.{key}.status",
        )
        _require(
            branch.get("exitCode") is None,
            f"wasmTsParity.fork.{key}.exitCode",
        )
        _require(
            branch.get("output") == output_value,
            f"wasmTsParity.fork.{key}.output",
        )
        branch_exit = branch.get("exit")
        _require(
            isinstance(branch_exit, dict),
            f"wasmTsParity.fork.{key}.exit",
        )
        _require(
            branch_exit.get("input") == EXPECTED_FORK_EXIT_INPUT,
            f"wasmTsParity.fork.{key}.exit.input",
        )
        _require(
            branch_exit.get("status") == "exited",
            f"wasmTsParity.fork.{key}.exit.status",
        )
        _require(
            _is_int(branch_exit.get("exitCode"))
            and branch_exit["exitCode"] == 0,
            f"wasmTsParity.fork.{key}.exit.exitCode",
        )
        _require(
            branch_exit.get("output") == EXPECTED_FORK_EXIT_OUTPUT,
            f"wasmTsParity.fork.{key}.exit.output",
        )

    invalid_restore = section["invalidRestore"]
    _require(
        isinstance(invalid_restore, dict),
        "wasmTsParity.invalidRestore must be an object",
    )
    _require(
        invalid_restore.get("corruptMessage") == EXPECTED_CORRUPT_MESSAGE,
        "wasmTsParity.invalidRestore.corruptMessage",
    )
    _require(
        invalid_restore.get("foreignMessage") == EXPECTED_FOREIGN_MESSAGE,
        "wasmTsParity.invalidRestore.foreignMessage",
    )

    final_artifact = _validate_artifact(
        "wasmTsParity.finalArtifact",
        section["finalArtifact"],
        "<tmp>/ts-final.dinoesnap",
    )

    non_tty = section["nonTty"]
    _require(isinstance(non_tty, dict), "wasmTsParity.nonTty must be an object")
    _require(
        non_tty.get("stdin") == EXPECTED_NONTY_STDIN,
        "wasmTsParity.nonTty.stdin",
    )
    _validate_artifact(
        "wasmTsParity.nonTty.artifact",
        non_tty.get("artifact"),
        "<tmp>/ts-nontty.dinoesnap",
    )
    _require(
        non_tty.get("restoreByteEqual") is True,
        "wasmTsParity.nonTty.restoreByteEqual",
    )
    _require(
        non_tty.get("resnapshotByteEqual") is True,
        "wasmTsParity.nonTty.resnapshotByteEqual",
    )
    _require(non_tty.get("status") == "exited", "wasmTsParity.nonTty.status")
    _require(
        _is_int(non_tty.get("exitCode")) and non_tty["exitCode"] == 0,
        "wasmTsParity.nonTty.exitCode",
    )
    _require(
        non_tty.get("stdout") == EXPECTED_NONTY_OUTPUT,
        "wasmTsParity.nonTty.stdout",
    )
    _require(non_tty.get("stderr") == "", "wasmTsParity.nonTty.stderr")

    cli_restore = non_tty.get("cliRestore")
    _validate_timing_run("wasmTsParity.nonTty.cliRestore", cli_restore)
    assert isinstance(cli_restore, dict)
    _require(
        "snapshot restore" in cli_restore.get("command", "")
        and "--json" in cli_restore.get("command", ""),
        "wasmTsParity.nonTty.cliRestore.command",
    )
    _require(
        cli_restore.get("stdout") == EXPECTED_NONTY_OUTPUT,
        "wasmTsParity.nonTty.cliRestore.stdout",
    )
    _require(
        cli_restore.get("stderrOutput") == "",
        "wasmTsParity.nonTty.cliRestore.stderrOutput",
    )
    _require(
        cli_restore.get("unsupportedSyscalls") == [],
        "wasmTsParity.nonTty.cliRestore.unsupportedSyscalls",
    )
    _require(
        _is_int(cli_restore.get("steps")) and cli_restore["steps"] > 0,
        "wasmTsParity.nonTty.cliRestore.steps",
    )
    durations = cli_restore["durationsMs"]
    outputs = cli_restore.get("outputs")
    _require(
        isinstance(outputs, list)
        and len(outputs) == len(durations)
        and all(output == EXPECTED_NONTY_OUTPUT for output in outputs),
        "wasmTsParity.nonTty.cliRestore.outputs must be deterministic",
    )
    error_outputs = cli_restore.get("errorOutputs")
    _require(
        isinstance(error_outputs, list)
        and len(error_outputs) == len(durations)
        and all(output == "" for output in error_outputs),
        "wasmTsParity.nonTty.cliRestore.errorOutputs",
    )
    statuses = cli_restore.get("statuses")
    _require(
        isinstance(statuses, list)
        and len(statuses) == len(durations)
        and all(status == "exited" for status in statuses),
        "wasmTsParity.nonTty.cliRestore.statuses",
    )
    exit_codes = cli_restore.get("exitCodes")
    _require(
        isinstance(exit_codes, list)
        and len(exit_codes) == len(durations)
        and all(_is_int(code) and code == 0 for code in exit_codes),
        "wasmTsParity.nonTty.cliRestore.exitCodes",
    )

    reimport_export = section["cliReimportExport"]
    _require(
        isinstance(reimport_export, dict),
        "wasmTsParity.cliReimportExport must be an object",
    )
    _require(
        set(reimport_export) == {"import", "export"},
        "wasmTsParity.cliReimportExport keys must be exact",
    )
    reimport = reimport_export["import"]
    _validate_timing_run("wasmTsParity.cliReimportExport.import", reimport)
    assert isinstance(reimport, dict)
    _require(
        "snapshot import" in reimport.get("command", ""),
        "wasmTsParity.cliReimportExport.import.command",
    )
    _require(
        reimport.get("sandbox") == "ts-imported",
        "wasmTsParity.cliReimportExport.import.sandbox",
    )
    _require(
        reimport.get("seed") == seed,
        "wasmTsParity.cliReimportExport.import.seed",
    )
    _require(
        reimport.get("snapshots") == [],
        "wasmTsParity.cliReimportExport.import.snapshots",
    )
    _require(
        reimport.get("sessionBytes") == final_artifact["artifactBytes"],
        "wasmTsParity.cliReimportExport.import.sessionBytes",
    )
    _require(
        reimport.get("sessionSha256") == final_artifact["sha256"],
        "wasmTsParity.cliReimportExport.import.sessionSha256",
    )
    _require(
        reimport.get("byteEqual") is True,
        "wasmTsParity.cliReimportExport.import.byteEqual",
    )
    reexport = reimport_export["export"]
    _validate_timing_run("wasmTsParity.cliReimportExport.export", reexport)
    assert isinstance(reexport, dict)
    _require(
        "snapshot export" in reexport.get("command", ""),
        "wasmTsParity.cliReimportExport.export.command",
    )
    _require(
        reexport.get("sandbox") == "ts-imported",
        "wasmTsParity.cliReimportExport.export.sandbox",
    )
    for key in (
        "formatVersion",
        "kind",
        "snapshotVersion",
        "snapshotBytes",
        "artifactBytes",
        "sha256",
    ):
        _require(
            reexport.get(key) == final_artifact[key],
            f"wasmTsParity.cliReimportExport.export.{key}",
        )
    _require(
        reexport.get("exportedBytes") == final_artifact["artifactBytes"],
        "wasmTsParity.cliReimportExport.export.exportedBytes",
    )
    _require(
        reexport.get("exportedSha256") == final_artifact["sha256"],
        "wasmTsParity.cliReimportExport.export.exportedSha256",
    )
    _require(
        reexport.get("byteEqual") is True,
        "wasmTsParity.cliReimportExport.export.byteEqual",
    )
    return section


def _validate_mcp_parity(section: object, cli: dict) -> dict:
    _require(isinstance(section, dict), "mcpParity must be an object")
    for key in ("command", "toolCount", "import", "session", "rejections"):
        _require(key in section, f"mcpParity is missing {key!r}")
    command = section.get("command")
    _require(
        isinstance(command, str) and " mcp" in command,
        "mcpParity.command",
    )
    _require(
        _is_int(section.get("toolCount"))
        and section["toolCount"] == EXPECTED_MCP_TOOL_COUNT,
        "mcpParity.toolCount",
    )
    artifact = cli["artifact"]
    imported = section["import"]
    _validate_timing_list("mcpParity.import", imported)
    assert isinstance(imported, dict)
    _require(
        imported.get("artifactBytes") == artifact["artifactBytes"],
        "mcpParity.import.artifactBytes",
    )
    _require(
        imported.get("artifactSha256") == artifact["sha256"],
        "mcpParity.import.artifactSha256",
    )
    _require(
        imported.get("totalBytes") == imported["artifactBytes"],
        "mcpParity.import.totalBytes",
    )
    _require(
        imported.get("chunkBytes") == MCP_CHUNK_BYTES,
        "mcpParity.import.chunkBytes",
    )
    expected_chunks = (
        imported["totalBytes"] + MCP_CHUNK_BYTES - 1
    ) // MCP_CHUNK_BYTES
    _require(
        _is_int(imported.get("chunkCount"))
        and imported["chunkCount"] == expected_chunks,
        "mcpParity.import.chunkCount",
    )
    _require(
        _is_int(imported.get("formatVersion"))
        and imported["formatVersion"] == EXPECTED_FORMAT_VERSION,
        "mcpParity.import.formatVersion",
    )
    _require(
        _is_int(imported.get("snapshotVersion"))
        and imported["snapshotVersion"] == EXPECTED_SNAPSHOT_VERSION,
        "mcpParity.import.snapshotVersion",
    )
    _require(
        "sandbox" in imported and imported["sandbox"] is None,
        "mcpParity.import.sandbox must be null",
    )

    session = section["session"]
    _validate_timing_list("mcpParity.session", session)
    assert isinstance(session, dict)
    _require(session.get("input") == EXPECTED_MCP_INPUT, "mcpParity.session.input")
    _require(session.get("status") == "exited", "mcpParity.session.status")
    _require(
        _is_int(session.get("exitCode")) and session["exitCode"] == 0,
        "mcpParity.session.exitCode",
    )
    _require(
        session.get("output") == EXPECTED_MCP_OUTPUT,
        "mcpParity.session.output",
    )
    _require(
        _is_int(session.get("outputBytes"))
        and session["outputBytes"] == len(EXPECTED_MCP_OUTPUT.encode()),
        "mcpParity.session.outputBytes",
    )
    _require(
        session.get("outputTruncated") is False,
        "mcpParity.session.outputTruncated",
    )
    _require(
        _is_int(session.get("pendingInputBytes"))
        and session["pendingInputBytes"] == 0,
        "mcpParity.session.pendingInputBytes",
    )
    durations = session["durationsMs"]
    outputs = session.get("outputs")
    _require(
        isinstance(outputs, list)
        and len(outputs) == len(durations)
        and all(output == EXPECTED_MCP_OUTPUT for output in outputs),
        "mcpParity.session.outputs must be deterministic",
    )
    statuses = session.get("statuses")
    _require(
        isinstance(statuses, list)
        and len(statuses) == len(durations)
        and all(status == "exited" for status in statuses),
        "mcpParity.session.statuses",
    )
    exit_codes = session.get("exitCodes")
    _require(
        isinstance(exit_codes, list)
        and len(exit_codes) == len(durations)
        and all(_is_int(code) and code == 0 for code in exit_codes),
        "mcpParity.session.exitCodes",
    )

    rejections = section["rejections"]
    _require(isinstance(rejections, dict), "mcpParity.rejections must be an object")
    _require(
        set(rejections) == {"abort", "invalidArtifact"},
        "mcpParity.rejections keys must be exact",
    )
    abort = rejections["abort"]
    _require(isinstance(abort, dict), "mcpParity.rejections.abort")
    _require(
        abort.get("tool") == "sandbox_snapshot_transfer_abort",
        "mcpParity.rejections.abort.tool",
    )
    _require(abort.get("aborted") is True, "mcpParity.rejections.abort.aborted")
    _require(abort.get("released") is True, "mcpParity.rejections.abort.released")
    release_message = abort.get("releaseMessage")
    _require(
        isinstance(release_message, str) and "unknown transfer" in release_message,
        "mcpParity.rejections.abort.releaseMessage",
    )
    invalid = rejections["invalidArtifact"]
    _require(isinstance(invalid, dict), "mcpParity.rejections.invalidArtifact")
    _require(
        invalid.get("tool") == "sandbox_snapshot_import_finish",
        "mcpParity.rejections.invalidArtifact.tool",
    )
    _require(
        invalid.get("isError") is True,
        "mcpParity.rejections.invalidArtifact.isError",
    )
    _require(
        invalid.get("message") == EXPECTED_MCP_INVALID_MESSAGE,
        "mcpParity.rejections.invalidArtifact.message",
    )
    _require(
        invalid.get("transferConsumed") is True,
        "mcpParity.rejections.invalidArtifact.transferConsumed",
    )
    consume_message = invalid.get("consumeMessage")
    _require(
        isinstance(consume_message, str) and "unknown transfer" in consume_message,
        "mcpParity.rejections.invalidArtifact.consumeMessage",
    )
    return section


def validate_payload(payload: dict) -> bool:
    _require(isinstance(payload, dict), "payload must be an object")
    _require(
        set(payload)
        == {"metadata", "cliWorkflow", "wasmTsParity", "mcpParity", "checks"},
        "payload top-level keys must be exact",
    )
    _validate_metadata(payload["metadata"])
    cli = _validate_cli_workflow(payload["cliWorkflow"])
    _validate_wasm_ts_parity(payload["wasmTsParity"], cli)
    _validate_mcp_parity(payload["mcpParity"], cli)

    checks = payload["checks"]
    _require(isinstance(checks, dict), "checks must be an object")
    _require(set(checks) == set(EXPECTED_CHECKS), "checks keys must be exact")
    for key in EXPECTED_CHECKS:
        _require(checks.get(key) is True, f"checks.{key}")

    serialized = json.dumps(payload, ensure_ascii=False)
    for forbidden in find_host_path_fragments(serialized):
        _require(False, f"payload contains host path fragment {forbidden!r}")
    return True
