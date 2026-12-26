"""Pure validation helpers for the M4b1 cached-template access evidence."""

from __future__ import annotations

import datetime as dt
import json
import math
import re
import statistics

SHA256_ALPHABET = frozenset("0123456789abcdef")
FORBIDDEN_SUBSTRINGS = (
    "/Users/",
    "/home/",
    "/private/var/",
    "/var/folders/",
    "/tmp/",
    "/var/tmp/",
    "target/phase2/m4b1-raw-",
    "m4b1-raw-",
)
EXPECTED_VERSION = "dinoe 0.21.0"
EXPECTED_ABI = 11
EXPECTED_IMPORTS = 0
EXPECTED_EXPORTS = 82
EXPECTED_FUNCTIONS = 79
EXPECTED_MCP_TOOL_COUNT = 17
EXPECTED_TEMPLATE_BUDGET = 500_000_000
EXPECTED_CORE_DEFAULT_MAX_STEPS = 10_000_000
EXPECTED_TEMPLATE_STDOUT = "py-ok (3, 11)\n"
EXPECTED_TEMPLATE_SOURCE = "python:3.11-alpine3.22"
EXPECTED_TEMPLATE_REPO_DIGEST = (
    "python@sha256:"
    "a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489"
)
EXPECTED_TEMPLATE_REFERENCE = "docker.io/library/py:3.11"
EXPECTED_IMAGE_ARCHITECTURE = "linux/arm64"
MAX_IMAGE_REFS_BYTES = 512 * 1024
MAX_IMAGE_MANIFEST_BYTES = 16 * 1024
MAX_ENCODED_FILESYSTEM_BYTES = 384 * 1024 * 1024
EXPECTED_CHECKS = (
    "cacheReadOnly",
    "cliCacheParity",
    "mcpImageParity",
    "tsImageParity",
    "overlayParity",
    "templatePythonParity",
    "templateBudget",
    "invalidRejected",
    "noHostPaths",
    "abiSurface",
)

EXPECTED_CLI_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache'
)
EXPECTED_CLI_MISSING_HINT = (
    "pull the image with `dinoe pull docker.io/library/m4b1-missing:latest "
    "--rootfs <DIR>` or `--oci <DIR>` (or an allowlisted registry), or list "
    "cached images with `dinoe image ls`"
)
EXPECTED_RUST_INVALID_MESSAGE = (
    'invalid image reference "https://example.test/a": reference must not '
    "include a URL scheme; pass host/repository[:tag][@digest]"
)
EXPECTED_CLI_INVALID_HINT = (
    "image references use registry/repository[:tag][@sha256:...]; provenance "
    "must be bounded printable metadata without host paths"
)
EXPECTED_MCP_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache; list '
    "cached images with `image_ls` or pull host-side with `dinoe pull "
    'docker.io/library/m4b1-missing:latest`'
)
EXPECTED_MCP_INVALID_MESSAGE = EXPECTED_RUST_INVALID_MESSAGE
EXPECTED_TS_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache'
)
EXPECTED_TS_INVALID_MESSAGE = (
    "invalid OCI image reference: reference must not include a URL scheme; "
    "pass host/repository[:tag][@digest]"
)

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

TOP_LEVEL_KEYS = ("metadata", "cliCache", "mcpAccess", "tsAccess", "checks")
METADATA_KEYS = (
    "timestamp_utc",
    "host",
    "git_head",
    "git_dirty",
    "dinoe",
    "wasm",
    "echo_fixture",
    "abi_fixture",
    "abi_script",
    "script",
    "harness",
    "ts_probe",
    "template",
)
HOST_KEYS = ("platform", "machine", "cpu_brand")
DINOE_KEYS = ("version", "sha256", "bytes")
WASM_KEYS = ("sha256", "bytes", "abi", "imports", "exports", "functions", "embedded")
EMBEDDED_KEYS = (
    "path",
    "sha256",
    "bytes",
    "module_sha256",
    "module_bytes",
    "constants_sha256",
    "constants_bytes",
    "sdk_wasm_path",
    "sdk_wasm_sha256",
    "sdk_wasm_bytes",
    "matches_release",
)
TEMPLATE_KEYS = (
    "source",
    "repo_digest",
    "reference",
    "manifest_digest",
    "rootfs_digest",
    "architecture",
    "provenance",
)
FILE_META_KEYS = ("path", "sha256", "bytes")
IMAGE_INFO_KEYS = (
    "reference",
    "manifestDigest",
    "rootfsDigest",
    "architecture",
    "provenance",
)
IMAGE_PROVENANCE_KEYS = ("source",)
CACHE_KEYS = (
    "refsBytes",
    "refsSha256",
    "manifestBytes",
    "manifestSha256",
    "blobBytes",
    "blobSha256",
    "totalBytes",
    "refCount",
    "refsValid",
    "digestsVerified",
    "blobVersion",
    "unchanged",
)
CLI_KEYS = ("pull", "cache", "createBase", "createOverlay", "execPython", "rejections")
CLI_PULL_KEYS = ("command", "durationsMs", "summary", "exitCode", "stderr", "info")
CLI_CREATE_KEYS = (
    "command",
    "durationsMs",
    "summary",
    "exitCode",
    "stderr",
    "sandbox",
    "seed",
    "snapshots",
    "fsSha256",
    "fsBytes",
)
CLI_EXEC_KEYS = (
    "command",
    "durationsMs",
    "summary",
    "exitCode",
    "stderr",
    "status",
    "guestExitCode",
    "stdout",
    "stderrOutput",
    "steps",
    "unsupportedSyscalls",
    "defaultMaxSteps",
)
CLI_REJECTION_KEYS = (
    "command",
    "exitCode",
    "stderr",
    "status",
    "errorKind",
    "message",
    "hint",
    "sandboxCreated",
)
MCP_KEYS = (
    "command",
    "toolCount",
    "imageLs",
    "createBase",
    "createOverlay",
    "execPython",
    "rejections",
)
MCP_IMAGE_LS_KEYS = ("command", "durationsMs", "summary", "images")
MCP_CREATE_KEYS = (
    "command",
    "durationsMs",
    "summary",
    "sandbox",
    "seed",
    "snapshots",
    "fsSha256",
    "fsBytes",
)
MCP_EXEC_KEYS = (
    "command",
    "durationsMs",
    "summary",
    "status",
    "exitCode",
    "stdout",
    "stderrOutput",
    "steps",
    "unsupportedSyscalls",
    "maxStepsSchemaMaximum",
)
MCP_REJECTION_KEYS = ("tool", "arguments", "isError", "message", "sandboxCreated")
TS_KEYS = (
    "command",
    "exitCode",
    "stderr",
    "cache",
    "createBase",
    "createOverlay",
    "execPython",
    "rejections",
)
TS_CACHE_KEYS = ("list", "info", "get")
TS_LIST_KEYS = ("command", "durationsMs", "summary", "images")
TS_INFO_KEYS = ("command", "durationsMs", "summary", "info")
TS_GET_KEYS = ("command", "durationsMs", "summary", "info", "bytes", "sha256")
TS_CREATE_KEYS = (
    "command",
    "durationsMs",
    "summary",
    "sandbox",
    "seed",
    "snapshots",
    "fsSha256",
    "fsBytes",
)
TS_EXEC_KEYS = (
    "command",
    "durationsMs",
    "summary",
    "status",
    "exitCode",
    "stdout",
    "stderrOutput",
    "steps",
    "unsupportedSyscalls",
    "templateDefaultMaxSteps",
    "coreDefaultMaxSteps",
)
TS_REJECTION_KEYS = ("operation", "message", "sandboxCreated")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _require_keys(name: str, obj: object, keys: tuple[str, ...]) -> None:
    _require(isinstance(obj, dict), f"{name} must be an object")
    assert isinstance(obj, dict)
    _require(set(obj) == set(keys), f"{name} keys must be exact")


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


def _validate_timing(name: str, run: object) -> None:
    _require(isinstance(run, dict), f"{name} must be an object")
    assert isinstance(run, dict)
    command = run.get("command")
    _require(isinstance(command, str) and bool(command), f"{name}.command")
    durations = run.get("durationsMs")
    _require(
        isinstance(durations, list) and len(durations) >= 1,
        f"{name}.durationsMs must be a non-empty list",
    )
    assert isinstance(durations, list)
    _require(
        all(_is_number(value) and value >= 0 for value in durations),
        f"{name}.durationsMs values",
    )
    _require(
        run.get("summary") == summarize_durations(durations),
        f"{name}.summary does not match durationsMs",
    )


def _validate_process_timing(name: str, run: object) -> None:
    _validate_timing(name, run)
    assert isinstance(run, dict)
    _require(
        _is_int(run.get("exitCode")) and run["exitCode"] == 0,
        f"{name}.exitCode",
    )
    _require(run.get("stderr") == "", f"{name}.stderr must be empty")


def _validate_sha256(name: str, value: object) -> str:
    _require(_is_hex(value, 64), f"{name} must be 64 lowercase hex digits")
    assert isinstance(value, str)
    return value


def _validate_digest(name: str, value: object) -> str:
    _require(
        isinstance(value, str)
        and value.startswith("sha256:")
        and _is_hex(value[len("sha256:") :], 64),
        f"{name} must be sha256:<64 lowercase hex>",
    )
    assert isinstance(value, str)
    return value


def _validate_file_meta(name: str, meta: object, expected_path: str) -> None:
    _require_keys(name, meta, FILE_META_KEYS)
    assert isinstance(meta, dict)
    _require(meta.get("path") == expected_path, f"{name}.path")
    _validate_sha256(f"{name}.sha256", meta.get("sha256"))
    _require(
        _is_int(meta.get("bytes")) and meta["bytes"] > 0,
        f"{name}.bytes",
    )


def _validate_embedded_wasm(embedded: object, wasm: dict) -> None:
    _require_keys("metadata.wasm.embedded", embedded, EMBEDDED_KEYS)
    assert isinstance(embedded, dict)
    _require(
        embedded.get("path") == "sdk/typescript/src/wasm.generated.ts",
        "metadata.wasm.embedded.path",
    )
    _validate_sha256("metadata.wasm.embedded.sha256", embedded.get("sha256"))
    _require(
        _is_int(embedded.get("bytes")) and embedded["bytes"] > 0,
        "metadata.wasm.embedded.bytes",
    )
    for key in ("module_sha256", "constants_sha256", "sdk_wasm_sha256"):
        _validate_sha256(f"metadata.wasm.embedded.{key}", embedded.get(key))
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
    _require_keys("metadata", metadata, METADATA_KEYS)
    assert isinstance(metadata, dict)
    _require(
        _is_utc_timestamp(metadata.get("timestamp_utc")),
        "metadata.timestamp_utc",
    )
    host = metadata.get("host")
    _require_keys("metadata.host", host, HOST_KEYS)
    assert isinstance(host, dict)
    for key in HOST_KEYS:
        _require(
            isinstance(host.get(key), str) and bool(host[key]),
            f"metadata.host.{key}",
        )
    _require(
        _is_hex(metadata.get("git_head"), 40),
        "metadata.git_head",
    )
    _require(
        metadata.get("git_dirty") is False,
        "metadata.git_dirty must be false for recorded evidence",
    )

    dinoe = metadata.get("dinoe")
    _require_keys("metadata.dinoe", dinoe, DINOE_KEYS)
    assert isinstance(dinoe, dict)
    _require(dinoe.get("version") == EXPECTED_VERSION, "metadata.dinoe.version")
    _validate_sha256("metadata.dinoe.sha256", dinoe.get("sha256"))
    _require(
        _is_int(dinoe.get("bytes")) and dinoe["bytes"] > 0,
        "metadata.dinoe.bytes",
    )

    wasm = metadata.get("wasm")
    _require_keys("metadata.wasm", wasm, WASM_KEYS)
    assert isinstance(wasm, dict)
    _validate_sha256("metadata.wasm.sha256", wasm.get("sha256"))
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
    _validate_embedded_wasm(wasm.get("embedded"), wasm)

    _validate_file_meta(
        "metadata.echo_fixture",
        metadata.get("echo_fixture"),
        "guest/fixtures/echo.elf",
    )
    _validate_file_meta(
        "metadata.abi_fixture",
        metadata.get("abi_fixture"),
        "guest/fixtures/abi.elf",
    )
    _validate_file_meta(
        "metadata.abi_script",
        metadata.get("abi_script"),
        "scripts/check-wasm-abi.py",
    )
    _validate_file_meta(
        "metadata.script",
        metadata.get("script"),
        "bench/run_m4b1_template_access.py",
    )
    _validate_file_meta(
        "metadata.harness",
        metadata.get("harness"),
        "bench/m4b1_harness.py",
    )
    _validate_file_meta(
        "metadata.ts_probe",
        metadata.get("ts_probe"),
        "bench/m4b1_ts_probe.ts",
    )

    template = metadata.get("template")
    _require_keys("metadata.template", template, TEMPLATE_KEYS)
    assert isinstance(template, dict)
    _require(
        template.get("source") == EXPECTED_TEMPLATE_SOURCE,
        "metadata.template.source",
    )
    _require(
        template.get("repo_digest") == EXPECTED_TEMPLATE_REPO_DIGEST,
        "metadata.template.repo_digest",
    )
    _require(
        template.get("reference") == EXPECTED_TEMPLATE_REFERENCE,
        "metadata.template.reference",
    )
    _validate_digest(
        "metadata.template.manifest_digest", template.get("manifest_digest")
    )
    _validate_digest(
        "metadata.template.rootfs_digest", template.get("rootfs_digest")
    )
    _require(
        template.get("architecture") == EXPECTED_IMAGE_ARCHITECTURE,
        "metadata.template.architecture",
    )
    provenance = template.get("provenance")
    _require_keys("metadata.template.provenance", provenance, IMAGE_PROVENANCE_KEYS)
    assert isinstance(provenance, dict)
    _require(
        provenance.get("source") == "rootfs",
        "metadata.template.provenance.source",
    )
    return metadata


def _validate_image_info(name: str, info: object) -> dict:
    _require_keys(name, info, IMAGE_INFO_KEYS)
    assert isinstance(info, dict)
    _require(
        info.get("reference") == EXPECTED_TEMPLATE_REFERENCE,
        f"{name}.reference",
    )
    _validate_digest(f"{name}.manifestDigest", info.get("manifestDigest"))
    _validate_digest(f"{name}.rootfsDigest", info.get("rootfsDigest"))
    _require(
        info.get("architecture") == EXPECTED_IMAGE_ARCHITECTURE,
        f"{name}.architecture",
    )
    provenance = info.get("provenance")
    _require_keys(f"{name}.provenance", provenance, IMAGE_PROVENANCE_KEYS)
    assert isinstance(provenance, dict)
    _require(
        provenance.get("source") == "rootfs",
        f"{name}.provenance.source",
    )
    return info


def _validate_seed(name: str, value: object) -> None:
    _require(
        isinstance(value, str) and value.isdigit() and bool(value),
        f"{name} must be a decimal string",
    )


def _validate_create_record(
    name: str,
    record: object,
    *,
    keys: tuple[str, ...],
    process: bool,
    expected_sandbox: str,
) -> dict:
    _require_keys(name, record, keys)
    assert isinstance(record, dict)
    if process:
        _validate_process_timing(name, record)
    else:
        _validate_timing(name, record)
    _require(record.get("sandbox") == expected_sandbox, f"{name}.sandbox")
    _validate_seed(f"{name}.seed", record.get("seed"))
    _require(record.get("snapshots") == [], f"{name}.snapshots")
    _validate_sha256(f"{name}.fsSha256", record.get("fsSha256"))
    _require(
        _is_int(record.get("fsBytes")) and record["fsBytes"] > 0,
        f"{name}.fsBytes",
    )
    return record


def _validate_exec_python(
    name: str,
    run: object,
    *,
    keys: tuple[str, ...],
    process: bool,
    exit_key: str,
    needles: tuple[str, ...],
) -> dict:
    _require_keys(name, run, keys)
    assert isinstance(run, dict)
    if process:
        _validate_process_timing(name, run)
    else:
        _validate_timing(name, run)
    _require(run.get("status") == "exited", f"{name}.status")
    _require(
        _is_int(run.get(exit_key)) and run[exit_key] == 0,
        f"{name}.{exit_key}",
    )
    _require(
        run.get("stdout") == EXPECTED_TEMPLATE_STDOUT,
        f"{name}.stdout",
    )
    _require(run.get("stderrOutput") == "", f"{name}.stderrOutput")
    _require(
        _is_int(run.get("steps")) and run["steps"] > 0,
        f"{name}.steps",
    )
    unsupported = run.get("unsupportedSyscalls")
    _require(
        isinstance(unsupported, list) and unsupported == [],
        f"{name}.unsupportedSyscalls must be []",
    )
    command = run.get("command", "")
    for needle in needles:
        _require(needle in command, f"{name}.command must mention {needle!r}")
    return run


def _validate_cli_rejections(rejections: object) -> None:
    _require_keys("cliCache.rejections", rejections, ("missingImage", "invalidImage"))
    assert isinstance(rejections, dict)
    missing = rejections.get("missingImage")
    _require_keys("cliCache.rejections.missingImage", missing, CLI_REJECTION_KEYS)
    assert isinstance(missing, dict)
    _require(
        isinstance(missing.get("command"), str)
        and all(
            needle in missing["command"]
            for needle in ("create", "cli-missing", "m4b1-missing", "--json")
        ),
        "cliCache.rejections.missingImage.command",
    )
    _require(
        _is_int(missing.get("exitCode")) and missing["exitCode"] == 1,
        "cliCache.rejections.missingImage.exitCode",
    )
    _require(missing.get("stderr") == "", "cliCache.rejections.missingImage.stderr")
    _require(missing.get("status") == "error", "cliCache.rejections.missingImage.status")
    _require(
        missing.get("errorKind") == "not_found",
        "cliCache.rejections.missingImage.errorKind",
    )
    _require(
        missing.get("message") == EXPECTED_CLI_MISSING_MESSAGE,
        "cliCache.rejections.missingImage.message",
    )
    _require(
        missing.get("hint") == EXPECTED_CLI_MISSING_HINT,
        "cliCache.rejections.missingImage.hint",
    )
    _require(
        missing.get("sandboxCreated") is False,
        "cliCache.rejections.missingImage.sandboxCreated",
    )

    invalid = rejections.get("invalidImage")
    _require_keys("cliCache.rejections.invalidImage", invalid, CLI_REJECTION_KEYS)
    assert isinstance(invalid, dict)
    _require(
        isinstance(invalid.get("command"), str)
        and all(
            needle in invalid["command"]
            for needle in ("create", "cli-invalid", "https://example.test/a", "--json")
        ),
        "cliCache.rejections.invalidImage.command",
    )
    _require(
        _is_int(invalid.get("exitCode")) and invalid["exitCode"] == 1,
        "cliCache.rejections.invalidImage.exitCode",
    )
    _require(invalid.get("stderr") == "", "cliCache.rejections.invalidImage.stderr")
    _require(invalid.get("status") == "error", "cliCache.rejections.invalidImage.status")
    _require(
        invalid.get("errorKind") == "invalid_input",
        "cliCache.rejections.invalidImage.errorKind",
    )
    _require(
        invalid.get("message") == EXPECTED_RUST_INVALID_MESSAGE,
        "cliCache.rejections.invalidImage.message",
    )
    _require(
        invalid.get("hint") == EXPECTED_CLI_INVALID_HINT,
        "cliCache.rejections.invalidImage.hint",
    )
    _require(
        invalid.get("sandboxCreated") is False,
        "cliCache.rejections.invalidImage.sandboxCreated",
    )


def _validate_cli_cache(cli: object) -> dict:
    _require_keys("cliCache", cli, CLI_KEYS)
    assert isinstance(cli, dict)

    pull = cli.get("pull")
    _require_keys("cliCache.pull", pull, CLI_PULL_KEYS)
    assert isinstance(pull, dict)
    _validate_process_timing("cliCache.pull", pull)
    info = _validate_image_info("cliCache.pull.info", pull.get("info"))

    cache = cli.get("cache")
    _require_keys("cliCache.cache", cache, CACHE_KEYS)
    assert isinstance(cache, dict)
    refs_bytes = cache.get("refsBytes")
    manifest_bytes = cache.get("manifestBytes")
    blob_bytes = cache.get("blobBytes")
    _require(
        _is_int(refs_bytes) and 0 < refs_bytes <= MAX_IMAGE_REFS_BYTES,
        "cliCache.cache.refsBytes",
    )
    _validate_sha256("cliCache.cache.refsSha256", cache.get("refsSha256"))
    _require(
        _is_int(manifest_bytes) and 0 < manifest_bytes <= MAX_IMAGE_MANIFEST_BYTES,
        "cliCache.cache.manifestBytes",
    )
    _validate_sha256("cliCache.cache.manifestSha256", cache.get("manifestSha256"))
    _require(
        _is_int(blob_bytes) and 0 < blob_bytes <= MAX_ENCODED_FILESYSTEM_BYTES,
        "cliCache.cache.blobBytes",
    )
    _validate_sha256("cliCache.cache.blobSha256", cache.get("blobSha256"))
    _require(
        cache.get("manifestSha256") == info["manifestDigest"][len("sha256:") :],
        "cliCache.cache.manifestSha256 must match manifestDigest",
    )
    _require(
        cache.get("blobSha256") == info["rootfsDigest"][len("sha256:") :],
        "cliCache.cache.blobSha256 must match rootfsDigest",
    )
    _require(
        _is_int(cache.get("totalBytes"))
        and cache["totalBytes"] == refs_bytes + manifest_bytes + blob_bytes,
        "cliCache.cache.totalBytes",
    )
    _require(
        _is_int(cache.get("refCount")) and cache["refCount"] == 1,
        "cliCache.cache.refCount",
    )
    _require(cache.get("refsValid") is True, "cliCache.cache.refsValid")
    _require(cache.get("digestsVerified") is True, "cliCache.cache.digestsVerified")
    _require(
        _is_int(cache.get("blobVersion")) and cache["blobVersion"] == 3,
        "cliCache.cache.blobVersion",
    )
    _require(cache.get("unchanged") is True, "cliCache.cache.unchanged")

    base = _validate_create_record(
        "cliCache.createBase",
        cli.get("createBase"),
        keys=CLI_CREATE_KEYS,
        process=True,
        expected_sandbox="cli-py",
    )
    _require(
        base["fsSha256"] == cache["blobSha256"]
        and base["fsBytes"] == cache["blobBytes"],
        "cliCache.createBase must equal the cached rootfs blob",
    )
    overlay = _validate_create_record(
        "cliCache.createOverlay",
        cli.get("createOverlay"),
        keys=CLI_CREATE_KEYS,
        process=True,
        expected_sandbox="cli-overlay",
    )
    _require(
        overlay["fsSha256"] != cache["blobSha256"]
        and overlay["fsBytes"] != cache["blobBytes"],
        "cliCache.createOverlay must differ from the cached blob",
    )

    exec_python = _validate_exec_python(
        "cliCache.execPython",
        cli.get("execPython"),
        keys=CLI_EXEC_KEYS,
        process=True,
        exit_key="guestExitCode",
        needles=("/usr/local/bin/python3", "-S", "-c"),
    )
    _require(
        _is_int(exec_python.get("defaultMaxSteps"))
        and exec_python["defaultMaxSteps"] == EXPECTED_TEMPLATE_BUDGET,
        "cliCache.execPython.defaultMaxSteps",
    )
    _validate_cli_rejections(cli.get("rejections"))
    return cli


def _validate_mcp_rejections(rejections: object) -> None:
    _require_keys("mcpAccess.rejections", rejections, ("missingImage", "invalidImage"))
    assert isinstance(rejections, dict)
    for key, sandbox, ref, expected_message in (
        (
            "missingImage",
            "mcp-missing",
            "m4b1-missing",
            EXPECTED_MCP_MISSING_MESSAGE,
        ),
        (
            "invalidImage",
            "mcp-invalid",
            "https://example.test/a",
            EXPECTED_MCP_INVALID_MESSAGE,
        ),
    ):
        name = f"mcpAccess.rejections.{key}"
        item = rejections.get(key)
        _require_keys(name, item, MCP_REJECTION_KEYS)
        assert isinstance(item, dict)
        _require(item.get("tool") == "sandbox_create", f"{name}.tool")
        _require(
            item.get("arguments") == {"name": sandbox, "image": ref},
            f"{name}.arguments",
        )
        _require(item.get("isError") is True, f"{name}.isError")
        _require(item.get("message") == expected_message, f"{name}.message")
        _require(item.get("sandboxCreated") is False, f"{name}.sandboxCreated")


def _validate_mcp_access(mcp: object, info: dict, cache: dict) -> dict:
    _require_keys("mcpAccess", mcp, MCP_KEYS)
    assert isinstance(mcp, dict)
    _require(mcp.get("command") == "dinoe --store <store> mcp", "mcpAccess.command")
    _require(
        _is_int(mcp.get("toolCount"))
        and mcp["toolCount"] == EXPECTED_MCP_TOOL_COUNT,
        "mcpAccess.toolCount",
    )

    image_ls = mcp.get("imageLs")
    _require_keys("mcpAccess.imageLs", image_ls, MCP_IMAGE_LS_KEYS)
    assert isinstance(image_ls, dict)
    _validate_timing("mcpAccess.imageLs", image_ls)
    _require("image_ls" in image_ls.get("command", ""), "mcpAccess.imageLs.command")
    images = image_ls.get("images")
    _require(
        isinstance(images, list) and len(images) == 1,
        "mcpAccess.imageLs.images",
    )
    assert isinstance(images, list)
    listed = _validate_image_info("mcpAccess.imageLs.images[0]", images[0])
    _require(listed == info, "mcpAccess.imageLs must match the cached ImageInfo")

    base = _validate_create_record(
        "mcpAccess.createBase",
        mcp.get("createBase"),
        keys=MCP_CREATE_KEYS,
        process=False,
        expected_sandbox="mcp-py",
    )
    _require(
        base["fsSha256"] == cache["blobSha256"]
        and base["fsBytes"] == cache["blobBytes"],
        "mcpAccess.createBase must equal the cached rootfs blob",
    )
    overlay = _validate_create_record(
        "mcpAccess.createOverlay",
        mcp.get("createOverlay"),
        keys=MCP_CREATE_KEYS,
        process=False,
        expected_sandbox="mcp-overlay",
    )
    _require(
        overlay["fsSha256"] != cache["blobSha256"]
        and overlay["fsBytes"] != cache["blobBytes"],
        "mcpAccess.createOverlay must differ from the cached blob",
    )

    exec_python = _validate_exec_python(
        "mcpAccess.execPython",
        mcp.get("execPython"),
        keys=MCP_EXEC_KEYS,
        process=False,
        exit_key="exitCode",
        needles=("sandbox_exec", "/usr/local/bin/python3", "-S", "-c"),
    )
    _require(
        _is_int(exec_python.get("maxStepsSchemaMaximum"))
        and exec_python["maxStepsSchemaMaximum"] == EXPECTED_TEMPLATE_BUDGET,
        "mcpAccess.execPython.maxStepsSchemaMaximum",
    )
    _validate_mcp_rejections(mcp.get("rejections"))
    return mcp


def _validate_ts_rejections(rejections: object) -> None:
    _require_keys("tsAccess.rejections", rejections, ("missingImage", "invalidImage"))
    assert isinstance(rejections, dict)
    for key, sandbox, ref, expected_message in (
        (
            "missingImage",
            "ts-missing",
            "m4b1-missing",
            EXPECTED_TS_MISSING_MESSAGE,
        ),
        (
            "invalidImage",
            "ts-invalid",
            "https://example.test/a",
            EXPECTED_TS_INVALID_MESSAGE,
        ),
    ):
        name = f"tsAccess.rejections.{key}"
        item = rejections.get(key)
        _require_keys(name, item, TS_REJECTION_KEYS)
        assert isinstance(item, dict)
        operation = item.get("operation")
        _require(
            isinstance(operation, str)
            and "LocalSandboxStore.create" in operation
            and sandbox in operation
            and ref in operation,
            f"{name}.operation",
        )
        _require(item.get("message") == expected_message, f"{name}.message")
        _require(item.get("sandboxCreated") is False, f"{name}.sandboxCreated")


def _validate_ts_access(ts: object, info: dict, cache: dict) -> dict:
    _require_keys("tsAccess", ts, TS_KEYS)
    assert isinstance(ts, dict)
    _require(
        ts.get("command")
        == "bun bench/m4b1_ts_probe.ts --store <store> --image py:3.11",
        "tsAccess.command",
    )
    _require(_is_int(ts.get("exitCode")) and ts["exitCode"] == 0, "tsAccess.exitCode")
    _require(ts.get("stderr") == "", "tsAccess.stderr must be empty")

    ts_cache = ts.get("cache")
    _require_keys("tsAccess.cache", ts_cache, TS_CACHE_KEYS)
    assert isinstance(ts_cache, dict)
    listed = ts_cache.get("list")
    _require_keys("tsAccess.cache.list", listed, TS_LIST_KEYS)
    assert isinstance(listed, dict)
    _validate_timing("tsAccess.cache.list", listed)
    _require(
        "list" in listed.get("command", ""),
        "tsAccess.cache.list.command",
    )
    images = listed.get("images")
    _require(
        isinstance(images, list) and len(images) == 1,
        "tsAccess.cache.list.images",
    )
    assert isinstance(images, list)
    listed_info = _validate_image_info("tsAccess.cache.list.images[0]", images[0])
    _require(listed_info == info, "tsAccess.cache.list must match the cached ImageInfo")

    info_section = ts_cache.get("info")
    _require_keys("tsAccess.cache.info", info_section, TS_INFO_KEYS)
    assert isinstance(info_section, dict)
    _validate_timing("tsAccess.cache.info", info_section)
    _require("info" in info_section.get("command", ""), "tsAccess.cache.info.command")
    info_value = _validate_image_info("tsAccess.cache.info.info", info_section.get("info"))
    _require(info_value == info, "tsAccess.cache.info must match the cached ImageInfo")

    get_section = ts_cache.get("get")
    _require_keys("tsAccess.cache.get", get_section, TS_GET_KEYS)
    assert isinstance(get_section, dict)
    _validate_timing("tsAccess.cache.get", get_section)
    _require("get" in get_section.get("command", ""), "tsAccess.cache.get.command")
    get_info = _validate_image_info("tsAccess.cache.get.info", get_section.get("info"))
    _require(get_info == info, "tsAccess.cache.get.info must match cached ImageInfo")
    _validate_sha256("tsAccess.cache.get.sha256", get_section.get("sha256"))
    _require(
        _is_int(get_section.get("bytes")) and get_section["bytes"] > 0,
        "tsAccess.cache.get.bytes",
    )
    _require(
        get_section["sha256"] == cache["blobSha256"]
        and get_section["bytes"] == cache["blobBytes"],
        "tsAccess.cache.get bytes/sha256 must match the cached rootfs blob",
    )

    base = _validate_create_record(
        "tsAccess.createBase",
        ts.get("createBase"),
        keys=TS_CREATE_KEYS,
        process=False,
        expected_sandbox="ts-py",
    )
    _require(
        base["fsSha256"] == cache["blobSha256"]
        and base["fsBytes"] == cache["blobBytes"],
        "tsAccess.createBase must equal the cached rootfs blob",
    )
    overlay = _validate_create_record(
        "tsAccess.createOverlay",
        ts.get("createOverlay"),
        keys=TS_CREATE_KEYS,
        process=False,
        expected_sandbox="ts-overlay",
    )
    _require(
        overlay["fsSha256"] != cache["blobSha256"]
        and overlay["fsBytes"] != cache["blobBytes"],
        "tsAccess.createOverlay must differ from the cached blob",
    )

    exec_python = _validate_exec_python(
        "tsAccess.execPython",
        ts.get("execPython"),
        keys=TS_EXEC_KEYS,
        process=False,
        exit_key="exitCode",
        needles=("LocalSandboxStore.exec", "/usr/local/bin/python3", "-S", "-c"),
    )
    _require(
        _is_int(exec_python.get("templateDefaultMaxSteps"))
        and exec_python["templateDefaultMaxSteps"] == EXPECTED_TEMPLATE_BUDGET,
        "tsAccess.execPython.templateDefaultMaxSteps",
    )
    _require(
        _is_int(exec_python.get("coreDefaultMaxSteps"))
        and exec_python["coreDefaultMaxSteps"] == EXPECTED_CORE_DEFAULT_MAX_STEPS,
        "tsAccess.execPython.coreDefaultMaxSteps",
    )
    _validate_ts_rejections(ts.get("rejections"))
    return ts


def validate_payload(payload: dict) -> bool:
    _require_keys("payload", payload, TOP_LEVEL_KEYS)
    assert isinstance(payload, dict)
    metadata = _validate_metadata(payload.get("metadata"))
    cli = _validate_cli_cache(payload.get("cliCache"))
    info = cli["pull"]["info"]
    cache = cli["cache"]
    mcp = _validate_mcp_access(payload.get("mcpAccess"), info, cache)
    ts = _validate_ts_access(payload.get("tsAccess"), info, cache)

    template = metadata["template"]
    _require(
        template["reference"] == info["reference"]
        and template["architecture"] == info["architecture"]
        and template["provenance"] == info["provenance"]
        and template["manifest_digest"] == info["manifestDigest"]
        and template["rootfs_digest"] == info["rootfsDigest"],
        "metadata.template must match the cached ImageInfo",
    )

    cli_overlay = cli["createOverlay"]
    mcp_overlay = mcp["createOverlay"]
    ts_overlay = ts["createOverlay"]
    _require(
        cli_overlay["fsSha256"] == mcp_overlay["fsSha256"] == ts_overlay["fsSha256"]
        and cli_overlay["fsBytes"] == mcp_overlay["fsBytes"] == ts_overlay["fsBytes"],
        "overlay sandboxes must be byte-identical across CLI, MCP and TS",
    )

    cli_exec = cli["execPython"]
    mcp_exec = mcp["execPython"]
    ts_exec = ts["execPython"]
    steps = cli_exec["steps"]
    _require(
        steps == mcp_exec["steps"] == ts_exec["steps"],
        "template Python steps must match across CLI, MCP and TS",
    )
    _require(
        steps > EXPECTED_CORE_DEFAULT_MAX_STEPS and steps <= EXPECTED_TEMPLATE_BUDGET,
        "template Python steps must exceed the 10M core default and fit the 500M budget",
    )

    checks = payload.get("checks")
    _require_keys("checks", checks, EXPECTED_CHECKS)
    assert isinstance(checks, dict)
    for key in EXPECTED_CHECKS:
        _require(checks.get(key) is True, f"checks.{key}")

    serialized = json.dumps(payload, ensure_ascii=False)
    for forbidden in find_host_path_fragments(serialized):
        _require(False, f"payload contains host path fragment {forbidden!r}")
    return True
