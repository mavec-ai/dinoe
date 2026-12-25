"""Pure validation helpers for the M4a1 time-to-first-task benchmark.

Kept free of side effects so the benchmark runner and unit tests share the
exact output-shape checks without running Dinoe or touching the host store.
"""

from __future__ import annotations

import base64
import json
import math
import statistics

MAX_REPORT_BYTES = 4 * 1024 * 1024
VALID_STATUSES = frozenset(
    {"exited", "step_limit", "deadlock", "network_wait", "fault"}
)
SHA256_ALPHABET = frozenset("0123456789abcdef")
FORBIDDEN_SUBSTRINGS = (
    "/Users/",
    "/private/var/",
    "target/phase2/m4a1-dx-",
    "m4a1-dx-",
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _is_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _is_hex(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(ch in SHA256_ALPHABET for ch in value)
    )


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def decode_run_json(data: bytes) -> dict:
    """Decode and validate one `dinoe run --json` report.

    Returns a copy whose `stdout`/`stderr` fields are the decoded UTF-8 text.
    """
    _require(
        isinstance(data, (bytes, bytearray)),
        "run report must be bytes",
    )
    _require(
        len(data) <= MAX_REPORT_BYTES,
        f"run report exceeds {MAX_REPORT_BYTES} bytes",
    )
    try:
        obj = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError(f"invalid run JSON: {err}") from err
    _require(isinstance(obj, dict), "run report must be a JSON object")
    for key in (
        "status",
        "exitCode",
        "steps",
        "stdout",
        "stderr",
        "unsupportedSyscalls",
        "fault",
    ):
        _require(key in obj, f"run report is missing {key!r}")
    _require(obj["status"] in VALID_STATUSES, f"invalid status {obj['status']!r}")
    _require(
        _is_int(obj["steps"]) and obj["steps"] >= 0,
        "steps must be a non-negative integer",
    )
    exit_code = obj["exitCode"]
    _require(
        exit_code is None or _is_int(exit_code),
        "exitCode must be an integer or null",
    )
    unsupported = obj["unsupportedSyscalls"]
    _require(
        isinstance(unsupported, list)
        and all(_is_int(nr) and nr >= 0 for nr in unsupported),
        "unsupportedSyscalls must be a list of non-negative integers",
    )
    decoded: dict[str, object] = {}
    for key in ("stdout", "stderr"):
        encoded = obj[key]
        _require(isinstance(encoded, str), f"{key} must be base64 text")
        try:
            raw = base64.b64decode(encoded.encode("ascii"), validate=True)
        except Exception as err:  # noqa: BLE001 - report as validation error
            raise ValueError(f"{key} is not valid base64: {err}") from err
        try:
            decoded[key] = raw.decode("utf-8")
        except UnicodeDecodeError as err:
            raise ValueError(f"{key} is not valid UTF-8: {err}") from err
    result = dict(obj)
    result["stdout"] = decoded["stdout"]
    result["stderr"] = decoded["stderr"]
    return result


def summarize_durations(values_ms: list | tuple) -> dict:
    """Return min/median/max for a non-empty list of finite non-negative ms."""
    _require(
        isinstance(values_ms, (list, tuple)) and len(values_ms) >= 1,
        "durations must be a non-empty list",
    )
    clean: list[float] = []
    for value in values_ms:
        _require(
            _is_number(value) and value >= 0,
            f"invalid duration {value!r}",
        )
        clean.append(float(value))
    return {
        "runs": len(clean),
        "minMs": round(min(clean), 4),
        "medianMs": round(statistics.median(clean), 4),
        "maxMs": round(max(clean), 4),
    }


def _validate_run(
    name: str,
    run: object,
    expected_stdout: str,
) -> None:
    _require(isinstance(run, dict), f"runs.{name} must be an object")
    _require(isinstance(run.get("command"), str) and run["command"], f"runs.{name}.command")
    durations = run.get("durationsMs")
    _require(
        isinstance(durations, list) and len(durations) >= 1,
        f"runs.{name}.durationsMs must be a non-empty list",
    )
    try:
        summary = summarize_durations(durations)
    except ValueError as err:
        raise ValueError(f"runs.{name}.durationsMs: {err}") from err
    _require(
        run.get("summary") == summary,
        f"runs.{name}.summary does not match durationsMs",
    )
    _require(run.get("status") == "exited", f"runs.{name}.status must be exited")
    _require(run.get("exitCode") == 0, f"runs.{name}.exitCode must be 0")
    _require(
        run.get("stdout") == expected_stdout,
        f"runs.{name}.stdout mismatch",
    )
    _require(run.get("stderr") == "", f"runs.{name}.stderr must be empty")


def validate_payload(payload: dict) -> bool:
    """Validate the complete M4a1 DX benchmark payload."""
    _require(isinstance(payload, dict), "payload must be an object")
    for key in ("metadata", "cache", "runs", "doctor", "jsonRun", "checks"):
        _require(key in payload, f"payload is missing {key!r}")

    metadata = payload["metadata"]
    _require(isinstance(metadata, dict), "metadata must be an object")
    _require(
        isinstance(metadata.get("timestamp_utc"), str) and metadata["timestamp_utc"],
        "metadata.timestamp_utc",
    )
    _require(isinstance(metadata.get("host"), dict) and metadata["host"], "metadata.host")
    _require(
        isinstance(metadata.get("git_head"), str)
        and len(metadata["git_head"]) in (40, 64)
        and all(ch in SHA256_ALPHABET for ch in metadata["git_head"]),
        "metadata.git_head",
    )
    _require(isinstance(metadata.get("git_dirty"), bool), "metadata.git_dirty")
    dinoe = metadata.get("dinoe")
    _require(isinstance(dinoe, dict), "metadata.dinoe")
    _require(
        isinstance(dinoe.get("version"), str) and dinoe["version"].startswith("dinoe "),
        "metadata.dinoe.version",
    )
    _require(_is_hex(dinoe.get("sha256"), 64), "metadata.dinoe.sha256")
    _require(_is_int(dinoe.get("bytes")) and dinoe["bytes"] > 0, "metadata.dinoe.bytes")
    rootfs = metadata.get("rootfs")
    _require(isinstance(rootfs, dict), "metadata.rootfs")
    _require(
        rootfs.get("source") == "target/phase1/alpine-rootfs",
        "metadata.rootfs.source",
    )
    _require(
        isinstance(rootfs.get("alpine_release"), str) and rootfs["alpine_release"],
        "metadata.rootfs.alpine_release",
    )
    _require(_is_hex(rootfs.get("sha256"), 64), "metadata.rootfs.sha256")
    _require(_is_int(rootfs.get("entries")) and rootfs["entries"] > 0, "metadata.rootfs.entries")
    _require(
        _is_int(rootfs.get("file_bytes")) and rootfs["file_bytes"] > 0,
        "metadata.rootfs.file_bytes",
    )
    script = metadata.get("script")
    _require(isinstance(script, dict), "metadata.script")
    _require(
        isinstance(script.get("path"), str) and script["path"],
        "metadata.script.path",
    )
    _require(_is_hex(script.get("sha256"), 64), "metadata.script.sha256")
    expected = metadata.get("expected")
    _require(isinstance(expected, dict), "metadata.expected")
    _require(expected.get("hello") == "hello from dinoe\n", "metadata.expected.hello")
    _require(expected.get("cached_stdout") == "ok\n", "metadata.expected.cached_stdout")

    cache = payload["cache"]
    _require(isinstance(cache, dict), "cache must be an object")
    _require(
        cache.get("reference") == "docker.io/library/alpine:3.22.8",
        "cache.reference must be docker.io/library/alpine:3.22.8",
    )
    for digest_key in ("manifestDigest", "rootfsDigest"):
        digest = cache.get(digest_key)
        _require(
            isinstance(digest, str)
            and digest.startswith("sha256:")
            and _is_hex(digest[len("sha256:") :], 64),
            f"cache.{digest_key}",
        )
    _require(cache.get("architecture") == "linux/arm64", "cache.architecture")
    _require(_is_int(cache.get("blobBytes")) and cache["blobBytes"] > 0, "cache.blobBytes")
    _require(_is_number(cache.get("pullMs")) and cache["pullMs"] >= 0, "cache.pullMs")

    runs = payload["runs"]
    _require(isinstance(runs, dict), "runs must be an object")
    for name in ("hello", "cached", "rootfs"):
        _require(name in runs, f"runs is missing {name!r}")
    _validate_run("hello", runs["hello"], "hello from dinoe\n")
    _validate_run("cached", runs["cached"], "ok\n")
    _validate_run("rootfs", runs["rootfs"], "ok\n")

    doctor = payload["doctor"]
    _require(isinstance(doctor, dict), "doctor must be an object")
    _require(doctor.get("ok") is True, "doctor.ok must be true")
    _require(doctor.get("wasmAbi") == 9, "doctor.wasmAbi must be 9")
    _require(doctor.get("snapshotVersion") == 15, "doctor.snapshotVersion must be 15")
    _require(doctor.get("syscalls") == 131, "doctor.syscalls must be 131")
    _require(doctor.get("imagesCount") == 1, "doctor.imagesCount must be 1")
    _require(doctor.get("hasShell") is True, "doctor.hasShell must be true")
    _require(doctor.get("issues") == 0, "doctor.issues must be 0")

    json_run = payload["jsonRun"]
    _require(isinstance(json_run, dict), "jsonRun must be an object")
    _require(json_run.get("status") == "exited", "jsonRun.status must be exited")
    _require(json_run.get("exitCode") == 0, "jsonRun.exitCode must be 0")
    _require(
        json_run.get("unsupportedSyscalls") == [],
        "jsonRun.unsupportedSyscalls must be empty",
    )
    _require(json_run.get("stdout") == "ok\n", "jsonRun.stdout must be ok\\n")
    _require(json_run.get("stderr") == "", "jsonRun.stderr must be empty")

    checks = payload["checks"]
    _require(isinstance(checks, dict), "checks must be an object")
    for key in ("allMatch", "exactStdout", "noUnsupportedSyscalls", "cacheDigestsVerified"):
        _require(checks.get(key) is True, f"checks.{key} must be true")

    serialized = json.dumps(payload, sort_keys=True)
    for forbidden in FORBIDDEN_SUBSTRINGS:
        _require(
            forbidden not in serialized,
            f"payload leaks host/temporary path substring {forbidden!r}",
        )
    return True
