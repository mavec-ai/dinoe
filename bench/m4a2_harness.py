"""Pure validation helpers for the M4a2 template/PTY benchmark."""

from __future__ import annotations

import math
import statistics

SHA256_ALPHABET = frozenset("0123456789abcdef")
FORBIDDEN_SUBSTRINGS = (
    "/Users/",
    "/home/",
    "/private/var/",
    "/var/folders/",
    "/tmp/",
    "target/phase2/m4a2-raw-",
    "m4a2-raw-",
)
EXPECTED_TEMPLATE_STDOUT = "py-ok (3, 11)\n"
EXPECTED_PTY_LINES = 50
EXPECTED_CHECKS = (
    "offlineTemplate",
    "cacheDigestsVerified",
    "ptyLinesComplete",
    "shellDetachResume",
    "noUnsupportedSyscalls",
    "noHostPaths",
)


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


def _validate_timing_and_exit(name: str, run: object) -> None:
    _require(isinstance(run, dict), f"{name} must be an object")
    durations = run.get("durationsMs")
    _require(isinstance(durations, list) and len(durations) >= 1, f"{name}.durationsMs")
    _require(
        all(_is_number(d) and d >= 0 for d in durations),
        f"{name}.durationsMs values",
    )
    summary = run.get("summary")
    _require(
        summary == summarize_durations(durations),
        f"{name}.summary does not match durationsMs",
    )
    _require(run.get("exitCode") == 0, f"{name}.exitCode")
    _require(run.get("stderr") == "", f"{name}.stderr must be empty")
    _require(isinstance(run.get("command"), str) and run["command"], f"{name}.command")


def _validate_json_run(name: str, run: object, expected_stdout: str) -> None:
    _validate_timing_and_exit(name, run)
    assert isinstance(run, dict)
    _require(run.get("status") == "exited", f"{name}.status")
    _require(run.get("stdout") == expected_stdout, f"{name}.stdout")
    _require(
        _is_int(run.get("steps")) and run["steps"] > 0,
        f"{name}.steps",
    )
    unsupported = run.get("unsupportedSyscalls")
    _require(
        isinstance(unsupported, list)
        and all(_is_int(n) and n >= 0 for n in unsupported),
        f"{name}.unsupportedSyscalls",
    )
    _require(
        unsupported == [],
        f"{name}.unsupportedSyscalls must be empty",
    )


def validate_payload(payload: dict) -> bool:
    _require(isinstance(payload, dict), "payload must be an object")
    for key in ("metadata", "template", "pty", "checks"):
        _require(key in payload, f"payload is missing {key!r}")
    metadata = payload["metadata"]
    _require(isinstance(metadata, dict), "metadata must be an object")
    _require(
        isinstance(metadata.get("git_head"), str) and _is_hex(metadata["git_head"], 40),
        "metadata.git_head",
    )
    _require(metadata.get("git_dirty") is False, "metadata.git_dirty must be false for recorded evidence")
    for section in ("dinoe", "wasm", "template", "pty_fixture", "script", "harness"):
        _require(isinstance(metadata.get(section), dict), f"metadata.{section}")
    for section in ("dinoe", "wasm", "pty_fixture", "script", "harness"):
        _require(_is_hex(metadata[section].get("sha256"), 64), f"metadata.{section}.sha256")
        _require(
            _is_int(metadata[section].get("bytes")) and metadata[section]["bytes"] > 0,
            f"metadata.{section}.bytes",
        )
    _require(metadata["dinoe"].get("version") == "dinoe 0.19.0", "metadata.dinoe.version")
    _require(metadata["wasm"].get("abi") == 10, "metadata.wasm.abi")
    _require(metadata["wasm"].get("imports") == 0, "metadata.wasm.imports")
    _require(metadata["wasm"].get("exports") == 78, "metadata.wasm.exports")
    _require(metadata["wasm"].get("functions") == 75, "metadata.wasm.functions")
    template_meta = metadata["template"]
    _require(_is_hex(template_meta.get("tree_sha256"), 64), "metadata.template.tree_sha256")
    _require(
        _is_int(template_meta.get("entries")) and template_meta["entries"] > 0,
        "metadata.template.entries",
    )
    _require(
        _is_int(template_meta.get("file_bytes")) and template_meta["file_bytes"] > 0,
        "metadata.template.file_bytes",
    )
    _require(
        template_meta.get("repo_digest")
        == "python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489",
        "metadata.template.repo_digest",
    )

    template = payload["template"]
    _require(isinstance(template, dict), "template must be an object")
    pull = template.get("pull")
    _require(isinstance(pull, dict), "template.pull")
    _require(
        _is_number(pull.get("durationMs")) and pull["durationMs"] >= 0,
        "template.pull.durationMs",
    )
    _require(pull.get("reference") == "docker.io/library/py:3.11", "template.pull.reference")
    _require(
        isinstance(pull.get("manifestDigest"), str)
        and pull["manifestDigest"].startswith("sha256:")
        and _is_hex(pull["manifestDigest"][7:], 64),
        "template.pull.manifestDigest",
    )
    _require(
        isinstance(pull.get("rootfsDigest"), str)
        and pull["rootfsDigest"].startswith("sha256:")
        and _is_hex(pull["rootfsDigest"][7:], 64),
        "template.pull.rootfsDigest",
    )
    _require(pull.get("cacheVerified") is True, "template.pull.cacheVerified")
    _require(_is_int(pull.get("blobBytes")) and pull["blobBytes"] > 0, "template.pull.blobBytes")

    run = template.get("pythonRun")
    _validate_json_run("template.pythonRun", run, EXPECTED_TEMPLATE_STDOUT)
    assert isinstance(run, dict)
    _require(run.get("networkFlags") == [], "template.pythonRun.networkFlags")
    _require(run.get("guestPath") == "/usr/local/bin/python3", "template.pythonRun.guestPath")

    doctor = template.get("doctor")
    _require(isinstance(doctor, dict), "template.doctor")
    _require(doctor.get("ok") is True, "template.doctor.ok")
    _require(doctor.get("wasmAbi") == 10, "template.doctor.wasmAbi")
    _require(doctor.get("snapshotVersion") == 17, "template.doctor.snapshotVersion")
    _require(doctor.get("syscalls") == 131, "template.doctor.syscalls")
    _require(doctor.get("ptySupported") is True, "template.doctor.ptySupported")
    _require(doctor.get("imagesCount") == 1, "template.doctor.imagesCount")
    _require(doctor.get("sessions") == 0, "template.doctor.sessions")
    _require(doctor.get("limits", {}).get("maxPtys") == 16, "template.doctor.limits.maxPtys")

    pty = payload["pty"]
    _require(isinstance(pty, dict), "pty must be an object")
    scripted = pty.get("scripted")
    _validate_timing_and_exit("pty.scripted", scripted)
    assert isinstance(scripted, dict)
    # CLI scripted --tty has no JSON run report; reject fabricated step or
    # unsupported-syscall marker fields.
    for forbidden in ("status", "steps", "stepsNote", "unsupportedSyscalls"):
        _require(forbidden not in scripted, f"pty.scripted.{forbidden} is not measured")
    _require(scripted.get("lines") == EXPECTED_PTY_LINES, "pty.scripted.lines")
    _require(scripted.get("missingLines") == [], "pty.scripted.missingLines")
    _require(
        _is_int(scripted.get("outputBytes")) and scripted["outputBytes"] > 0,
        "pty.scripted.outputBytes",
    )
    _require("--tty" in scripted.get("command", ""), "pty.scripted.command")

    shell = pty.get("shellSession")
    _require(isinstance(shell, dict), "pty.shellSession")
    _require(shell.get("detached") is True, "pty.shellSession.detached")
    _require(
        _is_int(shell.get("sessionBytes")) and shell["sessionBytes"] > 0,
        "pty.shellSession.sessionBytes",
    )
    _require(shell.get("resumedExit") == 0, "pty.shellSession.resumedExit")
    _require(shell.get("sessionRemoved") is True, "pty.shellSession.sessionRemoved")
    _require(shell.get("resumedLineObserved") is True, "pty.shellSession.resumedLineObserved")

    checks = payload["checks"]
    _require(isinstance(checks, dict), "checks must be an object")
    _require(set(checks) == set(EXPECTED_CHECKS), "checks keys must be exact")
    for key in EXPECTED_CHECKS:
        _require(checks.get(key) is True, f"checks.{key}")

    serialized = repr(payload)
    for forbidden in find_host_path_fragments(serialized):
        _require(False, f"payload contains host path fragment {forbidden!r}")
    return True
