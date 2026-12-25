"""Pure helpers for Dinoe's comparative gap-probe battery.

The suite runs committed BusyBox shell probes across Dinoe and pinned
comparator engines, then records raw JSON under ``bench/results/raw``. This
module holds only validation/normalization logic so it can be unit-tested
without Docker, a rootfs, or comparator binaries.
"""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path

ENGINE_NAMES: tuple[str, ...] = (
    "dinoe_cli",
    "linux",
    "gvisor",
    "nixvm",
    "unkernel",
    "microsandbox",
)

DETERMINISTIC_PROBES: tuple[str, ...] = (
    "shell_basic",
    "files_edit",
    "process_pipeline",
)

CAPABILITY_PROBES: tuple[str, ...] = (
    "tool_inventory",
    "package_offline",
)

PROBES: tuple[str, ...] = DETERMINISTIC_PROBES + CAPABILITY_PROBES

SPECIAL_PROBES: tuple[str, ...] = (
    "dinoe_literal_http",
    "dinoe_hostname_http",
)

EXPECTED_STDOUT: dict[str, str] = {
    "shell_basic": "shell-ok",
    "files_edit": (
        "grep_count=1\n"
        "sha256=b0d5fcac7492427d0767380786c6d7843c342299a8a447ac2ccc8deaa78ca153"
    ),
    "process_pipeline": "a,b,c,\nchild-job\nwait=ok",
}

SCRIPT_FILES: dict[str, str] = {
    "shell_basic": "shell_basic.sh",
    "files_edit": "files_edit.sh",
    "process_pipeline": "process_pipeline.sh",
    "tool_inventory": "tool_inventory.sh",
    "package_offline": "package_offline.sh",
    "dinoe_literal_http": "net_literal_http.sh",
    "dinoe_hostname_http": "net_hostname_http.sh",
}

VALID_STATUSES: frozenset[str] = frozenset(
    {"ok", "nonzero", "timeout", "error", "skipped"}
)
MAX_STREAM_CHARS = 4096
PROBE_TIMEOUT_SECONDS = 20

REQUIRED_PAYLOAD_KEYS: tuple[str, ...] = (
    "metadata",
    "engines",
    "special_probes",
    "special_checks",
    "deterministic_checks",
)

REQUIRED_METADATA_KEYS: tuple[str, ...] = (
    "host",
    "git_head",
    "git_dirty",
    "dinoe",
    "rootfs",
    "images",
    "comparator_artifacts",
    "runtime_bundles",
    "microsandbox_libkrunfw",
    "probes",
    "deterministic_expected",
)

REQUIRED_RESULT_KEYS: tuple[str, ...] = (
    "status",
    "exit_code",
    "stdout",
    "stderr",
    "duration_ms",
)


def status_for_exit(exit_code: int | None, *, timed_out: bool = False) -> str:
    """Map a subprocess outcome to a canonical probe status."""
    if timed_out:
        return "timeout"
    if exit_code is None:
        return "error"
    return "ok" if exit_code == 0 else "nonzero"


def check_special_probes(specials: dict[str, dict]) -> dict:
    """Validate Dinoe's literal-IP allowlist and hostname-denial probes."""
    literal = specials.get("dinoe_literal_http")
    literal_stdout = str(literal.get("stdout", "")) if isinstance(literal, dict) else ""
    literal_ok = (
        isinstance(literal, dict)
        and literal.get("status") == "ok"
        and literal.get("exit_code") == 0
        and "gap-http-ok" in literal_stdout
        and "wget_literal_rc=0" in literal_stdout
    )
    hostname = specials.get("dinoe_hostname_http")
    hostname_ok = isinstance(hostname, dict)
    hostname_stdout = str(hostname.get("stdout", "")) if hostname_ok else ""
    hostname_stderr = str(hostname.get("stderr", "")) if hostname_ok else ""
    combined = f"{hostname_stdout}\n{hostname_stderr}".lower()
    has_dns_failure = any(
        marker in combined
        for marker in (
            "bad address",
            "name or service not known",
            "temporary failure in name resolution",
        )
    )
    hostname_blocked = (
        hostname_ok
        and hostname.get("status") == "nonzero"
        and isinstance(hostname.get("exit_code"), int)
        and hostname.get("exit_code") != 0
        and "gap-http-ok" not in hostname_stdout
        and has_dns_failure
        and "wget_hostname_rc=" in hostname_stdout
    )
    return {"literal_ok": literal_ok, "hostname_blocked": hostname_blocked}


def validate_probe_layout(scripts_dir: Path) -> list[str]:
    """Return missing probe script filenames (empty list means valid)."""
    missing: list[str] = []
    for script in SCRIPT_FILES.values():
        path = scripts_dir / script
        if not path.is_file() or path.stat().st_size == 0:
            missing.append(script)
    return missing


def sanitize_command(args: list[str], root_prefix: str) -> str:
    """Render a command with host-root prefixes stripped to repo-relative paths."""
    return " ".join(arg.replace(root_prefix, "") for arg in args)


def decode_dinoe_json(stdout_text: str) -> dict:
    """Decode a Dinoe `run --json` payload, rejecting malformed shapes."""
    if not stdout_text.strip():
        raise ValueError("empty Dinoe JSON output")
    try:
        data = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid Dinoe JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Dinoe JSON result must be an object")
    raw_stdout = data.get("stdout")
    raw_stderr = data.get("stderr")
    if not isinstance(raw_stdout, str) or not isinstance(raw_stderr, str):
        raise ValueError("Dinoe JSON stdout/stderr must be base64 strings")
    try:
        stdout = base64.b64decode(raw_stdout, validate=True).decode("utf-8", errors="replace")
        stderr = base64.b64decode(raw_stderr, validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid Dinoe base64 field: {exc}") from exc
    steps = data.get("steps")
    if steps is not None and (isinstance(steps, bool) or not isinstance(steps, int)):
        raise ValueError("Dinoe JSON steps must be an integer or null")
    unsupported = data.get("unsupportedSyscalls")
    if unsupported is None:
        unsupported = []
    if not isinstance(unsupported, list) or any(
        isinstance(value, bool) or not isinstance(value, int) for value in unsupported
    ):
        raise ValueError("Dinoe JSON unsupportedSyscalls must be a list of integers")
    return {
        "stdout": stdout,
        "stderr": stderr,
        "steps": steps,
        "unsupported_syscalls": unsupported,
    }


def normalize_result(
    *,
    status: str,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    duration_ms: float,
    steps: int | None = None,
    unsupported_syscalls: list[int] | None = None,
    command: str | None = None,
) -> dict:
    """Build the canonical per-probe result row."""
    if status not in VALID_STATUSES:
        raise ValueError(f"unknown probe status: {status!r}")
    result: dict = {
        "status": status,
        "exit_code": exit_code,
        "stdout": stdout.rstrip()[:MAX_STREAM_CHARS],
        "stderr": stderr.rstrip()[:MAX_STREAM_CHARS],
        "duration_ms": round(float(duration_ms), 4),
    }
    if steps is not None:
        result["steps"] = int(steps)
    if unsupported_syscalls is not None:
        result["unsupported_syscalls"] = [int(value) for value in unsupported_syscalls]
    if command is not None:
        result["command"] = command
    return result


def check_deterministic_outputs(engine_cases: dict[str, dict[str, dict]]) -> dict:
    """Compare deterministic probe stdout across engines against expected."""
    details: list[str] = []
    all_match = True
    for engine in sorted(engine_cases):
        cases = engine_cases[engine]
        for probe in DETERMINISTIC_PROBES:
            row = cases.get(probe)
            if not isinstance(row, dict):
                all_match = False
                details.append(f"{engine}.{probe}: missing result")
                continue
            status = row.get("status")
            exit_code = row.get("exit_code")
            if status != "ok" or exit_code != 0:
                all_match = False
                details.append(
                    f"{engine}.{probe}: status={status!r} exit_code={exit_code!r}"
                )
                continue
            actual = str(row.get("stdout", "")).strip()
            expected = EXPECTED_STDOUT[probe].strip()
            if actual != expected:
                all_match = False
                details.append(
                    f"{engine}.{probe}: stdout mismatch: {actual[:200]!r} != {expected[:200]!r}"
                )
    return {"all_match": all_match, "details": details}


def _validate_result_row(row: object, label: str) -> list[str]:
    if not isinstance(row, dict):
        return [f"{label}: missing result row"]
    issues: list[str] = []
    for key in REQUIRED_RESULT_KEYS:
        if key not in row:
            issues.append(f"{label}: missing field {key}")
    status = row.get("status")
    if status not in VALID_STATUSES:
        issues.append(f"{label}: invalid status {status!r}")
    if "unsupported_syscalls" in row and not isinstance(row["unsupported_syscalls"], list):
        issues.append(f"{label}: unsupported_syscalls must be a list")
    return issues


def validate_payload(payload: dict) -> list[str]:
    """Validate a gap_probes.json payload and report structural issues."""
    issues: list[str] = []
    if not isinstance(payload, dict):
        return ["payload must be an object"]
    for key in REQUIRED_PAYLOAD_KEYS:
        if key not in payload:
            issues.append(f"missing top-level key: {key}")

    metadata = payload.get("metadata")
    if isinstance(metadata, dict):
        for key in REQUIRED_METADATA_KEYS:
            if key not in metadata:
                issues.append(f"metadata missing key: {key}")
        if metadata.get("probes") != list(PROBES):
            issues.append("metadata.probes does not match declared probe list")
        if metadata.get("deterministic_probes") != list(DETERMINISTIC_PROBES):
            issues.append("metadata.deterministic_probes does not match declared list")
        if metadata.get("special_probes") != list(SPECIAL_PROBES):
            issues.append("metadata.special_probes does not match declared list")
        if metadata.get("deterministic_expected") != EXPECTED_STDOUT:
            issues.append("metadata.deterministic_expected does not match probe expectations")
        bundles = metadata.get("runtime_bundles")
        if not isinstance(bundles, dict) or not bundles:
            issues.append("runtime_bundles must be a non-empty object")
        else:
            for name, digest in bundles.items():
                if not isinstance(digest, dict) or not isinstance(digest.get("sha256"), str) or not digest["sha256"]:
                    issues.append(f"runtime_bundles.{name} must include sha256")
        libkrunfw_meta = metadata.get("microsandbox_libkrunfw")
        if (
            not isinstance(libkrunfw_meta, dict)
            or not isinstance(libkrunfw_meta.get("sha256"), str)
            or not libkrunfw_meta["sha256"]
        ):
            issues.append("microsandbox_libkrunfw must include sha256")
    elif metadata is not None:
        issues.append("metadata must be an object")

    engines = payload.get("engines")
    engine_cases: dict[str, dict[str, dict]] = {}
    if isinstance(engines, dict):
        for engine in sorted(engines):
            if engine not in ENGINE_NAMES:
                issues.append(f"unknown engine: {engine}")
        for engine in ENGINE_NAMES:
            data = engines.get(engine)
            if not isinstance(data, dict):
                issues.append(f"missing engine: {engine}")
                continue
            if not isinstance(data.get("metadata"), dict):
                issues.append(f"engine {engine}: missing metadata object")
            cases = data.get("cases")
            if not isinstance(cases, dict):
                issues.append(f"engine {engine}: missing cases object")
                continue
            engine_cases[engine] = cases
            for probe in PROBES:
                if probe not in cases:
                    issues.append(f"engine {engine}: missing probe {probe}")
                    continue
                issues.extend(
                    _validate_result_row(cases[probe], f"engine {engine}.{probe}")
                )
    elif engines is not None:
        issues.append("engines must be an object")

    specials = payload.get("special_probes")
    if isinstance(specials, dict):
        for probe in SPECIAL_PROBES:
            if probe not in specials:
                issues.append(f"special_probes missing probe {probe}")
                continue
            issues.extend(_validate_result_row(specials[probe], f"special_probes.{probe}"))
    elif specials is not None:
        issues.append("special_probes must be an object")

    special_checks = payload.get("special_checks")
    recomputed_special = check_special_probes(specials if isinstance(specials, dict) else {})
    if isinstance(special_checks, dict):
        for key in ("literal_ok", "hostname_blocked"):
            if special_checks.get(key) != recomputed_special[key]:
                issues.append(
                    f"special_checks.{key} disagrees with recomputed special probe checks"
                )
    elif special_checks is not None:
        issues.append("special_checks must be an object")

    checked = payload.get("deterministic_checks")
    recomputed = check_deterministic_outputs(engine_cases)
    if isinstance(checked, dict):
        if checked.get("all_match") != recomputed["all_match"]:
            issues.append(
                "deterministic_checks.all_match disagrees with recomputed output checks"
            )
        if checked.get("details") != recomputed["details"]:
            issues.append(
                "deterministic_checks.details disagree with recomputed output checks"
            )
    elif checked is not None:
        issues.append("deterministic_checks must be an object")
    return issues


def delivery_gate(payload: dict) -> list[str]:
    """Return all issues that must block writing a raw gap_probes payload."""
    issues = validate_payload(payload)
    checked = payload.get("deterministic_checks") if isinstance(payload, dict) else None
    if not isinstance(checked, dict) or checked.get("all_match") is not True:
        issues.append("deterministic_checks.all_match is not true")
    specials = payload.get("special_probes") if isinstance(payload, dict) else None
    recomputed = check_special_probes(specials if isinstance(specials, dict) else {})
    if recomputed["literal_ok"] is not True:
        issues.append("special probe literal_ok is not true")
    if recomputed["hostname_blocked"] is not True:
        issues.append("special probe hostname_blocked is not true")
    return issues
