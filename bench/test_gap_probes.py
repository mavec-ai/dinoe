"""Unit tests for the reusable gap-probe helper module (stdlib only)."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gap_harness as gh  # noqa: E402


def make_result(stdout: str, *, status: str = "ok", exit_code: int = 0) -> dict:
    return {
        "status": status,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": "",
        "duration_ms": 1.0,
    }


def make_payload() -> dict:
    engines = {}
    for engine in gh.ENGINE_NAMES:
        cases = {}
        for probe in gh.PROBES:
            stdout = gh.EXPECTED_STDOUT.get(probe, "probe=0")
            cases[probe] = make_result(stdout)
        engines[engine] = {"metadata": {"engine": engine}, "cases": cases}
    specials = {
        "dinoe_literal_http": make_result("gap-http-ok\nwget_literal_rc=0"),
        "dinoe_hostname_http": make_result(
            "wget: bad address 'localhost:18080'\nwget_hostname_rc=1",
            status="nonzero",
            exit_code=1,
        ),
    }
    return {
        "metadata": {
            "host": {"machine": "arm64"},
            "git_head": "deadbeef",
            "git_dirty": True,
            "dinoe": {"sha256": "aa"},
            "rootfs": {"alpine_release": "3.22.8"},
            "images": {},
            "comparator_artifacts": {},
            "runtime_bundles": {
                "gvisor_runtime": {"sha256": "bb", "entries": 1, "file_bytes": 1},
                "unkernel_dist": {"sha256": "cc", "entries": 1, "file_bytes": 1},
            },
            "microsandbox_libkrunfw": {"sha256": "dd", "bytes": 1},
            "probes": list(gh.PROBES),
            "deterministic_probes": list(gh.DETERMINISTIC_PROBES),
            "deterministic_expected": dict(gh.EXPECTED_STDOUT),
            "special_probes": list(gh.SPECIAL_PROBES),
        },
        "engines": engines,
        "special_probes": specials,
        "special_checks": gh.check_special_probes(specials),
        "deterministic_checks": {"all_match": True, "details": []},
    }


class LayoutTests(unittest.TestCase):
    def test_missing_scripts_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = gh.validate_probe_layout(Path(tmp))
        self.assertIn("package_offline.sh", missing)
        self.assertIn("shell_basic.sh", missing)

    def test_complete_layout_is_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for script in gh.SCRIPT_FILES.values():
                (root / script).write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertEqual(gh.validate_probe_layout(root), [])

    def test_repository_probe_scripts_are_complete(self) -> None:
        scripts = Path(__file__).resolve().parent / "gap_probes" / "scripts"
        self.assertEqual(gh.validate_probe_layout(scripts), [])


class NormalizeResultTests(unittest.TestCase):
    def test_trims_trailing_whitespace_and_truncates(self) -> None:
        result = gh.normalize_result(
            status="ok",
            exit_code=0,
            stdout="line\n\n",
            stderr=("x" * 5000),
            duration_ms=1.23456,
            steps=42,
            unsupported_syscalls=[32, 44],
        )
        self.assertEqual(result["stdout"], "line")
        self.assertEqual(len(result["stderr"]), gh.MAX_STREAM_CHARS)
        self.assertEqual(result["steps"], 42)
        self.assertEqual(result["unsupported_syscalls"], [32, 44])
        self.assertEqual(result["duration_ms"], 1.2346)

    def test_optional_fields_are_omitted_when_none(self) -> None:
        result = gh.normalize_result(
            status="nonzero",
            exit_code=2,
            stdout="err",
            stderr="",
            duration_ms=0.0,
        )
        self.assertEqual(result["status"], "nonzero")
        self.assertEqual(result["exit_code"], 2)
        self.assertNotIn("steps", result)
        self.assertNotIn("unsupported_syscalls", result)
        self.assertNotIn("command", result)

    def test_command_optional_field(self) -> None:
        result = gh.normalize_result(
            status="ok",
            exit_code=0,
            stdout="x",
            stderr="",
            duration_ms=1.0,
            command="sh /work/shell_basic.sh",
        )
        self.assertEqual(result["command"], "sh /work/shell_basic.sh")

    def test_unknown_status_rejected(self) -> None:
        with self.assertRaises(ValueError):
            gh.normalize_result(
                status="weird",
                exit_code=None,
                stdout="",
                stderr="",
                duration_ms=0.0,
            )


class DeterministicChecksTests(unittest.TestCase):
    def test_matching_outputs_pass(self) -> None:
        engines = {
            "dinoe_cli": {
                probe: make_result(gh.EXPECTED_STDOUT[probe])
                for probe in gh.DETERMINISTIC_PROBES
            },
            "linux": {
                probe: make_result(gh.EXPECTED_STDOUT[probe] + "\n")
                for probe in gh.DETERMINISTIC_PROBES
            },
        }
        result = gh.check_deterministic_outputs(engines)
        self.assertTrue(result["all_match"])
        self.assertEqual(result["details"], [])

    def test_mismatch_reports_engine_and_probe(self) -> None:
        engines = {
            "dinoe_cli": {
                probe: make_result(gh.EXPECTED_STDOUT[probe])
                for probe in gh.DETERMINISTIC_PROBES
            },
            "linux": {
                "shell_basic": make_result("wrong"),
                "files_edit": make_result(gh.EXPECTED_STDOUT["files_edit"]),
                "process_pipeline": make_result(gh.EXPECTED_STDOUT["process_pipeline"]),
            },
        }
        result = gh.check_deterministic_outputs(engines)
        self.assertFalse(result["all_match"])
        self.assertIn("linux", result["details"][0])
        self.assertIn("shell_basic", result["details"][0])

    def test_timeout_or_nonzero_rows_fail_even_with_expected_stdout(self) -> None:
        base = {
            probe: make_result(gh.EXPECTED_STDOUT[probe])
            for probe in gh.DETERMINISTIC_PROBES
        }
        for row in (
            make_result(gh.EXPECTED_STDOUT["shell_basic"], status="timeout", exit_code=None),
            make_result(gh.EXPECTED_STDOUT["shell_basic"], status="nonzero", exit_code=1),
            make_result(gh.EXPECTED_STDOUT["shell_basic"], status="ok", exit_code=1),
        ):
            engines = {"dinoe_cli": dict(base), "linux": dict(base, shell_basic=row)}
            result = gh.check_deterministic_outputs(engines)
            self.assertFalse(result["all_match"])
            self.assertTrue(any("linux.shell_basic" in d for d in result["details"]))

    def test_capability_probes_ignored(self) -> None:
        engines = {
            "dinoe_cli": {
                probe: make_result(gh.EXPECTED_STDOUT[probe])
                for probe in gh.DETERMINISTIC_PROBES
            }
            | {"tool_inventory": make_result("apk=1"), "package_offline": make_result("x")},
        }
        self.assertTrue(gh.check_deterministic_outputs(engines)["all_match"])


class PayloadTests(unittest.TestCase):
    def test_unknown_engine_and_bad_engine_metadata_rejected(self) -> None:
        payload = make_payload()
        payload["engines"]["rogue"] = payload["engines"]["linux"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("unknown engine" in issue and "rogue" in issue for issue in issues))
        payload = make_payload()
        del payload["engines"]["gvisor"]["metadata"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("gvisor" in issue and "metadata" in issue for issue in issues))

    def test_missing_special_checks_or_tampering_rejected(self) -> None:
        payload = make_payload()
        del payload["special_checks"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("special_checks" in issue for issue in issues))
        payload = make_payload()
        payload["special_checks"]["literal_ok"] = False
        issues = gh.validate_payload(payload)
        self.assertTrue(any("special_checks" in issue for issue in issues))

    def test_runtime_bundle_metadata_required(self) -> None:
        payload = make_payload()
        del payload["metadata"]["runtime_bundles"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("runtime_bundles" in issue for issue in issues))
        payload = make_payload()
        del payload["metadata"]["microsandbox_libkrunfw"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("microsandbox_libkrunfw" in issue for issue in issues))
        payload = make_payload()
        payload["metadata"]["runtime_bundles"]["gvisor_runtime"]["sha256"] = ""
        issues = gh.validate_payload(payload)
        self.assertTrue(any("runtime_bundles" in issue for issue in issues))

    def test_metadata_probe_declarations_must_match(self) -> None:
        payload = make_payload()
        payload["metadata"]["probes"] = []
        issues = gh.validate_payload(payload)
        self.assertTrue(any("metadata.probes" in issue for issue in issues))
        payload = make_payload()
        payload["metadata"]["special_probes"] = []
        issues = gh.validate_payload(payload)
        self.assertTrue(any("metadata.special_probes" in issue for issue in issues))

    def test_delivery_gate_rejects_failed_or_tampered_payloads(self) -> None:
        payload = make_payload()
        self.assertEqual(gh.delivery_gate(payload), [])
        payload = make_payload()
        payload["engines"]["linux"]["cases"]["shell_basic"]["status"] = "timeout"
        payload["deterministic_checks"] = gh.check_deterministic_outputs(
            {e: d["cases"] for e, d in payload["engines"].items()}
        )
        issues = gh.delivery_gate(payload)
        self.assertTrue(any("deterministic" in issue for issue in issues))
        payload = make_payload()
        payload["special_probes"]["dinoe_hostname_http"] = make_result(
            "", status="timeout", exit_code=None
        )
        payload["special_checks"] = gh.check_special_probes(payload["special_probes"])
        issues = gh.delivery_gate(payload)
        self.assertTrue(any("hostname_blocked" in issue for issue in issues))

    def test_valid_payload_has_no_issues(self) -> None:
        self.assertEqual(gh.validate_payload(make_payload()), [])

    def test_missing_probe_detected(self) -> None:
        payload = make_payload()
        del payload["engines"]["gvisor"]["cases"]["files_edit"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("gvisor" in issue and "files_edit" in issue for issue in issues))

    def test_missing_special_probe_detected(self) -> None:
        payload = make_payload()
        del payload["special_probes"]["dinoe_hostname_http"]
        issues = gh.validate_payload(payload)
        self.assertTrue(any("dinoe_hostname_http" in issue for issue in issues))

    def test_declared_mismatch_rejected(self) -> None:
        payload = make_payload()
        payload["engines"]["linux"]["cases"]["shell_basic"] = make_result("nope")
        payload["deterministic_checks"] = {"all_match": True, "details": []}
        issues = gh.validate_payload(payload)
        self.assertTrue(any("deterministic_checks" in issue for issue in issues))


class CommandAndScriptTests(unittest.TestCase):
    def test_sanitize_command_replaces_root_prefix_only(self) -> None:
        args = ["/repo/target/release/dinoe", "run", "--rootfs", "/repo/target/root", "/other/path"]
        self.assertEqual(
            gh.sanitize_command(args, "/repo/"),
            "target/release/dinoe run --rootfs target/root /other/path",
        )

    def test_unkernel_probe_classifies_etimedout_and_records_busybox(self) -> None:
        script = (Path(__file__).resolve().parent / "gap_probes" / "comparators" / "unkernel_probe.mjs").read_text()
        self.assertIn("ETIMEDOUT", script)
        self.assertIn("guest_busybox", script)
        self.assertNotIn("engine_version", script)


class StatusAndSpecialTests(unittest.TestCase):
    def test_status_for_exit(self) -> None:
        self.assertEqual(gh.status_for_exit(0, timed_out=False), "ok")
        self.assertEqual(gh.status_for_exit(1, timed_out=False), "nonzero")
        self.assertEqual(gh.status_for_exit(None, timed_out=True), "timeout")
        self.assertEqual(gh.status_for_exit(0, timed_out=True), "timeout")
        self.assertEqual(gh.status_for_exit(None, timed_out=False), "error")

    def test_check_special_probes(self) -> None:
        good = {
            "dinoe_literal_http": make_result("gap-http-ok\nwget_literal_rc=0"),
            "dinoe_hostname_http": make_result(
                "wget: bad address 'localhost:18080'\nwget_hostname_rc=1",
                status="nonzero",
                exit_code=1,
            ),
        }
        result = gh.check_special_probes(good)
        self.assertTrue(result["literal_ok"])
        self.assertTrue(result["hostname_blocked"])
        leaked = dict(good)
        leaked["dinoe_hostname_http"] = make_result("gap-http-ok", status="ok")
        result = gh.check_special_probes(leaked)
        self.assertFalse(result["hostname_blocked"])
        for bad in (
            make_result("", status="timeout", exit_code=None),
            make_result("", status="error", exit_code=None),
            make_result("wget: connection refused\nwget_hostname_rc=1", status="nonzero", exit_code=1),
            make_result("bad address", status="nonzero", exit_code=1),
            make_result("bad address\nwget_hostname_rc=1", status="nonzero", exit_code=0),
        ):
            result = gh.check_special_probes(
                dict(good, dinoe_hostname_http=bad)
            )
            self.assertFalse(result["hostname_blocked"], bad)
        result = gh.check_special_probes({})
        self.assertFalse(result["literal_ok"])
        self.assertFalse(result["hostname_blocked"])


class DinoeDecodeTests(unittest.TestCase):
    def _enc(self, value: bytes) -> str:
        return base64.b64encode(value).decode()

    def test_valid_dinoe_json_decoded(self) -> None:
        raw = json.dumps(
            {
                "stdout": self._enc(b"hello\n"),
                "stderr": self._enc(b""),
                "steps": 12,
                "unsupportedSyscalls": [32, 44],
            }
        )
        decoded = gh.decode_dinoe_json(raw)
        self.assertEqual(decoded["stdout"], "hello\n")
        self.assertEqual(decoded["stderr"], "")
        self.assertEqual(decoded["steps"], 12)
        self.assertEqual(decoded["unsupported_syscalls"], [32, 44])

    def test_malformed_dinoe_json_rejected(self) -> None:
        b64 = self._enc(b"ok")
        bad_payloads = [
            "",
            "not json",
            "[]",
            "null",
            json.dumps({"stdout": 1, "stderr": b64}),
            json.dumps({"stdout": "!!!", "stderr": b64}),
            json.dumps({"stdout": b64, "stderr": b64, "steps": "bad"}),
            json.dumps({"stdout": b64, "stderr": b64, "unsupportedSyscalls": 32}),
            json.dumps({"stdout": b64, "stderr": b64, "unsupportedSyscalls": ["x"]}),
        ]
        for raw in bad_payloads:
            with self.assertRaises(ValueError, msg=raw):
                gh.decode_dinoe_json(raw)


class DriverProbeTests(unittest.TestCase):
    def test_run_probe_handles_non_utf8_output(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import gap_probes_driver as driver

        row = driver.run_probe(["/bin/sh", "-c", "printf '\\377'"], Path("/"), 5.0)
        self.assertEqual(row["status"], "ok")
        self.assertIn("\ufffd", row["stdout"])


class RunnerGateTests(unittest.TestCase):
    def test_write_payload_if_delivered_gates_writes(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import run_gap_probes as runner

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "gap.json"
            valid = make_payload()
            self.assertEqual(runner.write_payload_if_delivered(valid, out), [])
            self.assertTrue(out.exists())
            self.assertEqual(json.loads(out.read_text()), valid)
            out.unlink()
            broken = make_payload()
            broken["deterministic_checks"]["all_match"] = False
            issues = runner.write_payload_if_delivered(broken, out)
            self.assertTrue(issues)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
