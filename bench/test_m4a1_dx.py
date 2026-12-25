import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import m4a1_dx_harness as h  # noqa: E402


def run_json_bytes(stdout_text="ok\n", *, status="exited", exit_code=0,
                   unsupported=None, stderr_text=""):
    import base64

    return json.dumps(
        {
            "status": status,
            "exitCode": exit_code,
            "steps": 123,
            "stdout": base64.b64encode(stdout_text.encode()).decode(),
            "stderr": base64.b64encode(stderr_text.encode()).decode(),
            "unsupportedSyscalls": [] if unsupported is None else unsupported,
            "fault": None,
        }
    ).encode()


def ok_run(stdout):
    durations = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
    return {
        "command": "target/release/dinoe run ...",
        "durationsMs": durations,
        "summary": h.summarize_durations(durations),
        "status": "exited",
        "exitCode": 0,
        "stdout": stdout,
        "stderr": "",
    }


def sample_payload():
    return {
        "metadata": {
            "timestamp_utc": "2026-12-26T00:00:00Z",
            "host": {"platform": "macOS", "machine": "arm64", "cpu_brand": "Apple M3"},
            "git_head": "0" * 40,
            "git_dirty": False,
            "dinoe": {"version": "dinoe 0.18.0", "sha256": "a" * 64, "bytes": 123},
            "rootfs": {
                "source": "target/phase1/alpine-rootfs",
                "alpine_release": "3.22.8",
                "sha256": "b" * 64,
                "entries": 524,
                "file_bytes": 8531961,
            },
            "script": {"path": "bench/run_m4a1_dx.py", "sha256": "c" * 64},
            "expected": {
                "hello": "hello from dinoe\n",
                "cached": "sh -c 'echo ok'",
                "cached_stdout": "ok\n",
            },
        },
        "cache": {
            "reference": "docker.io/library/alpine:3.22.8",
            "manifestDigest": "sha256:" + "d" * 64,
            "rootfsDigest": "sha256:" + "e" * 64,
            "architecture": "linux/arm64",
            "blobBytes": 1000,
            "pullMs": 12.5,
        },
        "runs": {
            "hello": ok_run("hello from dinoe\n"),
            "cached": ok_run("ok\n"),
            "rootfs": ok_run("ok\n"),
        },
        "doctor": {
            "ok": True,
            "wasmAbi": 9,
            "snapshotVersion": 15,
            "syscalls": 131,
            "imagesCount": 1,
            "hasShell": True,
            "issues": 0,
        },
        "jsonRun": {
            "status": "exited",
            "exitCode": 0,
            "unsupportedSyscalls": [],
            "stdout": "ok\n",
            "stderr": "",
        },
        "checks": {
            "allMatch": True,
            "exactStdout": True,
            "noUnsupportedSyscalls": True,
            "cacheDigestsVerified": True,
        },
    }


class DecodeRunJsonTests(unittest.TestCase):
    def test_decodes_valid_report(self):
        decoded = h.decode_run_json(run_json_bytes("ok\n", stderr_text="warn\n"))
        self.assertEqual(decoded["status"], "exited")
        self.assertEqual(decoded["exitCode"], 0)
        self.assertEqual(decoded["stdout"], "ok\n")
        self.assertEqual(decoded["stderr"], "warn\n")
        self.assertEqual(decoded["unsupportedSyscalls"], [])

    def test_rejects_malformed_or_invalid_reports(self):
        with self.assertRaises(ValueError):
            h.decode_run_json(b"")
        with self.assertRaises(ValueError):
            h.decode_run_json(b"not json")
        bad = json.loads(run_json_bytes())
        del bad["stdout"]
        with self.assertRaises(ValueError):
            h.decode_run_json(json.dumps(bad).encode())
        bad = json.loads(run_json_bytes())
        bad["stdout"] = "***not base64***"
        with self.assertRaises(ValueError):
            h.decode_run_json(json.dumps(bad).encode())
        bad = json.loads(run_json_bytes())
        bad["status"] = "unknown"
        with self.assertRaises(ValueError):
            h.decode_run_json(json.dumps(bad).encode())
        bad = json.loads(run_json_bytes())
        bad["unsupportedSyscalls"] = ["x"]
        with self.assertRaises(ValueError):
            h.decode_run_json(json.dumps(bad).encode())


class SummarizeDurationsTests(unittest.TestCase):
    def test_summarizes_sorted_and_unsorted_values(self):
        summary = h.summarize_durations([4.0, 1.0, 3.0, 2.0])
        self.assertEqual(summary["runs"], 4)
        self.assertEqual(summary["minMs"], 1.0)
        self.assertEqual(summary["medianMs"], 2.5)
        self.assertEqual(summary["maxMs"], 4.0)
        summary = h.summarize_durations([5, 1, 3])
        self.assertEqual(summary["medianMs"], 3.0)

    def test_rejects_invalid_values(self):
        for values in ([], [-1.0], [float("nan")], [float("inf")], [True], ["1"], [1, -0.1]):
            with self.assertRaises(ValueError):
                h.summarize_durations(values)


class ValidatePayloadTests(unittest.TestCase):
    def test_accepts_valid_payload(self):
        self.assertTrue(h.validate_payload(sample_payload()))

    def test_rejects_summary_or_output_drift(self):
        payload = sample_payload()
        payload["runs"]["cached"]["summary"]["medianMs"] = 99.0
        with self.assertRaises(ValueError):
            h.validate_payload(payload)
        payload = sample_payload()
        payload["runs"]["hello"]["stdout"] = "wrong\n"
        with self.assertRaises(ValueError):
            h.validate_payload(payload)
        payload = sample_payload()
        payload["runs"]["rootfs"]["stderr"] = "warn"
        with self.assertRaises(ValueError):
            h.validate_payload(payload)

    def test_rejects_missing_or_invalid_fields(self):
        mutations = [
            lambda p: p.pop("cache"),
            lambda p: p["metadata"]["dinoe"].__setitem__("sha256", "xyz"),
            lambda p: p["metadata"]["rootfs"].__setitem__("entries", 0),
            lambda p: p["cache"].__setitem__("reference", "alpine"),
            lambda p: p["cache"].__setitem__("architecture", "linux/amd64"),
            lambda p: p["doctor"].__setitem__("wasmAbi", 10),
            lambda p: p["doctor"].__setitem__("ok", False),
            lambda p: p["jsonRun"].__setitem__("unsupportedSyscalls", [32]),
            lambda p: p["checks"].__setitem__("allMatch", False),
            lambda p: p["runs"]["cached"].__setitem__("durationsMs", []),
        ]
        for mutate in mutations:
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError):
                h.validate_payload(payload)

    def test_rejects_leaked_temp_store_or_host_paths(self):
        payload = sample_payload()
        payload["runs"]["cached"]["command"] += " --store target/phase2/m4a1-dx-123/store"
        with self.assertRaises(ValueError):
            h.validate_payload(payload)
        payload = sample_payload()
        payload["metadata"]["rootfs"]["source"] = "/Users/someone/private/rootfs"
        with self.assertRaises(ValueError):
            h.validate_payload(payload)


if __name__ == "__main__":
    unittest.main()
