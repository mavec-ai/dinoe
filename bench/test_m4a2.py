import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import m4a2_harness as h  # noqa: E402


def ok_run(stdout, steps=55000000):
    durations = [10.0, 11.0, 12.0]
    return {
        "command": "dinoe --store <store> run ...",
        "durationsMs": durations,
        "summary": h.summarize_durations(durations),
        "status": "exited",
        "exitCode": 0,
        "steps": steps,
        "stdout": stdout,
        "stderr": "",
        "unsupportedSyscalls": [],
    }


def sample_payload():
    return {
        "metadata": {
            "timestamp_utc": "2026-12-26T00:00:00Z",
            "host": {"platform": "macOS", "machine": "arm64", "cpu_brand": "Apple M3"},
            "git_head": "0" * 40,
            "git_dirty": False,
            "dinoe": {"version": "dinoe 0.19.0", "sha256": "a" * 64, "bytes": 123},
            "wasm": {"sha256": "b" * 64, "bytes": 456, "abi": 10, "imports": 0, "exports": 78, "functions": 75},
            "template": {
                "source": "python:3.11-alpine3.22",
                "repo_digest": "python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489",
                "tree_sha256": "c" * 64,
                "entries": 4074,
                "file_bytes": 58319759,
            },
            "pty_fixture": {"path": "guest/fixtures/ptytool.elf", "sha256": "d" * 64, "bytes": 7552},
            "script": {"path": "bench/run_m4a2_templates.py", "sha256": "e" * 64, "bytes": 1000},
            "harness": {"path": "bench/m4a2_harness.py", "sha256": "f" * 64, "bytes": 500},
        },
        "template": {
            "pull": {
                "reference": "docker.io/library/py:3.11",
                "manifestDigest": "sha256:" + "1" * 64,
                "rootfsDigest": "sha256:" + "2" * 64,
                "blobBytes": 70000000,
                "durationMs": 123.0,
                "cacheVerified": True,
            },
            "doctor": {
                "ok": True,
                "version": "0.19.0",
                "wasmAbi": 10,
                "snapshotVersion": 17,
                "syscalls": 131,
                "ptySupported": True,
                "imagesCount": 1,
                "sessions": 0,
                "limits": {"maxPtys": 16},
            },
            "pythonRun": {
                **ok_run("py-ok (3, 11)\n"),
                "guestPath": "/usr/local/bin/python3",
                "networkFlags": [],
            },
        },
        "pty": {
            "scripted": {
                "command": "dinoe run --tty --stdin '<50 lines + exit>' ...",
                "lines": 50,
                "missingLines": [],
                "outputBytes": 3000,
                "durationsMs": [10.0, 11.0, 12.0],
                "summary": h.summarize_durations([10.0, 11.0, 12.0]),
                "exitCode": 0,
                "stderr": "",
            },
            "shellSession": {
                "detached": True,
                "sessionBytes": 1000000,
                "resumedExit": 0,
                "resumedLineObserved": True,
                "sessionRemoved": True,
            },
        },
        "checks": {
            "offlineTemplate": True,
            "cacheDigestsVerified": True,
            "ptyLinesComplete": True,
            "shellDetachResume": True,
            "noUnsupportedSyscalls": True,
            "noHostPaths": True,
        },
    }


class M4a2HarnessTests(unittest.TestCase):
    def test_valid_payload(self):
        self.assertTrue(h.validate_payload(sample_payload()))

    def test_rejects_bad_runs_digests_and_host_paths(self):
        for mutate in (
            lambda p: p["template"]["pythonRun"].__setitem__("status", "step_limit"),
            lambda p: p["template"]["pythonRun"].__setitem__("unsupportedSyscalls", [216]),
            lambda p: p["template"]["pythonRun"].__setitem__("stdout", "wrong\n"),
            lambda p: p["template"]["pull"].__setitem__("cacheVerified", False),
            lambda p: p["metadata"]["wasm"].__setitem__("exports", 73),
            lambda p: p["metadata"]["wasm"].__setitem__("functions", 74),
            lambda p: p["metadata"]["dinoe"].__setitem__("sha256", "xyz"),
            lambda p: p["metadata"].__setitem__("git_dirty", True),
            lambda p: p["pty"]["scripted"].__setitem__("lines", 49),
            lambda p: p["pty"]["scripted"].__setitem__("missingLines", [3]),
            lambda p: p["pty"]["scripted"].__setitem__("steps", 1),
            lambda p: p["pty"]["scripted"].__setitem__("unsupportedSyscalls", []),
            lambda p: p["pty"]["scripted"].__setitem__("status", "exited"),
            lambda p: p["checks"].__setitem__("extra", True),
            lambda p: p["pty"]["shellSession"].__setitem__("detached", False),
            lambda p: p["checks"].__setitem__("noHostPaths", False),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/Users/someone/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/home/someone/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/tmp/secret"),
            lambda p: p["template"]["doctor"].__setitem__("sessions", 1),
            lambda p: p["template"]["pythonRun"].__setitem__("networkFlags", ["--net-allow", "1.1.1.1:80"]),
        ):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=repr(payload)[:200]):
                h.validate_payload(payload)

    def test_host_path_fragment_scan(self):
        self.assertEqual(h.find_host_path_fragments("safe text"), [])
        self.assertEqual(
            h.find_host_path_fragments("/Users/a and /home/b"),
            ["/Users/", "/home/"],
        )

    def test_summary_math_matches(self):
        values = [3.0, 1.0, 2.0]
        self.assertEqual(
            h.summarize_durations(values),
            {"runs": 3, "minMs": 1.0, "medianMs": 2.0, "maxMs": 3.0},
        )


if __name__ == "__main__":
    unittest.main()
