import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import m4a3_harness as h  # noqa: E402

SHELL_STDOUT = "ready tty=1 rows=24 cols=80\r\n> cli-ok\r\nline:cli-ok\r\n> "
TTY_OUTPUT = "ts-ok\r\nline:ts-ok\r\n> "
FORK_A_OUTPUT = "fork-a\r\nline:fork-a\r\n> "
FORK_B_OUTPUT = "fork-b\r\nline:fork-b\r\n> "
FORK_EXIT_OUTPUT = "exit\r\n"
MCP_OUTPUT = "mcp-ok\r\nline:mcp-ok\r\n> exit\r\n"
ECHO_OUTPUT = "echo:hello\n"
ARTIFACT_BYTES = 1_000_135
FINAL_ARTIFACT_BYTES = 1_000_140
NONTY_ARTIFACT_BYTES = 20_134


def timed(name, command, durations, **extra):
    return {
        "command": command,
        "durationsMs": list(durations),
        "summary": h.summarize_durations(list(durations)),
        "exitCode": 0,
        "stderr": "",
        **extra,
    }


def sample_payload():
    artifact_sha = "3" * 64
    final_sha = "4" * 64
    nontty_sha = "5" * 64
    seed = "15105088951066558465"
    create = timed(
        "create",
        "dinoe --store <store> create box --rootfs <rootfs> --json",
        [10.0],
        sandbox="box",
        seed=seed,
        snapshots=[],
    )
    shell_detach = timed(
        "shell",
        "dinoe --store <store> shell box --rows 24 --cols 80",
        [20.0],
        inputLabel="cli-ok\\n<detach>",
        detached=True,
        stdout=SHELL_STDOUT,
    )
    shell_detach["stderr"] = "dinoe: detached; resume with `dinoe shell box`\n"
    artifact = {
        "label": "<tmp>/cli.dinoesnap",
        "formatVersion": 1,
        "kind": "live-machine",
        "snapshotVersion": 17,
        "snapshotBytes": 1_000_000,
        "manifestBytes": 79,
        "artifactBytes": ARTIFACT_BYTES,
        "sha256": artifact_sha,
        "storedSessionBytes": ARTIFACT_BYTES,
        "storedSessionSha256": artifact_sha,
    }
    inspect = timed(
        "inspect",
        "dinoe snapshot inspect <tmp>/cli.dinoesnap --json",
        [5.0, 6.0],
        formatVersion=1,
        kind="live-machine",
        snapshotVersion=17,
        snapshotBytes=1_000_000,
        artifactBytes=ARTIFACT_BYTES,
        sha256=artifact_sha,
        authenticated=False,
    )
    export = timed(
        "export",
        "dinoe --store <store> snapshot export box <tmp>/cli.dinoesnap --force --json",
        [7.0, 8.0, 9.0],
        sandbox="box",
        formatVersion=1,
        kind="live-machine",
        snapshotVersion=17,
        snapshotBytes=1_000_000,
        artifactBytes=ARTIFACT_BYTES,
        sha256=artifact_sha,
    )
    restore = timed(
        "restore",
        "dinoe snapshot restore <tmp>/cli.dinoesnap",
        [30.0, 31.0, 32.0],
        input="ts-ok\n",
        exitCodes=[0, 0, 0],
        stdout=TTY_OUTPUT,
        outputs=[TTY_OUTPUT, TTY_OUTPUT, TTY_OUTPUT],
    )
    imported = timed(
        "import",
        "dinoe --store <store> snapshot import <tmp>/cli.dinoesnap imported --json",
        [40.0],
        sandbox="imported",
        seed=seed,
        snapshots=[],
        sandboxCount=2,
        sessionBytes=ARTIFACT_BYTES,
        sessionSha256=artifact_sha,
        imageBytes=8781,
        manifestBytes=95,
        fileCount=3,
        totalBytes=ARTIFACT_BYTES + 8781 + 95,
    )
    fork = timed(
        "fork",
        "dinoe --store <store> snapshot fork imported forked --json",
        [41.0],
        source="imported",
        sandbox="forked",
        seed=seed,
        snapshots=[],
        sandboxCount=3,
        sessionBytes=ARTIFACT_BYTES,
        sessionSha256=artifact_sha,
        imageBytes=8781,
        manifestBytes=92,
        fileCount=3,
        totalBytes=ARTIFACT_BYTES + 8781 + 92,
        sourceUnchanged=True,
        sourceSessionSha256=artifact_sha,
    )
    rejections = {
        "corrupt": {
            "command": "dinoe snapshot inspect <tmp>/corrupt.dinoesnap --json",
            "exitCode": 1,
            "stderr": "",
            "status": "error",
            "errorKind": "invalid_snapshot",
            "message": "artifact SHA-256 integrity check failed",
        },
        "foreign": {
            "command": "dinoe snapshot inspect <tmp>/foreign.dinoesnap --json",
            "exitCode": 1,
            "stderr": "",
            "status": "error",
            "errorKind": "invalid_snapshot",
            "message": "artifact magic must be DINOSNAP",
        },
    }

    non_tty_artifact = {
        "label": "<tmp>/ts-nontty.dinoesnap",
        "formatVersion": 1,
        "kind": "live-machine",
        "snapshotVersion": 17,
        "snapshotBytes": 20_000,
        "manifestBytes": 78,
        "artifactBytes": NONTY_ARTIFACT_BYTES,
        "sha256": nontty_sha,
    }
    cli_non_tty_restore = timed(
        "non-tty restore",
        "dinoe snapshot restore <tmp>/ts-nontty.dinoesnap --json",
        [12.0, 13.0, 14.0],
        exitCodes=[0, 0, 0],
        statuses=["exited", "exited", "exited"],
        steps=1234,
        outputs=[ECHO_OUTPUT, ECHO_OUTPUT, ECHO_OUTPUT],
        errorOutputs=["", "", ""],
        stdout=ECHO_OUTPUT,
        stderrOutput="",
        unsupportedSyscalls=[],
    )
    final_artifact = {
        "label": "<tmp>/ts-final.dinoesnap",
        "formatVersion": 1,
        "kind": "live-machine",
        "snapshotVersion": 17,
        "snapshotBytes": 1_000_005,
        "manifestBytes": 79,
        "artifactBytes": FINAL_ARTIFACT_BYTES,
        "sha256": final_sha,
    }
    reimport = timed(
        "reimport",
        "dinoe --store <store> snapshot import <tmp>/ts-final.dinoesnap ts-imported --json",
        [42.0],
        sandbox="ts-imported",
        seed=seed,
        snapshots=[],
        sessionBytes=FINAL_ARTIFACT_BYTES,
        sessionSha256=final_sha,
        byteEqual=True,
    )
    reexport = timed(
        "reexport",
        "dinoe --store <store> snapshot export ts-imported <tmp>/ts-reexport.dinoesnap --force --json",
        [8.0],
        sandbox="ts-imported",
        formatVersion=1,
        kind="live-machine",
        snapshotVersion=17,
        snapshotBytes=1_000_005,
        artifactBytes=FINAL_ARTIFACT_BYTES,
        sha256=final_sha,
        exportedBytes=FINAL_ARTIFACT_BYTES,
        exportedSha256=final_sha,
        byteEqual=True,
    )

    mcp_import = {
        "artifactBytes": ARTIFACT_BYTES,
        "artifactSha256": artifact_sha,
        "totalBytes": ARTIFACT_BYTES,
        "chunkBytes": 524288,
        "chunkCount": 2,
        "durationsMs": [60.0, 61.0, 62.0],
        "summary": h.summarize_durations([60.0, 61.0, 62.0]),
        "formatVersion": 1,
        "snapshotVersion": 17,
        "sandbox": None,
    }
    mcp_session = {
        "input": "mcp-ok\nexit\n",
        "durationsMs": [10.0, 11.0, 12.0],
        "summary": h.summarize_durations([10.0, 11.0, 12.0]),
        "status": "exited",
        "exitCode": 0,
        "statuses": ["exited", "exited", "exited"],
        "exitCodes": [0, 0, 0],
        "output": MCP_OUTPUT,
        "outputs": [MCP_OUTPUT, MCP_OUTPUT, MCP_OUTPUT],
        "outputBytes": len(MCP_OUTPUT.encode()),
        "outputTruncated": False,
        "pendingInputBytes": 0,
    }
    mcp_rejections = {
        "abort": {
            "tool": "sandbox_snapshot_transfer_abort",
            "aborted": True,
            "released": True,
            "releaseMessage": 'unknown transfer "t2"',
        },
        "invalidArtifact": {
            "tool": "sandbox_snapshot_import_finish",
            "isError": True,
            "message": "invalid snapshot artifact: artifact magic must be DINOSNAP",
            "transferConsumed": True,
            "consumeMessage": 'unknown transfer "t3"',
        },
    }

    return {
        "metadata": {
            "timestamp_utc": "2026-12-26T00:00:00Z",
            "host": {"platform": "macOS-15.0-arm64", "machine": "arm64", "cpu_brand": "Apple M3"},
            "git_head": "0" * 40,
            "git_dirty": False,
            "dinoe": {"version": "dinoe 0.20.0", "sha256": "a" * 64, "bytes": 6_700_000},
            "wasm": {
                "sha256": "b" * 64,
                "bytes": 2_150_000,
                "abi": 11,
                "imports": 0,
                "exports": 82,
                "functions": 79,
                "embedded": {
                    "path": "sdk/typescript/src/wasm.generated.ts",
                    "sha256": "6" * 64,
                    "bytes": 2_900_000,
                    "module_sha256": "b" * 64,
                    "module_bytes": 2_150_000,
                    "constants_sha256": "b" * 64,
                    "constants_bytes": 2_150_000,
                    "sdk_wasm_path": "sdk/typescript/dinoe_wasm.wasm",
                    "sdk_wasm_sha256": "b" * 64,
                    "sdk_wasm_bytes": 2_150_000,
                    "matches_release": True,
                },
            },
            "pty_fixture": {
                "path": "guest/fixtures/ptytool.elf",
                "sha256": "c" * 64,
                "bytes": 7552,
            },
            "echo_fixture": {
                "path": "guest/fixtures/echo.elf",
                "sha256": "d" * 64,
                "bytes": 1888,
            },
            "abi_script": {
                "path": "scripts/check-wasm-abi.py",
                "sha256": "e" * 64,
                "bytes": 1200,
            },
            "script": {
                "path": "bench/run_m4a3_live_snapshot.py",
                "sha256": "f" * 64,
                "bytes": 5000,
            },
            "harness": {
                "path": "bench/m4a3_harness.py",
                "sha256": "1" * 64,
                "bytes": 4000,
            },
            "ts_probe": {
                "path": "bench/m4a3_ts_probe.ts",
                "sha256": "2" * 64,
                "bytes": 6000,
            },
        },
        "cliWorkflow": {
            "create": create,
            "shellDetach": shell_detach,
            "artifact": artifact,
            "inspect": inspect,
            "export": export,
            "restore": restore,
            "import": imported,
            "fork": fork,
            "rejections": rejections,
        },
        "wasmTsParity": {
            "probe": {
                "command": (
                    "bun bench/m4a3_ts_probe.ts --artifact <tmp>/cli.dinoesnap "
                    "--echo guest/fixtures/echo.elf --out <tmp>/ts-results.json "
                    "--out-artifact <tmp>/ts-final.dinoesnap "
                    "--out-nontty-artifact <tmp>/ts-nontty.dinoesnap"
                ),
                "exitCode": 0,
                "stderr": "",
            },
            "restore": {
                "durationsMs": [50.0, 51.0, 52.0],
                "summary": h.summarize_durations([50.0, 51.0, 52.0]),
                "byteEqual": True,
                "snapshotBytes": ARTIFACT_BYTES,
                "snapshotSha256": artifact_sha,
            },
            "snapshot": {
                "durationsMs": [5.0, 6.0, 7.0],
                "summary": h.summarize_durations([5.0, 6.0, 7.0]),
                "bytes": ARTIFACT_BYTES,
                "sha256": artifact_sha,
                "byteEqual": True,
            },
            "tty": {
                "input": "ts-ok\n",
                "status": "pty_wait",
                "exitCode": None,
                "output": TTY_OUTPUT,
            },
            "fork": {
                "durationsMs": [2.0, 3.0],
                "summary": h.summarize_durations([2.0, 3.0]),
                "baselineByteEqual": True,
                "independent": True,
                "branchA": {
                    "input": "fork-a\n",
                    "status": "pty_wait",
                    "exitCode": None,
                    "output": FORK_A_OUTPUT,
                    "exit": {
                        "input": "exit\n",
                        "status": "exited",
                        "exitCode": 0,
                        "output": FORK_EXIT_OUTPUT,
                    },
                },
                "branchB": {
                    "input": "fork-b\n",
                    "status": "pty_wait",
                    "exitCode": None,
                    "output": FORK_B_OUTPUT,
                    "exit": {
                        "input": "exit\n",
                        "status": "exited",
                        "exitCode": 0,
                        "output": FORK_EXIT_OUTPUT,
                    },
                },
            },
            "invalidRestore": {
                "corruptMessage": "artifact SHA-256 integrity check failed",
                "foreignMessage": "artifact magic must be DINOSNAP",
            },
            "finalArtifact": final_artifact,
            "nonTty": {
                "stdin": "hello\n",
                "artifact": non_tty_artifact,
                "restoreByteEqual": True,
                "resnapshotByteEqual": True,
                "status": "exited",
                "exitCode": 0,
                "stdout": ECHO_OUTPUT,
                "stderr": "",
                "cliRestore": cli_non_tty_restore,
            },
            "cliReimportExport": {"import": reimport, "export": reexport},
        },
        "mcpParity": {
            "command": "dinoe --store <store> mcp",
            "toolCount": 16,
            "import": mcp_import,
            "session": mcp_session,
            "rejections": mcp_rejections,
        },
        "checks": {
            "artifactFormatValid": True,
            "cliWasmByteEqual": True,
            "cliWasmTtyParity": True,
            "forkIndependent": True,
            "mcpParity": True,
            "invalidRejected": True,
            "noHostPaths": True,
            "abiSurface": True,
        },
    }


DEFAULT_SNAPSHOT_PAYLOAD = b"DINOESNP" + struct.pack("<H", 17) + b"\x00" * 8


def artifact_manifest(payload_len, **overrides):
    manifest = {
        "format": 1,
        "kind": "live-machine",
        "snapshotVersion": 17,
        "snapshotBytes": payload_len,
    }
    manifest.update(overrides)
    return json.dumps(manifest, separators=(",", ":")).encode("utf-8")


def synth_artifact(
    *,
    magic=b"DINOSNAP",
    format_version=1,
    flags=0,
    manifest_raw=None,
    snapshot_payload=None,
    manifest_len_override=None,
    snapshot_len_override=None,
    trailer=None,
    append=b"",
):
    payload = DEFAULT_SNAPSHOT_PAYLOAD if snapshot_payload is None else snapshot_payload
    if manifest_raw is None:
        manifest_raw = artifact_manifest(len(payload))
    manifest_len = (
        len(manifest_raw) if manifest_len_override is None else manifest_len_override
    )
    snapshot_len = (
        len(payload) if snapshot_len_override is None else snapshot_len_override
    )
    header = magic + struct.pack("<HHIQ", format_version, flags, manifest_len, snapshot_len)
    body = header + manifest_raw + payload
    digest = hashlib.sha256(body).digest() if trailer is None else trailer
    return body + digest + append


class M4a3HarnessTest(unittest.TestCase):
    def test_valid_payload_roundtrip(self):
        payload = sample_payload()
        self.assertTrue(h.validate_payload(payload))
        roundtripped = json.loads(json.dumps(payload))
        self.assertTrue(h.validate_payload(roundtripped))
        self.assertEqual(
            h.find_host_path_fragments("safe <tmp>/label"),
            [],
        )
        self.assertEqual(
            h.find_host_path_fragments("/Users/a and /var/folders/b and m4a3-raw-x"),
            ["/Users/", "/var/folders/", "m4a3-raw-"],
        )
        self.assertEqual(
            h.summarize_durations([3.0, 1.0, 2.0]),
            {"runs": 3, "minMs": 1.0, "medianMs": 2.0, "maxMs": 3.0},
        )

    def test_inspect_artifact_bytes_valid_and_malformed(self):
        valid = synth_artifact()
        info = h.inspect_artifact_bytes(valid)
        self.assertEqual(
            info,
            {
                "formatVersion": 1,
                "kind": "live-machine",
                "snapshotVersion": 17,
                "snapshotBytes": len(DEFAULT_SNAPSHOT_PAYLOAD),
                "manifestBytes": len(artifact_manifest(len(DEFAULT_SNAPSHOT_PAYLOAD))),
                "artifactBytes": len(valid),
                "sha256": hashlib.sha256(valid[:-32]).hexdigest(),
            },
        )

        payload = DEFAULT_SNAPSHOT_PAYLOAD
        malformed = (
            b"",
            valid[:-1],
            valid + b"\x00",
            synth_artifact(magic=b"BADMAGIC"),
            synth_artifact(format_version=2),
            synth_artifact(flags=1),
            synth_artifact(manifest_len_override=0),
            synth_artifact(manifest_len_override=h.MAX_MANIFEST_BYTES + 1),
            synth_artifact(snapshot_len_override=0),
            synth_artifact(snapshot_len_override=h.MAX_SNAPSHOT_BYTES + 1),
            synth_artifact(
                manifest_raw=json.dumps(
                    {
                        "format": 1,
                        "kind": "live-machine",
                        "snapshotVersion": 17,
                        "snapshotBytes": len(payload),
                    },
                    indent=None,
                    separators=(", ", ": "),
                ).encode("utf-8")
            ),
            synth_artifact(
                manifest_raw=b'{"kind":"live-machine","format":1,"snapshotVersion":17,"snapshotBytes":'
                + str(len(payload)).encode()
                + b"}"
            ),
            synth_artifact(
                manifest_raw=artifact_manifest(len(payload)).replace(
                    b'"snapshotBytes"', b'"extra":1,"snapshotBytes"'
                )
            ),
            synth_artifact(manifest_raw=artifact_manifest(len(payload), format=2)),
            synth_artifact(manifest_raw=artifact_manifest(len(payload), kind="other")),
            synth_artifact(
                manifest_raw=artifact_manifest(len(payload), snapshotVersion=16)
            ),
            synth_artifact(
                manifest_raw=artifact_manifest(len(payload), snapshotBytes=len(payload) + 1)
            ),
            synth_artifact(trailer=b"\x00" * 32),
            synth_artifact(
                snapshot_payload=b"BADMAGIC" + struct.pack("<H", 17) + b"\x00" * 8
            ),
            synth_artifact(
                snapshot_payload=b"DINOESNP" + struct.pack("<H", 16) + b"\x00" * 8
            ),
            synth_artifact(snapshot_payload=b"DINOESNP"),
        )
        for index, data in enumerate(malformed):
            with self.assertRaises(ValueError, msg=f"malformed artifact {index}"):
                h.inspect_artifact_bytes(data)

    def test_rejects_embedded_wasm_mismatch(self):
        mutations = (
            lambda p: p["metadata"]["wasm"].__setitem__("embedded", None),
            lambda p: p["metadata"]["wasm"].pop("embedded"),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("path", "other.ts"),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("sha256", "xyz"),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("bytes", 0),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("module_sha256", "0" * 64),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("module_bytes", 1),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("constants_sha256", "0" * 64),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("constants_bytes", 1),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("sdk_wasm_path", "other.wasm"),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("sdk_wasm_sha256", "0" * 64),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("sdk_wasm_bytes", 1),
            lambda p: p["metadata"]["wasm"]["embedded"].__setitem__("matches_release", False),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"embedded mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_abi_version_counts_and_dirty_tree(self):
        mutations = (
            lambda p: p["metadata"]["wasm"].__setitem__("abi", 10),
            lambda p: p["metadata"]["wasm"].__setitem__("imports", 1),
            lambda p: p["metadata"]["wasm"].__setitem__("exports", 81),
            lambda p: p["metadata"]["wasm"].__setitem__("functions", 78),
            lambda p: p["metadata"]["dinoe"].__setitem__("version", "dinoe 0.19.0"),
            lambda p: p["metadata"]["dinoe"].__setitem__("sha256", "xyz"),
            lambda p: p["metadata"]["dinoe"].__setitem__("bytes", 0),
            lambda p: p["metadata"]["wasm"].__setitem__("sha256", "A" * 64),
            lambda p: p["metadata"]["pty_fixture"].__setitem__("sha256", "short"),
            lambda p: p["metadata"]["script"].__setitem__("sha256", "z" * 64),
            lambda p: p["metadata"]["harness"].__setitem__("bytes", True),
            lambda p: p["metadata"].__setitem__("git_dirty", True),
            lambda p: p["metadata"].__setitem__("git_head", "0" * 39),
            lambda p: p["metadata"].__setitem__("git_head", "G" * 40),
            lambda p: p["metadata"].__setitem__("timestamp_utc", "2026-12-26 00:00:00"),
            lambda p: p["metadata"]["host"].__setitem__("machine", ""),
            lambda p: p["cliWorkflow"]["artifact"].__setitem__("formatVersion", 2),
            lambda p: p["cliWorkflow"]["artifact"].__setitem__("snapshotVersion", 18),
            lambda p: p["cliWorkflow"]["artifact"].__setitem__("kind", "other"),
            lambda p: p.pop("metadata"),
            lambda p: p["metadata"].pop("wasm"),
            lambda p: p["cliWorkflow"]["artifact"].pop("sha256"),
            lambda p: p["wasmTsParity"].pop("finalArtifact"),
            lambda p: p["mcpParity"].pop("session"),
            lambda p: p["checks"].pop("abiSurface"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"mutation {index}: {repr(payload)[:200]}"):
                h.validate_payload(payload)

    def test_rejects_timing_checksum_and_path_leaks(self):
        mutations = (
            lambda p: p["cliWorkflow"]["create"].__setitem__("durationsMs", [10.0, 11.0]),
            lambda p: p["cliWorkflow"]["shellDetach"]["durationsMs"].append(9.0),
            lambda p: p["cliWorkflow"]["export"].__setitem__("summary", {"runs": 1, "minMs": 7.0, "medianMs": 7.0, "maxMs": 7.0}),
            lambda p: p["cliWorkflow"]["inspect"]["durationsMs"].__setitem__(0, -1.0),
            lambda p: p["cliWorkflow"]["restore"]["durationsMs"].__setitem__(0, True),
            lambda p: p["cliWorkflow"]["restore"]["summary"].__setitem__("medianMs", 31.5),
            lambda p: p["wasmTsParity"]["fork"]["summary"].__setitem__("runs", 3),
            lambda p: p["mcpParity"]["import"].__setitem__("durationsMs", []),
            lambda p: p["cliWorkflow"]["inspect"].__setitem__("sha256", "0" * 64),
            lambda p: p["cliWorkflow"]["artifact"].__setitem__("storedSessionSha256", "a" * 64),
            lambda p: p["cliWorkflow"]["artifact"].__setitem__("storedSessionBytes", ARTIFACT_BYTES + 1),
            lambda p: p["cliWorkflow"]["artifact"].__setitem__("artifactBytes", ARTIFACT_BYTES + 1),
            lambda p: p["cliWorkflow"]["export"].__setitem__("artifactBytes", ARTIFACT_BYTES + 1),
            lambda p: p["wasmTsParity"]["restore"].__setitem__("snapshotSha256", "b" * 64),
            lambda p: p["wasmTsParity"]["finalArtifact"].__setitem__("artifactBytes", FINAL_ARTIFACT_BYTES + 1),
            lambda p: p["wasmTsParity"]["cliReimportExport"]["export"].__setitem__("sha256", "c" * 64),
            lambda p: p["mcpParity"]["import"].__setitem__("artifactSha256", "d" * 64),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/Users/someone/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/home/someone/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/tmp/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/private/var/folders/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/var/folders/secret"),
            lambda p: p["cliWorkflow"]["create"].__setitem__("command", "dinoe --store /tmp/secret create box"),
            lambda p: p["wasmTsParity"]["probe"].__setitem__("command", "bun bench/m4a3_ts_probe.ts --artifact m4a3-raw-secret"),
            lambda p: p["mcpParity"].__setitem__("command", "dinoe --store target/phase2/m4a3-raw-x/store mcp"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"mutation {index}: {repr(payload)[:200]}"):
                h.validate_payload(payload)

    def test_rejects_byte_mismatch_and_failed_checks(self):
        mutations = (
            lambda p: p["wasmTsParity"]["restore"].__setitem__("byteEqual", False),
            lambda p: p["wasmTsParity"]["restore"].__setitem__("snapshotBytes", ARTIFACT_BYTES + 1),
            lambda p: p["wasmTsParity"]["snapshot"].__setitem__("byteEqual", False),
            lambda p: p["wasmTsParity"]["snapshot"].__setitem__("sha256", "9" * 64),
            lambda p: p["wasmTsParity"]["fork"].__setitem__("baselineByteEqual", False),
            lambda p: p["wasmTsParity"]["fork"].__setitem__("independent", False),
            lambda p: p["wasmTsParity"]["fork"]["branchA"].__setitem__("output", "fork-b\r\nline:fork-b\r\n> "),
            lambda p: p["wasmTsParity"]["fork"]["branchB"].__setitem__("status", "exited"),
            lambda p: p["wasmTsParity"]["fork"]["branchA"].pop("exit"),
            lambda p: p["wasmTsParity"]["fork"]["branchA"]["exit"].__setitem__("input", "fork-a\n"),
            lambda p: p["wasmTsParity"]["fork"]["branchA"]["exit"].__setitem__("status", "pty_wait"),
            lambda p: p["wasmTsParity"]["fork"]["branchB"]["exit"].__setitem__("exitCode", 1),
            lambda p: p["wasmTsParity"]["fork"]["branchB"]["exit"].__setitem__("output", "wrong\r\n"),
            lambda p: p["wasmTsParity"]["tty"].__setitem__("output", "wrong\r\n"),
            lambda p: p["wasmTsParity"]["tty"].__setitem__("status", "exited"),
            lambda p: p["cliWorkflow"]["restore"]["outputs"].__setitem__(1, "different\r\n"),
            lambda p: p["cliWorkflow"]["restore"].__setitem__("stdout", "wrong\r\n"),
            lambda p: p["cliWorkflow"]["restore"]["exitCodes"].__setitem__(1, 1),
            lambda p: p["cliWorkflow"]["restore"].__setitem__("exitCodes", [0]),
            lambda p: p["wasmTsParity"]["nonTty"]["cliRestore"]["outputs"].__setitem__(2, "echo:other\n"),
            lambda p: p["wasmTsParity"]["nonTty"]["cliRestore"]["statuses"].__setitem__(0, "step_limit"),
            lambda p: p["wasmTsParity"]["nonTty"]["cliRestore"].__setitem__("steps", 0),
            lambda p: p["wasmTsParity"]["nonTty"].__setitem__("restoreByteEqual", False),
            lambda p: p["wasmTsParity"]["nonTty"].__setitem__("resnapshotByteEqual", False),
            lambda p: p["wasmTsParity"]["nonTty"].__setitem__("stdout", "wrong\n"),
            lambda p: p["wasmTsParity"]["cliReimportExport"]["import"].__setitem__("sessionSha256", "0" * 64),
            lambda p: p["wasmTsParity"]["cliReimportExport"]["import"].__setitem__("byteEqual", False),
            lambda p: p["wasmTsParity"]["cliReimportExport"]["export"].__setitem__("exportedSha256", "0" * 64),
            lambda p: p["wasmTsParity"]["invalidRestore"].__setitem__("corruptMessage", "ok"),
            lambda p: p["wasmTsParity"]["invalidRestore"].__setitem__("foreignMessage", "wrong"),
            lambda p: p["mcpParity"]["import"].__setitem__("chunkCount", 1),
            lambda p: p["mcpParity"]["import"].__setitem__("chunkBytes", 1024),
            lambda p: p["mcpParity"]["import"].__setitem__("sandbox", "box"),
            lambda p: p["mcpParity"]["session"].__setitem__("output", "wrong\r\n"),
            lambda p: p["mcpParity"]["session"]["outputs"].__setitem__(1, "wrong\r\n"),
            lambda p: p["mcpParity"]["session"]["statuses"].__setitem__(1, "pty_wait"),
            lambda p: p["mcpParity"]["rejections"]["abort"].__setitem__("aborted", False),
            lambda p: p["mcpParity"]["rejections"]["abort"].__setitem__("released", False),
            lambda p: p["mcpParity"]["rejections"]["invalidArtifact"].__setitem__("isError", False),
            lambda p: p["mcpParity"]["rejections"]["invalidArtifact"].__setitem__("message", "ok"),
            lambda p: p["cliWorkflow"]["rejections"]["corrupt"].__setitem__("errorKind", "invalid_input"),
            lambda p: p["cliWorkflow"]["rejections"]["corrupt"].__setitem__("exitCode", 0),
            lambda p: p["cliWorkflow"]["rejections"]["foreign"].__setitem__("message", "wrong"),
            lambda p: p["checks"].__setitem__("extra", True),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"mutation {index}: {repr(payload)[:200]}"):
                h.validate_payload(payload)
        for check in h.EXPECTED_CHECKS:
            payload = sample_payload()
            payload["checks"][check] = False
            with self.assertRaises(ValueError, msg=f"failed check {check}"):
                h.validate_payload(payload)
            payload = sample_payload()
            del payload["checks"][check]
            with self.assertRaises(ValueError, msg=f"missing check {check}"):
                h.validate_payload(payload)


if __name__ == "__main__":
    unittest.main()
