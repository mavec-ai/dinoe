import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import m4b1_harness as h  # noqa: E402

TEMPLATE_STDOUT = "py-ok (3, 11)\n"
SEED = "15105088951066558465"
MANIFEST_HEX = "1" * 64
ROOTFS_HEX = "2" * 64
OVERLAY_HEX = "4" * 64
MANIFEST_DIGEST = f"sha256:{MANIFEST_HEX}"
ROOTFS_DIGEST = f"sha256:{ROOTFS_HEX}"
BLOB_BYTES = 50_000_000
OVERLAY_BYTES = BLOB_BYTES + 2048
STEPS = 55_781_537
MISSING_REF = "m4b1-missing"
INVALID_REF = "https://example.test/a"

CLI_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache'
)
CLI_MISSING_HINT = (
    "pull the image with `dinoe pull docker.io/library/m4b1-missing:latest "
    "--rootfs <DIR>` or `--oci <DIR>` (or an allowlisted registry), or list "
    "cached images with `dinoe image ls`"
)
RUST_INVALID_MESSAGE = (
    'invalid image reference "https://example.test/a": reference must not '
    "include a URL scheme; pass host/repository[:tag][@digest]"
)
CLI_INVALID_HINT = (
    "image references use registry/repository[:tag][@sha256:...]; provenance "
    "must be bounded printable metadata without host paths"
)
MCP_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache; list '
    "cached images with `image_ls` or pull host-side with `dinoe pull "
    'docker.io/library/m4b1-missing:latest`'
)
TS_MISSING_MESSAGE = (
    'image "docker.io/library/m4b1-missing:latest" not found in cache'
)
TS_INVALID_MESSAGE = (
    "invalid OCI image reference: reference must not include a URL scheme; "
    "pass host/repository[:tag][@digest]"
)


def timed(command, durations, **extra):
    return {
        "command": command,
        "durationsMs": list(durations),
        "summary": h.summarize_durations(list(durations)),
        **extra,
    }


def image_info():
    return {
        "reference": "docker.io/library/py:3.11",
        "manifestDigest": MANIFEST_DIGEST,
        "rootfsDigest": ROOTFS_DIGEST,
        "architecture": "linux/arm64",
        "provenance": {"source": "rootfs"},
    }


def sample_payload():
    info = image_info()
    cli_missing = {
        "command": (
            "dinoe --store <store> create cli-missing --image m4b1-missing --json"
        ),
        "exitCode": 1,
        "stderr": "",
        "status": "error",
        "errorKind": "not_found",
        "message": CLI_MISSING_MESSAGE,
        "hint": CLI_MISSING_HINT,
        "sandboxCreated": False,
    }
    cli_invalid = {
        "command": (
            "dinoe --store <store> create cli-invalid "
            "--image https://example.test/a --json"
        ),
        "exitCode": 1,
        "stderr": "",
        "status": "error",
        "errorKind": "invalid_input",
        "message": RUST_INVALID_MESSAGE,
        "hint": CLI_INVALID_HINT,
        "sandboxCreated": False,
    }
    return {
        "metadata": {
            "timestamp_utc": "2026-12-26T00:00:00Z",
            "host": {
                "platform": "macOS-15.0-arm64",
                "machine": "arm64",
                "cpu_brand": "Apple M3",
            },
            "git_head": "0" * 40,
            "git_dirty": False,
            "dinoe": {
                "version": "dinoe 0.21.0",
                "sha256": "a" * 64,
                "bytes": 6_735_936,
            },
            "wasm": {
                "sha256": "b" * 64,
                "bytes": 2_149_076,
                "abi": 11,
                "imports": 0,
                "exports": 82,
                "functions": 79,
                "embedded": {
                    "path": "sdk/typescript/src/wasm.generated.ts",
                    "sha256": "6" * 64,
                    "bytes": 2_865_652,
                    "module_sha256": "b" * 64,
                    "module_bytes": 2_149_076,
                    "constants_sha256": "b" * 64,
                    "constants_bytes": 2_149_076,
                    "sdk_wasm_path": "sdk/typescript/dinoe_wasm.wasm",
                    "sdk_wasm_sha256": "b" * 64,
                    "sdk_wasm_bytes": 2_149_076,
                    "matches_release": True,
                },
            },
            "echo_fixture": {
                "path": "guest/fixtures/echo.elf",
                "sha256": "c" * 64,
                "bytes": 1888,
            },
            "abi_fixture": {
                "path": "guest/fixtures/abi.elf",
                "sha256": "d" * 64,
                "bytes": 8808,
            },
            "abi_script": {
                "path": "scripts/check-wasm-abi.py",
                "sha256": "e" * 64,
                "bytes": 1200,
            },
            "script": {
                "path": "bench/run_m4b1_template_access.py",
                "sha256": "f" * 64,
                "bytes": 5000,
            },
            "harness": {
                "path": "bench/m4b1_harness.py",
                "sha256": "1" * 64,
                "bytes": 4000,
            },
            "ts_probe": {
                "path": "bench/m4b1_ts_probe.ts",
                "sha256": "2" * 64,
                "bytes": 6000,
            },
            "template": {
                "source": "python:3.11-alpine3.22",
                "repo_digest": (
                    "python@sha256:a4fc589b32e824f3f02ed9d7e7be19518aa47e105b80416336af9f202275a489"
                ),
                "reference": "docker.io/library/py:3.11",
                "manifest_digest": MANIFEST_DIGEST,
                "rootfs_digest": ROOTFS_DIGEST,
                "architecture": "linux/arm64",
                "provenance": {"source": "rootfs"},
            },
        },
        "cliCache": {
            "pull": timed(
                "dinoe --store <store> pull py:3.11 --rootfs <rootfs> --json",
                [400.0],
                exitCode=0,
                stderr="",
                info=info,
            ),
            "cache": {
                "refsBytes": 124,
                "refsSha256": "3" * 64,
                "manifestBytes": 120,
                "manifestSha256": MANIFEST_HEX,
                "blobBytes": BLOB_BYTES,
                "blobSha256": ROOTFS_HEX,
                "totalBytes": 124 + 120 + BLOB_BYTES,
                "refCount": 1,
                "refsValid": True,
                "digestsVerified": True,
                "blobVersion": 3,
                "unchanged": True,
            },
            "createBase": timed(
                "dinoe --store <store> create cli-py --image py:3.11 --json",
                [50.0],
                exitCode=0,
                stderr="",
                sandbox="cli-py",
                seed=SEED,
                snapshots=[],
                fsSha256=ROOTFS_HEX,
                fsBytes=BLOB_BYTES,
            ),
            "createOverlay": timed(
                "dinoe --store <store> create cli-overlay --image py:3.11 "
                "--dir /opt/m4b1-dir --file /etc/m4b1=<tmp>/overlay-m4b1.txt "
                "--symlink /opt/m4b1-link=/etc/m4b1 --json",
                [55.0],
                exitCode=0,
                stderr="",
                sandbox="cli-overlay",
                seed=SEED,
                snapshots=[],
                fsSha256=OVERLAY_HEX,
                fsBytes=OVERLAY_BYTES,
            ),
            "execPython": timed(
                "dinoe --store <store> exec --json cli-py /usr/local/bin/python3 "
                "-- -S -c '<python-stdlib-probe>'",
                [1300.0, 1310.0, 1320.0],
                exitCode=0,
                stderr="",
                status="exited",
                guestExitCode=0,
                stdout=TEMPLATE_STDOUT,
                stderrOutput="",
                steps=STEPS,
                unsupportedSyscalls=[],
                defaultMaxSteps=500_000_000,
            ),
            "rejections": {
                "missingImage": cli_missing,
                "invalidImage": cli_invalid,
            },
        },
        "mcpAccess": {
            "command": "dinoe --store <store> mcp",
            "toolCount": 17,
            "imageLs": timed(
                "tools/call image_ls {}",
                [3.0, 3.5, 3.2],
                images=[info],
            ),
            "createBase": timed(
                'tools/call sandbox_create {"name":"mcp-py","image":"py:3.11"}',
                [60.0],
                sandbox="mcp-py",
                seed=SEED,
                snapshots=[],
                fsSha256=ROOTFS_HEX,
                fsBytes=BLOB_BYTES,
            ),
            "createOverlay": timed(
                "tools/call sandbox_create "
                '{"name":"mcp-overlay","image":"py:3.11",'
                '"dirs":["/opt/m4b1-dir"],'
                '"files":[{"path":"/etc/m4b1","content":"overlay-m4b1\\n"}],'
                '"symlinks":[{"path":"/opt/m4b1-link","target":"/etc/m4b1"}]}',
                [65.0],
                sandbox="mcp-overlay",
                seed=SEED,
                snapshots=[],
                fsSha256=OVERLAY_HEX,
                fsBytes=OVERLAY_BYTES,
            ),
            "execPython": timed(
                "tools/call sandbox_exec "
                '{"name":"mcp-py","program":"/usr/local/bin/python3",'
                '"args":["-S","-c","<python-stdlib-probe>"]}',
                [1280.0, 1290.0, 1300.0],
                status="exited",
                exitCode=0,
                stdout=TEMPLATE_STDOUT,
                stderrOutput="",
                steps=STEPS,
                unsupportedSyscalls=[],
                maxStepsSchemaMaximum=500_000_000,
            ),
            "rejections": {
                "missingImage": {
                    "tool": "sandbox_create",
                    "arguments": {"name": "mcp-missing", "image": MISSING_REF},
                    "isError": True,
                    "message": MCP_MISSING_MESSAGE,
                    "sandboxCreated": False,
                },
                "invalidImage": {
                    "tool": "sandbox_create",
                    "arguments": {"name": "mcp-invalid", "image": INVALID_REF},
                    "isError": True,
                    "message": RUST_INVALID_MESSAGE,
                    "sandboxCreated": False,
                },
            },
        },
        "tsAccess": {
            "command": (
                "bun bench/m4b1_ts_probe.ts --store <store> --image py:3.11"
            ),
            "exitCode": 0,
            "stderr": "",
            "cache": {
                "list": timed(
                    "LocalImageCache.list()",
                    [5.0, 5.2, 5.1],
                    images=[info],
                ),
                "info": timed(
                    'LocalImageCache.info("py:3.11")',
                    [4.0, 4.1, 4.2],
                    info=info,
                ),
                "get": timed(
                    'LocalImageCache.get("py:3.11")',
                    [120.0, 121.0, 122.0],
                    info=info,
                    bytes=BLOB_BYTES,
                    sha256=ROOTFS_HEX,
                ),
            },
            "createBase": timed(
                'LocalSandboxStore.create("ts-py", { image: "py:3.11" })',
                [70.0],
                sandbox="ts-py",
                seed=SEED,
                snapshots=[],
                fsSha256=ROOTFS_HEX,
                fsBytes=BLOB_BYTES,
            ),
            "createOverlay": timed(
                'LocalSandboxStore.create("ts-overlay", { image: "py:3.11", '
                'dirs: ["/opt/m4b1-dir"], files: { "/etc/m4b1": '
                '"overlay-m4b1\\n" }, symlinks: { "/opt/m4b1-link": '
                '"/etc/m4b1" } })',
                [75.0],
                sandbox="ts-overlay",
                seed=SEED,
                snapshots=[],
                fsSha256=OVERLAY_HEX,
                fsBytes=OVERLAY_BYTES,
            ),
            "execPython": timed(
                'LocalSandboxStore.exec("ts-py", "/usr/local/bin/python3", '
                '{ args: ["-S", "-c", "<python-stdlib-probe>"] })',
                [1250.0, 1260.0, 1270.0],
                status="exited",
                exitCode=0,
                stdout=TEMPLATE_STDOUT,
                stderrOutput="",
                steps=STEPS,
                unsupportedSyscalls=[],
                templateDefaultMaxSteps=500_000_000,
                coreDefaultMaxSteps=10_000_000,
            ),
            "rejections": {
                "missingImage": {
                    "operation": (
                        'LocalSandboxStore.create("ts-missing", '
                        '{ image: "m4b1-missing" })'
                    ),
                    "message": TS_MISSING_MESSAGE,
                    "sandboxCreated": False,
                },
                "invalidImage": {
                    "operation": (
                        'LocalSandboxStore.create("ts-invalid", '
                        '{ image: "https://example.test/a" })'
                    ),
                    "message": TS_INVALID_MESSAGE,
                    "sandboxCreated": False,
                },
            },
        },
        "checks": {
            "cacheReadOnly": True,
            "cliCacheParity": True,
            "mcpImageParity": True,
            "tsImageParity": True,
            "overlayParity": True,
            "templatePythonParity": True,
            "templateBudget": True,
            "invalidRejected": True,
            "noHostPaths": True,
            "abiSurface": True,
        },
    }


class M4b1HarnessTest(unittest.TestCase):
    def test_valid_payload_roundtrip(self):
        payload = sample_payload()
        self.assertTrue(h.validate_payload(payload))
        roundtripped = json.loads(json.dumps(payload))
        self.assertTrue(h.validate_payload(roundtripped))
        self.assertEqual(
            h.find_host_path_fragments("safe <tmp>/label <store> <rootfs>"),
            [],
        )
        self.assertEqual(
            h.find_host_path_fragments(
                "/Users/a /home/b /private/var/c /var/folders/d /tmp/e "
                "/var/tmp/f target/phase2/m4b1-raw-g m4b1-raw-h"
            ),
            [
                "/Users/",
                "/home/",
                "/private/var/",
                "/var/folders/",
                "/tmp/",
                "/var/tmp/",
                "target/phase2/m4b1-raw-",
                "m4b1-raw-",
            ],
        )
        self.assertEqual(
            h.summarize_durations([3.0, 1.0, 2.0]),
            {"runs": 3, "minMs": 1.0, "medianMs": 2.0, "maxMs": 3.0},
        )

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
            lambda p: p["metadata"]["wasm"]["embedded"].pop("sdk_wasm_bytes"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"embedded mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_wrong_metadata_version_abi_counts_hashes_and_sizes(self):
        mutations = (
            lambda p: p["metadata"]["dinoe"].__setitem__("version", "dinoe 0.20.0"),
            lambda p: p["metadata"]["dinoe"].__setitem__("sha256", "xyz"),
            lambda p: p["metadata"]["dinoe"].__setitem__("bytes", 0),
            lambda p: p["metadata"]["dinoe"].__setitem__("bytes", True),
            lambda p: p["metadata"]["dinoe"].pop("bytes"),
            lambda p: p["metadata"]["wasm"].__setitem__("abi", 10),
            lambda p: p["metadata"]["wasm"].__setitem__("imports", 1),
            lambda p: p["metadata"]["wasm"].__setitem__("exports", 81),
            lambda p: p["metadata"]["wasm"].__setitem__("functions", 78),
            lambda p: p["metadata"]["wasm"].__setitem__("exports", True),
            lambda p: p["metadata"]["wasm"].__setitem__("sha256", "A" * 64),
            lambda p: p["metadata"]["wasm"].__setitem__("bytes", 0),
            lambda p: p["metadata"]["wasm"].pop("abi"),
            lambda p: p["metadata"].__setitem__("git_dirty", True),
            lambda p: p["metadata"].__setitem__("git_head", "0" * 39),
            lambda p: p["metadata"].__setitem__("git_head", "G" * 40),
            lambda p: p["metadata"].__setitem__("timestamp_utc", "2026-12-26 00:00:00"),
            lambda p: p["metadata"].__setitem__("timestamp_utc", "2026-13-40T00:00:00Z"),
            lambda p: p["metadata"]["host"].__setitem__("platform", ""),
            lambda p: p["metadata"]["host"].pop("cpu_brand"),
            lambda p: p["metadata"]["host"].__setitem__("machine", 7),
            lambda p: p["metadata"].pop("timestamp_utc"),
            lambda p: p["metadata"]["echo_fixture"].__setitem__("path", "other.elf"),
            lambda p: p["metadata"]["echo_fixture"].__setitem__("sha256", "short"),
            lambda p: p["metadata"]["abi_fixture"].__setitem__("bytes", 0),
            lambda p: p["metadata"]["abi_script"].__setitem__("path", "scripts/other.py"),
            lambda p: p["metadata"]["script"].__setitem__("sha256", "z" * 64),
            lambda p: p["metadata"]["harness"].__setitem__("bytes", True),
            lambda p: p["metadata"]["ts_probe"].pop("bytes"),
            lambda p: p["metadata"]["template"].__setitem__("repo_digest", "python@sha256:" + "0" * 64),
            lambda p: p["metadata"]["template"].__setitem__("source", "python:3.12-alpine"),
            lambda p: p["metadata"]["template"].__setitem__("reference", "python:3.11"),
            lambda p: p["metadata"]["template"].__setitem__("manifest_digest", "sha256:xyz"),
            lambda p: p["metadata"]["template"].__setitem__("rootfs_digest", "0" * 64),
            lambda p: p["metadata"]["template"].__setitem__("architecture", "linux/amd64"),
            lambda p: p["metadata"]["template"]["provenance"].__setitem__("source", "oci-registry"),
            lambda p: p["metadata"]["template"]["provenance"].__setitem__("reference", "py:3.11"),
            lambda p: p["metadata"]["template"].pop("repo_digest"),
            lambda p: p.pop("metadata"),
            lambda p: p["metadata"].pop("wasm"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"metadata mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_wrong_image_info_and_cache_fields(self):
        mutations = (
            lambda p: p["cliCache"]["pull"].pop("info"),
            lambda p: p["cliCache"]["pull"]["info"].__setitem__("reference", "py:3.11"),
            lambda p: p["cliCache"]["pull"]["info"].__setitem__("manifestDigest", "sha256:0" * 1),
            lambda p: p["cliCache"]["pull"]["info"].__setitem__("rootfsDigest", "sha256:" + "0" * 64),
            lambda p: p["cliCache"]["pull"]["info"].__setitem__("architecture", "linux/amd64"),
            lambda p: p["cliCache"]["pull"]["info"]["provenance"].__setitem__("source", "oci-layout"),
            lambda p: p["cliCache"]["pull"]["info"]["provenance"].pop("source"),
            lambda p: p["cliCache"]["pull"].__setitem__("info", None),
            lambda p: p["cliCache"]["cache"].__setitem__("refsBytes", 0),
            lambda p: p["cliCache"]["cache"].__setitem__("refsBytes", True),
            lambda p: p["cliCache"]["cache"].__setitem__("manifestBytes", 16 * 1024 + 1),
            lambda p: p["cliCache"]["cache"].__setitem__("blobBytes", 384 * 1024 * 1024 + 1),
            lambda p: p["cliCache"]["cache"].__setitem__("manifestSha256", "0" * 64),
            lambda p: p["cliCache"]["cache"].__setitem__("blobSha256", "0" * 64),
            lambda p: p["cliCache"]["cache"].__setitem__("refsSha256", "short"),
            lambda p: p["cliCache"]["cache"].__setitem__("totalBytes", BLOB_BYTES),
            lambda p: p["cliCache"]["cache"].__setitem__("refCount", 2),
            lambda p: p["cliCache"]["cache"].__setitem__("refsValid", False),
            lambda p: p["cliCache"]["cache"].__setitem__("digestsVerified", False),
            lambda p: p["cliCache"]["cache"].__setitem__("blobVersion", 2),
            lambda p: p["cliCache"]["cache"].__setitem__("unchanged", False),
            lambda p: p["cliCache"]["cache"].pop("blobVersion"),
            lambda p: p["metadata"]["template"].__setitem__("manifest_digest", "sha256:" + "0" * 64),
            lambda p: p["metadata"]["template"].__setitem__("rootfs_digest", "sha256:" + "0" * 64),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"cache/info mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_wrong_timings_exit_and_commands(self):
        mutations = (
            lambda p: p["cliCache"]["pull"].__setitem__("durationsMs", []),
            lambda p: p["cliCache"]["pull"]["durationsMs"].append(-1.0),
            lambda p: p["cliCache"]["pull"]["durationsMs"].__setitem__(0, True),
            lambda p: p["cliCache"]["pull"]["durationsMs"].__setitem__(0, float("inf")),
            lambda p: p["cliCache"]["pull"].__setitem__("summary", {"runs": 1, "minMs": 1.0, "medianMs": 1.0, "maxMs": 1.0}),
            lambda p: p["cliCache"]["pull"].__setitem__("exitCode", 1),
            lambda p: p["cliCache"]["pull"].__setitem__("stderr", "warning"),
            lambda p: p["cliCache"]["pull"].__setitem__("command", ""),
            lambda p: p["cliCache"]["pull"].pop("command"),
            lambda p: p["cliCache"]["createBase"].__setitem__("exitCode", 2),
            lambda p: p["cliCache"]["createBase"].__setitem__("stderr", "x"),
            lambda p: p["cliCache"]["createOverlay"].__setitem__("durationsMs", ""),
            lambda p: p["cliCache"]["createOverlay"].pop("durationsMs"),
            lambda p: p["cliCache"]["execPython"]["summary"].__setitem__("medianMs", 999.0),
            lambda p: p["cliCache"]["execPython"].__setitem__("exitCode", 1),
            lambda p: p["cliCache"]["execPython"].__setitem__("stderr", "x"),
            lambda p: p["cliCache"]["execPython"].__setitem__("command", "dinoe exec cli-py"),
            lambda p: p["mcpAccess"]["imageLs"].__setitem__("durationsMs", []),
            lambda p: p["mcpAccess"]["imageLs"].__setitem__("summary", {"runs": 3}),
            lambda p: p["mcpAccess"]["createBase"].pop("command"),
            lambda p: p["mcpAccess"]["createOverlay"].__setitem__("durationsMs", [1.0, 2.0]),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("durationsMs", [True]),
            lambda p: p["tsAccess"]["cache"]["get"].__setitem__("durationsMs", []),
            lambda p: p["tsAccess"]["cache"]["list"].__setitem__("durationsMs", [-0.1]),
            lambda p: p["tsAccess"]["createBase"].__setitem__("summary", {"runs": 1, "minMs": 0.0, "medianMs": 0.0, "maxMs": 0.0}),
            lambda p: p["tsAccess"]["execPython"].__setitem__("durationsMs", []),
            lambda p: p["tsAccess"].__setitem__("exitCode", 1),
            lambda p: p["tsAccess"].__setitem__("stderr", "noise"),
            lambda p: p["tsAccess"].pop("stderr"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"timing mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_wrong_stdout_steps_and_template_budget(self):
        mutations = (
            lambda p: p["cliCache"]["execPython"].__setitem__("status", "step_limit"),
            lambda p: p["cliCache"]["execPython"].__setitem__("guestExitCode", 1),
            lambda p: p["cliCache"]["execPython"].__setitem__("stdout", "wrong\n"),
            lambda p: p["cliCache"]["execPython"].__setitem__("stderrOutput", "warn"),
            lambda p: p["cliCache"]["execPython"].__setitem__("unsupportedSyscalls", [44]),
            lambda p: p["cliCache"]["execPython"].__setitem__("steps", 0),
            lambda p: p["cliCache"]["execPython"].__setitem__("steps", True),
            lambda p: p["cliCache"]["execPython"].__setitem__("steps", 10_000_000),
            lambda p: p["cliCache"]["execPython"].__setitem__("steps", 500_000_001),
            lambda p: p["cliCache"]["execPython"].__setitem__("defaultMaxSteps", 10_000_000),
            lambda p: p["cliCache"]["execPython"].pop("defaultMaxSteps"),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("status", "step_limit"),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("exitCode", 1),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("stdout", "wrong\n"),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("stderrOutput", "warn"),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("unsupportedSyscalls", [40]),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("steps", STEPS + 1),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("steps", 0),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("maxStepsSchemaMaximum", 10_000_000),
            lambda p: p["mcpAccess"]["execPython"].pop("maxStepsSchemaMaximum"),
            lambda p: p["tsAccess"]["execPython"].__setitem__("status", "step_limit"),
            lambda p: p["tsAccess"]["execPython"].__setitem__("exitCode", 1),
            lambda p: p["tsAccess"]["execPython"].__setitem__("stdout", "wrong\n"),
            lambda p: p["tsAccess"]["execPython"].__setitem__("stderrOutput", "warn"),
            lambda p: p["tsAccess"]["execPython"].__setitem__("unsupportedSyscalls", [39]),
            lambda p: p["tsAccess"]["execPython"].__setitem__("steps", 10_000_000),
            lambda p: p["tsAccess"]["execPython"].__setitem__("steps", -1),
            lambda p: p["tsAccess"]["execPython"].__setitem__("templateDefaultMaxSteps", 10_000_000),
            lambda p: p["tsAccess"]["execPython"].__setitem__("coreDefaultMaxSteps", 500_000_000),
            lambda p: p["tsAccess"]["execPython"].pop("templateDefaultMaxSteps"),
            lambda p: p["tsAccess"]["execPython"].__setitem__("command", "LocalSandboxStore.exec(\"ts-py\", \"/bin/echo\")"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"template mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_overlay_and_surface_parity_mismatches(self):
        mutations = (
            lambda p: p["cliCache"]["createBase"].__setitem__("sandbox", "wrong"),
            lambda p: p["cliCache"]["createBase"].__setitem__("seed", "not-a-number"),
            lambda p: p["cliCache"]["createBase"].__setitem__("snapshots", ["snap"]),
            lambda p: p["cliCache"]["createBase"].__setitem__("fsSha256", OVERLAY_HEX),
            lambda p: p["cliCache"]["createBase"].__setitem__("fsBytes", BLOB_BYTES + 1),
            lambda p: p["cliCache"]["createOverlay"].__setitem__("fsSha256", ROOTFS_HEX),
            lambda p: p["cliCache"]["createOverlay"].__setitem__("fsBytes", BLOB_BYTES),
            lambda p: p["cliCache"]["createOverlay"].__setitem__("fsBytes", 0),
            lambda p: p["mcpAccess"].__setitem__("toolCount", 16),
            lambda p: p["mcpAccess"].__setitem__("toolCount", 18),
            lambda p: p["mcpAccess"].__setitem__("command", "dinoe --store <store> other"),
            lambda p: p["mcpAccess"]["imageLs"].__setitem__("images", []),
            lambda p: p["mcpAccess"]["imageLs"].__setitem__("images", [image_info(), image_info()]),
            lambda p: p["mcpAccess"]["imageLs"]["images"][0].__setitem__("rootfsDigest", "sha256:" + "0" * 64),
            lambda p: p["mcpAccess"]["createBase"].__setitem__("sandbox", "wrong"),
            lambda p: p["mcpAccess"]["createBase"].__setitem__("fsSha256", OVERLAY_HEX),
            lambda p: p["mcpAccess"]["createBase"].__setitem__("fsBytes", BLOB_BYTES - 1),
            lambda p: p["mcpAccess"]["createOverlay"].__setitem__("fsSha256", ROOTFS_HEX),
            lambda p: p["mcpAccess"]["createOverlay"].__setitem__("fsBytes", OVERLAY_BYTES + 1),
            lambda p: p["tsAccess"]["cache"]["list"].__setitem__("images", []),
            lambda p: p["tsAccess"]["cache"]["list"]["images"][0].__setitem__("reference", "py:3.11"),
            lambda p: p["tsAccess"]["cache"]["info"].__setitem__("info", None),
            lambda p: p["tsAccess"]["cache"]["info"]["info"].__setitem__("manifestDigest", "sha256:" + "0" * 64),
            lambda p: p["tsAccess"]["cache"]["get"].__setitem__("info", {**image_info(), "rootfsDigest": "sha256:" + "0" * 64}),
            lambda p: p["tsAccess"]["cache"]["get"]["info"].__setitem__("architecture", "linux/amd64"),
            lambda p: p["tsAccess"]["cache"]["get"].__setitem__("bytes", BLOB_BYTES + 1),
            lambda p: p["tsAccess"]["cache"]["get"].__setitem__("bytes", 0),
            lambda p: p["tsAccess"]["cache"]["get"].__setitem__("sha256", "0" * 64),
            lambda p: p["tsAccess"]["createBase"].__setitem__("sandbox", "wrong"),
            lambda p: p["tsAccess"]["createBase"].__setitem__("fsSha256", OVERLAY_HEX),
            lambda p: p["tsAccess"]["createBase"].__setitem__("fsBytes", BLOB_BYTES + 1),
            lambda p: p["tsAccess"]["createOverlay"].__setitem__("fsSha256", ROOTFS_HEX),
            lambda p: p["tsAccess"]["createOverlay"].__setitem__("fsBytes", BLOB_BYTES),
            lambda p: p["tsAccess"]["createOverlay"].__setitem__("seed", "0x1"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"parity mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_invalid_rejections(self):
        def set_cli(field, value):
            def mutate(p):
                p["cliCache"]["rejections"]["missingImage"][field] = value
            return mutate

        def set_mcp(field, value):
            def mutate(p):
                p["mcpAccess"]["rejections"]["invalidImage"][field] = value
            return mutate

        def set_ts(field, value):
            def mutate(p):
                p["tsAccess"]["rejections"]["missingImage"][field] = value
            return mutate

        mutations = (
            set_cli("exitCode", 0),
            set_cli("stderr", "dinoe: error"),
            set_cli("status", "ok"),
            set_cli("errorKind", "invalid_input"),
            set_cli("message", "wrong"),
            set_cli("hint", "wrong"),
            set_cli("sandboxCreated", True),
            set_cli("command", "dinoe --store <store> create cli-missing --json"),
            lambda p: p["cliCache"]["rejections"].pop("invalidImage"),
            lambda p: p["cliCache"]["rejections"]["invalidImage"].__setitem__("errorKind", "not_found"),
            lambda p: p["cliCache"]["rejections"]["invalidImage"].__setitem__("message", RUST_INVALID_MESSAGE + "x"),
            lambda p: p["cliCache"]["rejections"]["invalidImage"].__setitem__("hint", "wrong"),
            lambda p: p["cliCache"]["rejections"].__setitem__("other", {}),
            set_mcp("tool", "sandbox_exec"),
            set_mcp("arguments", {"name": "mcp-invalid", "image": "m4b1-missing"}),
            set_mcp("isError", False),
            set_mcp("message", "wrong"),
            set_mcp("sandboxCreated", True),
            lambda p: p["mcpAccess"]["rejections"]["missingImage"].__setitem__("message", "wrong"),
            lambda p: p["mcpAccess"]["rejections"]["missingImage"].__setitem__("arguments", {"name": "mcp-missing"}),
            lambda p: p["mcpAccess"]["rejections"].pop("missingImage"),
            set_ts("operation", "LocalSandboxStore.create(\"ts-missing\")"),
            set_ts("message", "wrong"),
            set_ts("sandboxCreated", True),
            lambda p: p["tsAccess"]["rejections"]["invalidImage"].__setitem__("message", TS_MISSING_MESSAGE),
            lambda p: p["tsAccess"]["rejections"]["invalidImage"].__setitem__("operation", "LocalSandboxStore.create(\"ts-invalid\", { image: \"m4b1-missing\" })"),
            lambda p: p["tsAccess"]["rejections"].pop("invalidImage"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"rejection mutation {index}"):
                h.validate_payload(payload)

    def test_rejects_host_paths_and_failed_checks(self):
        mutations = (
            lambda p: p["metadata"]["host"].__setitem__("platform", "/Users/someone/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/home/someone/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/tmp/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/private/var/folders/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/var/folders/secret"),
            lambda p: p["metadata"]["host"].__setitem__("platform", "/var/tmp/secret"),
            lambda p: p["cliCache"]["pull"].__setitem__("command", "dinoe --store /tmp/secret pull py:3.11"),
            lambda p: p["cliCache"]["createBase"].__setitem__("command", "dinoe --store target/phase2/m4b1-raw-x/store create cli-py"),
            lambda p: p["mcpAccess"]["execPython"].__setitem__("command", "tools/call sandbox_exec m4b1-raw-secret"),
            lambda p: p["tsAccess"].__setitem__("command", "bun /Users/someone/bench/m4b1_ts_probe.ts"),
            lambda p: p["checks"].__setitem__("extra", True),
            lambda p: p["checks"].pop("abiSurface"),
            lambda p: p["checks"].__setitem__("noHostPaths", 1),
            lambda p: p.__setitem__("extra", {}),
            lambda p: p["cliCache"].__setitem__("extra", {}),
            lambda p: p["mcpAccess"].__setitem__("extra", {}),
            lambda p: p["tsAccess"].__setitem__("extra", {}),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"path/check mutation {index}"):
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
        for key in ("metadata", "cliCache", "mcpAccess", "tsAccess", "checks"):
            payload = sample_payload()
            del payload[key]
            with self.assertRaises(ValueError, msg=f"missing top-level {key}"):
                h.validate_payload(payload)

    def test_rejects_missing_fields_across_sections(self):
        mutations = (
            lambda p: p["metadata"]["wasm"].pop("embedded"),
            lambda p: p["cliCache"].pop("pull"),
            lambda p: p["cliCache"].pop("cache"),
            lambda p: p["cliCache"].pop("createBase"),
            lambda p: p["cliCache"].pop("createOverlay"),
            lambda p: p["cliCache"].pop("execPython"),
            lambda p: p["cliCache"].pop("rejections"),
            lambda p: p["mcpAccess"].pop("imageLs"),
            lambda p: p["mcpAccess"].pop("createBase"),
            lambda p: p["mcpAccess"].pop("createOverlay"),
            lambda p: p["mcpAccess"].pop("execPython"),
            lambda p: p["mcpAccess"].pop("rejections"),
            lambda p: p["mcpAccess"].pop("command"),
            lambda p: p["tsAccess"].pop("cache"),
            lambda p: p["tsAccess"].pop("createBase"),
            lambda p: p["tsAccess"].pop("createOverlay"),
            lambda p: p["tsAccess"].pop("execPython"),
            lambda p: p["tsAccess"].pop("rejections"),
            lambda p: p["tsAccess"]["cache"].pop("list"),
            lambda p: p["tsAccess"]["cache"].pop("info"),
            lambda p: p["tsAccess"]["cache"].pop("get"),
            lambda p: p["tsAccess"]["cache"]["get"].pop("sha256"),
            lambda p: p["cliCache"]["createOverlay"].pop("fsSha256"),
            lambda p: p["mcpAccess"]["createOverlay"].pop("fsBytes"),
            lambda p: p["tsAccess"]["execPython"].pop("coreDefaultMaxSteps"),
        )
        for index, mutate in enumerate(mutations):
            payload = copy.deepcopy(sample_payload())
            mutate(payload)
            with self.assertRaises(ValueError, msg=f"missing-field mutation {index}"):
                h.validate_payload(payload)


if __name__ == "__main__":
    unittest.main()
