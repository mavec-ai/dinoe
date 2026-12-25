#!/usr/bin/env python3
"""Aggregate Phase 0 raw benchmark JSON into summary.json and summary.md.

Reads bench/results/raw/*.json and writes:
- bench/results/summary.json (machine-readable tables)
- bench/results/summary.md   (human-readable tables + derived normalized metrics)

All derived "adjusted" native-class throughput numbers subtract the engine's
no-argument canonical noop median from its large-workload median to approximate
fixed startup/exec overhead; raw medians are always preserved alongside.
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "bench" / "results" / "raw"
OUT_JSON = ROOT / "bench" / "results" / "summary.json"
OUT_MD = ROOT / "bench" / "results" / "summary.md"

WORKLOADS = ["bench_noop", "bench_cpu", "bench_mem", "bench_sys", "bench_fork", "bench_fs"]
EXPECTED = {
    "bench_noop": "",
    "bench_cpu": "cpu=92415110974384921",
    "bench_mem": "mem=2061808586278699117",
    "bench_sys": "sys=60000",
    "bench_fork": "fork=200",
    "bench_fs": "fs=10883012126414655488",
}
LARGE_EXPECTED = {
    "bench_cpu": "cpu=189596222737628525",
    "bench_mem": "mem=5073457634440642758",
    "bench_sys": "sys=1500000",
    "bench_fork": "fork=2000",
}
LARGE_UNITS = {
    # workload: (iterations or units, unit label, unit count)
    "bench_cpu": (50_000_000, "iterations", "guest loop iterations"),
    "bench_mem": (100, "passes", "1 MiB streaming RMW passes"),
    "bench_sys": (1_500_000, "syscalls", "getpid/getppid/getuid calls"),
    "bench_fork": (2000, "forks", "fork+exit+wait sequences"),
}
CANONICAL_UNITS = {
    "bench_cpu": (1_000_000, "iterations"),
    "bench_mem": (2, "passes"),
    "bench_sys": (60_000, "syscalls"),
    "bench_fork": (200, "forks"),
    "bench_fs": (20, "rounds"),
}
AGENT_CASES = ["rootfs_true", "shell_math", "archive_manifest", "log_analyze"]
AGENT_LABELS = {
    "dinoe_cli": "Dinoe release CLI (--rootfs)",
    "linux": "Linux arm64 chroot (Docker)",
    "gvisor": "gVisor runsc do + chroot",
    "nixvm": "nixvm run (full rootfs)",
    "unkernel": "unkernel Node SDK (warm vm.exec)",
    "microsandbox": "microsandbox warm msb exec",
}


def load_raw() -> dict:
    raw = {}
    for name in ["dinoe", "linux", "gvisor", "nixvm", "unkernel", "microsandbox"]:
        path = RAW / f"{name}.json"
        if not path.exists():
            raise SystemExit(f"missing raw benchmark file: {path}")
        raw[name] = json.loads(path.read_text())
    return raw


def load_agent() -> dict | None:
    path = RAW / "agent_workloads.json"
    if not path.exists():
        return None
    return json.loads(path.read_text())


def agent_summary(agent: dict | None, checks: dict | None = None) -> dict | None:
    if agent is None:
        return None
    medians = {}
    p95 = {}
    steps = {}
    for engine, data in agent["engines"].items():
        medians[engine] = {case: data["cases"][case]["median_ms"] for case in AGENT_CASES}
        p95[engine] = {case: data["cases"][case]["p95_ms"] for case in AGENT_CASES}
        if engine == "dinoe_cli":
            steps = {case: data["cases"][case].get("steps") for case in AGENT_CASES}
    return {
        "median_ms": medians,
        "p95_ms": p95,
        "dinoe_steps": steps,
        "metadata": agent["metadata"],
        "engine_metadata": {engine: data["metadata"] for engine, data in agent["engines"].items()},
        "output_checks": checks if checks is not None else agent["output_checks"],
    }


def validate_stats_row(row: dict, label: str) -> list[str]:
    """Recompute stored summary statistics from raw_ms (rounded to 4 decimals)."""
    issues: list[str] = []
    raw = row.get("raw_ms")
    if not isinstance(raw, list) or not raw:
        return [f"{label}: missing raw_ms"]
    n = len(raw)
    if row.get("n") != n:
        issues.append(f"{label}: n={row.get('n')} != len(raw_ms)={n}")
    values = sorted(float(value) for value in raw)
    p95_index = min(n - 1, max(0, (95 * n + 99) // 100 - 1))
    expected = {
        "median_ms": statistics.median(values),
        "mean_ms": statistics.fmean(values),
        "p95_ms": values[p95_index],
        "min_ms": values[0],
        "max_ms": values[-1],
    }
    for key, expected_value in expected.items():
        actual = row.get(key)
        if not isinstance(actual, (int, float)) or abs(float(actual) - expected_value) > 0.001:
            issues.append(f"{label}: {key}={actual!r} != recomputed {expected_value:.4f}")
    return issues


def validate_canonical_stats(raw: dict) -> list[str]:
    issues: list[str] = []
    dinoe = raw["dinoe"]
    for section in ("native_in_process", "native_cli_end_to_end", "wasm_bun_in_process"):
        for workload, row in dinoe[section].items():
            if workload in WORKLOADS:
                issues.extend(validate_stats_row(row, f"dinoe.{section}.{workload}"))
    snapshot = dinoe["snapshot_restore_fork"]
    for key in ("snapshot_ms", "restore_ms", "fork_ms", "resume_ms", "partial_ms"):
        if key in snapshot and isinstance(snapshot[key], dict):
            issues.extend(validate_stats_row(snapshot[key], f"dinoe.snapshot.{key}"))
    wasm = dinoe["wasm_bun_in_process"]
    for key in ("compile_ms", "instantiate_ms"):
        issues.extend(validate_stats_row(wasm["module"][key], f"dinoe.wasm.module.{key}"))
    issues.extend(validate_stats_row(wasm["cold_process_noop"], "dinoe.wasm.cold_process_noop"))
    for engine in ("linux", "gvisor", "nixvm", "unkernel", "microsandbox"):
        data = raw[engine]
        for section in ("canonical", "large"):
            for workload, row in data.get(section, {}).items():
                issues.extend(validate_stats_row(row, f"{engine}.{section}.{workload}"))
        if engine == "microsandbox":
            for key in ("cold_run_noop", "fork_sandbox_ms"):
                if key in data:
                    issues.extend(validate_stats_row(data[key], f"{engine}.{key}"))
    return issues


def validate_agent_outputs(agent: dict) -> dict:
    expected = agent.get("metadata", {}).get("expected", {})
    details: list[str] = []
    outputs_ok = True
    stats_ok = True
    for engine, data in agent.get("engines", {}).items():
        for case in AGENT_CASES:
            row = data.get("cases", {}).get(case)
            if not isinstance(row, dict):
                outputs_ok = False
                stats_ok = False
                details.append(f"agent.{engine}.{case}: missing case row")
                continue
            actual = row.get("stdout", "").strip()
            wanted = expected.get(case, "").strip()
            if actual != wanted:
                outputs_ok = False
                details.append(f"agent.{engine}.{case}: stdout mismatch: {actual!r} != {wanted!r}")
            issues = validate_stats_row(row, f"agent.{engine}.{case}")
            if issues:
                stats_ok = False
                details.extend(issues)
    stored = agent.get("output_checks", {})
    if bool(stored.get("all_match")) != outputs_ok:
        details.append(
            f"agent stored output_checks.all_match={stored.get('all_match')} != recomputed {outputs_ok}"
        )
        outputs_ok = False
    return {"all_match": outputs_ok, "stats_valid": stats_ok, "details": details}


def extract_median(section: dict, workload: str) -> float:
    return float(section[workload]["median_ms"])


def check_outputs(raw: dict) -> dict:
    checks = {"canonical": True, "large": True, "details": []}
    for engine, data in raw.items():
        if engine == "dinoe":
            native = data["native_in_process"]
            sections = [native, data["native_cli_end_to_end"], data["wasm_bun_in_process"]]
            for section in sections:
                for workload in WORKLOADS:
                    actual = section[workload].get("stdout", "")
                    if actual != EXPECTED[workload]:
                        checks["canonical"] = False
                        checks["details"].append(f"{engine} {workload}: {actual!r}")
        else:
            for workload in WORKLOADS:
                actual = data["canonical"][workload].get("stdout", "")
                if actual != EXPECTED[workload]:
                    checks["canonical"] = False
                    checks["details"].append(f"{engine} {workload}: {actual!r}")
            for workload, expected in LARGE_EXPECTED.items():
                if workload in data.get("large", {}):
                    actual = data["large"][workload].get("stdout", "")
                    if actual != expected:
                        checks["large"] = False
                        checks["details"].append(f"{engine} large {workload}: {actual!r}")
    return checks


def canonical_table(raw: dict) -> dict:
    table = {}
    dinoe = raw["dinoe"]
    table["dinoe_native_in_process"] = {
        w: dinoe["native_in_process"][w]["median_ms"] for w in WORKLOADS
    }
    table["dinoe_cli"] = {
        w: dinoe["native_cli_end_to_end"][w]["median_ms"] for w in WORKLOADS
    }
    table["dinoe_wasm_bun"] = {
        w: dinoe["wasm_bun_in_process"][w]["median_ms"] for w in WORKLOADS
    }
    for engine in ["linux", "gvisor", "nixvm", "unkernel", "microsandbox"]:
        table[engine] = {
            w: raw[engine]["canonical"][w]["median_ms"] for w in WORKLOADS
        }
    return table


def canonical_p95_table(raw: dict) -> dict:
    table = canonical_table(raw)
    result = {}
    for key in table:
        if key == "dinoe_native_in_process":
            result[key] = {
                w: raw["dinoe"]["native_in_process"][w]["p95_ms"] for w in WORKLOADS
            }
        elif key == "dinoe_cli":
            result[key] = {
                w: raw["dinoe"]["native_cli_end_to_end"][w]["p95_ms"] for w in WORKLOADS
            }
        elif key == "dinoe_wasm_bun":
            result[key] = {
                w: raw["dinoe"]["wasm_bun_in_process"][w]["p95_ms"] for w in WORKLOADS
            }
        else:
            result[key] = {
                w: raw[key]["canonical"][w]["p95_ms"] for w in WORKLOADS
            }
    return result


def native_normalized(raw: dict) -> dict:
    out = {}
    for engine in ["linux", "gvisor", "unkernel", "microsandbox"]:
        data = raw[engine]
        noop = extract_median(data["canonical"], "bench_noop")
        entry = {}
        for workload, (units, unit_label, description) in LARGE_UNITS.items():
            raw_ms = extract_median(data["large"], workload)
            adjusted_ms = max(0.0, raw_ms - noop)
            entry[workload] = {
                "raw_ms": raw_ms,
                "noop_ms": noop,
                "adjusted_ms": adjusted_ms,
                "description": description,
                "ns_per_unit_raw": raw_ms * 1_000_000 / units,
                "ns_per_unit_adjusted": adjusted_ms * 1_000_000 / units,
                "units_per_second_adjusted": units / (adjusted_ms / 1000) if adjusted_ms > 0 else None,
            }
        out[engine] = entry
    return out


def dinoe_normalized(raw: dict) -> dict:
    native = raw["dinoe"]["native_in_process"]
    wasm = raw["dinoe"]["wasm_bun_in_process"]
    out = {}
    for label, section in [("native", native), ("wasm_bun", wasm)]:
        entry = {}
        for workload, (units, unit_label) in CANONICAL_UNITS.items():
            median = section[workload]["median_ms"]
            entry[workload] = {
                "median_ms": median,
                "units": units,
                "unit_label": unit_label,
                "ns_per_unit": median * 1_000_000 / units,
                "units_per_second": units / (median / 1000),
                "steps": section[workload].get("steps"),
            }
            if section[workload].get("steps"):
                entry[workload]["guest_steps_per_second"] = section[workload]["steps"] / (median / 1000)
        out[label] = entry
    nal = raw["dinoe"]["snapshot_restore_fork"]
    out["snapshot"] = {
        "snapshot_bytes": nal["snapshot_bytes"],
        "snapshot_ms": nal["snapshot_ms"]["median_ms"],
        "restore_ms": nal["restore_ms"]["median_ms"],
        "fork_ms": nal["fork_ms"]["median_ms"],
        "resume_ms": nal["resume_ms"]["median_ms"],
        "partial_steps": nal["partial_steps"],
    }
    return out


def startup_table(raw: dict) -> dict:
    dinoe = raw["dinoe"]
    wasm = dinoe["wasm_bun_in_process"]
    out = {
        "dinoe_native_in_process_noop_ms": dinoe["native_in_process"]["bench_noop"]["median_ms"],
        "dinoe_cli_noop_ms": dinoe["native_cli_end_to_end"]["bench_noop"]["median_ms"],
        "dinoe_wasm_in_process_noop_ms": wasm["bench_noop"]["median_ms"],
        "dinoe_wasm_cold_bun_process_noop_ms": wasm["cold_process_noop"]["median_ms"],
        "dinoe_wasm_module_compile_ms": wasm["module"]["compile_ms"]["median_ms"],
        "dinoe_wasm_module_instantiate_ms": wasm["module"]["instantiate_ms"]["median_ms"],
        "linux_noop_process_ms": raw["linux"]["canonical"]["bench_noop"]["median_ms"],
        "gvisor_runsc_do_noop_ms": raw["gvisor"]["canonical"]["bench_noop"]["median_ms"],
        "nixvm_run_elf_noop_ms": raw["nixvm"]["canonical"]["bench_noop"]["median_ms"],
        "unkernel_boot_to_create_ms": raw["unkernel"]["boot_to_create_ms"],
        "unkernel_boot_to_first_exec_ms": raw["unkernel"]["boot_to_first_exec_ms"],
        "microsandbox_create_sandbox_ms": raw["microsandbox"]["create_sandbox_ms"],
        "microsandbox_cold_run_noop_ms": raw["microsandbox"]["cold_run_noop"]["median_ms"],
        "microsandbox_warm_exec_noop_ms": raw["microsandbox"]["canonical"]["bench_noop"]["median_ms"],
    }
    return out


def modules_and_rss(raw: dict) -> dict:
    dinoe = raw["dinoe"]
    module = dinoe["wasm_bun_in_process"]["module"]
    rss = {
        key: value.get("max_rss_bytes")
        for key, value in dinoe["rss"].items()
    }
    return {
        "wasm_size_bytes": module["size_bytes"],
        "wasm_imports": module["imports"],
        "wasm_exports": module["exports"],
        "wasm_compile_ms": module["compile_ms"]["median_ms"],
        "wasm_instantiate_ms": module["instantiate_ms"]["median_ms"],
        "rss_max_bytes": rss,
        "snapshot": dinoe_normalized(raw)["snapshot"],
    }


def fmt(value: float, digits: int = 3) -> str:
    return f"{value:,.{digits}f}"


def markdown(summary: dict) -> str:
    canon = summary["canonical_median_ms"]
    p95 = summary["canonical_p95_ms"]
    lines = []
    lines.append("# Dinoe benchmark summary (Phase 1)\n")
    lines.append("Generated by `bench/aggregate.py` from `bench/results/raw/*.json`.\n")
    lines.append("## Method\n")
    lines.append("- Host: macOS arm64; release builds. Dinoe native/CLI/Bun ran directly on the host.")
    lines.append("- Linux/gVisor/nixvm/unkernel ran inside arm64 Linux Docker containers (kernel `6.8.0-117-generic`). gVisor = `runsc` release-20261224.0 with `-ignore-cgroups do --quiet`; nixvm = v0.0.18 `run-elf` (rsemu backend); unkernel = npm `0.3.0-261211-8c60aa6` on Node 24 in Docker; microsandbox = v0.8.7 HVF microVM directly on macOS.")
    lines.append("- Each canonical workload runs the exact same committed AArch64 ELF with no arguments; all engines produced identical stdout checksums.")
    lines.append("- Canonical medians include each engine's normal invocation overhead (fresh sandbox/exec for gVisor/microsandbox/nixvm/Linux; warm in-process for Dinoe native/WASM). Large native-class workloads use larger guest arguments and adjusted values subtract the engine's noop median; they are labeled approximations.\n")
    lines.append("## Canonical workload medians (ms, lower is better)\n")
    header = "| Engine | " + " | ".join(WORKLOADS) + " |"
    lines.append(header)
    lines.append("|---|" + "---|" * len(WORKLOADS))
    labels = {
        "dinoe_native_in_process": "Dinoe native in-process",
        "dinoe_cli": "Dinoe release CLI e2e",
        "dinoe_wasm_bun": "Dinoe WASM/Bun in-process",
        "linux": "Linux arm64 (Docker) process",
        "gvisor": "gVisor runsc do",
        "nixvm": "nixvm run-elf rsemu",
        "unkernel": "unkernel Node SDK",
        "microsandbox": "microsandbox warm msb exec",
    }
    for key in labels:
        row = [fmt(canon[key][w], 3) for w in WORKLOADS]
        lines.append(f"| {labels[key]} | " + " | ".join(row) + " |")
    lines.append("")
    lines.append("### p95 (ms)\n")
    lines.append(header)
    lines.append("|---|" + "---|" * len(WORKLOADS))
    for key in labels:
        row = [fmt(p95[key][w], 3) for w in WORKLOADS]
        lines.append(f"| {labels[key]} | " + " | ".join(row) + " |")
    lines.append("")
    lines.append("## Startup / cold path (ms)\n")
    lines.append("| Path | Median ms |")
    lines.append("|---|---|")
    for key, value in summary["startup"].items():
        lines.append(f"| {key} | {fmt(value, 3)} |")
    lines.append("")
    lines.append("## Native-class large-workload normalized throughput (overhead-adjusted approximation)\n")
    lines.append("| Engine | Workload | raw ms | noop ms | adjusted ms | ns/unit (adj) | units/s (adj) |")
    lines.append("|---|---|---:|---:|---:|---:|---:|")
    for engine, workloads in summary["native_normalized"].items():
        for workload, row in workloads.items():
            lines.append(
                f"| {engine} | {workload} | {fmt(row['raw_ms'], 3)} | {fmt(row['noop_ms'], 3)} | "
                f"{fmt(row['adjusted_ms'], 3)} | {fmt(row['ns_per_unit_adjusted'], 2)} | "
                f"{fmt(row['units_per_second_adjusted'], 0)} |"
            )
    lines.append("")
    lines.append("## Dinoe in-process normalized guest throughput\n")
    lines.append("| Runtime | Workload | median ms | ns/unit | units/s | guest steps/s |")
    lines.append("|---|---|---:|---:|---:|---:|")
    for runtime in ["native", "wasm_bun"]:
        for workload, row in summary["dinoe_normalized"][runtime].items():
            steps = row.get("guest_steps_per_second")
            steps_text = fmt(steps, 0) if steps is not None else ""
            lines.append(
                f"| {runtime} | {workload} | {fmt(row['median_ms'], 3)} | {fmt(row['ns_per_unit'], 2)} | "
                f"{fmt(row['units_per_second'], 0)} | {steps_text} |"
            )
    lines.append("")
    lines.append("## Snapshot / restore / fork (Dinoe native in-process)\n")
    snap = summary["modules_and_rss"]["snapshot"]
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    for key, value in snap.items():
        lines.append(f"| {key} | {value} |")
    lines.append("")
    lines.append("## WASM module, RSS\n")
    mod = summary["modules_and_rss"]
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    for key in ["wasm_size_bytes", "wasm_imports", "wasm_exports", "wasm_compile_ms", "wasm_instantiate_ms"]:
        lines.append(f"| {key} | {mod[key]} |")
    for key, value in mod["rss_max_bytes"].items():
        lines.append(f"| rss:{key} | {value} |")
    lines.append("")
    agent = summary.get("agent_workloads")
    if agent is not None:
        lines.append("## Representative agent workloads (BusyBox shell, ms, lower is better)\n")
        lines.append("| Engine | " + " | ".join(AGENT_CASES) + " |")
        lines.append("|---|" + "---:|" * len(AGENT_CASES))
        for engine in AGENT_LABELS:
            if engine not in agent["median_ms"]:
                continue
            row = [fmt(agent["median_ms"][engine][case], 3) for case in AGENT_CASES]
            lines.append(f"| {AGENT_LABELS[engine]} | " + " | ".join(row) + " |")
        lines.append("")
        lines.append("### p95 (ms)\n")
        lines.append("| Engine | " + " | ".join(AGENT_CASES) + " |")
        lines.append("|---|" + "---:|" * len(AGENT_CASES))
        for engine in AGENT_LABELS:
            if engine not in agent["p95_ms"]:
                continue
            row = [fmt(agent["p95_ms"][engine][case], 3) for case in AGENT_CASES]
            lines.append(f"| {AGENT_LABELS[engine]} | " + " | ".join(row) + " |")
        lines.append("")
        lines.append("Dinoe guest steps (CLI `--json` probe): " + ", ".join(
            f"{case}={agent['dinoe_steps'].get(case)}" for case in AGENT_CASES
        ))
        lines.append("")
        lines.append(
            "- Workloads: committed `bench/agent/scripts/*.sh` plus a deterministic 32-file "
            "`input.tar.gz` and 1000-line `input.log`; Dinoe, Linux, gVisor and nixvm execute the "
            "pinned Alpine 3.22.8 rootfs, while unkernel and microsandbox use their base "
            "BusyBox/Alpine guest images (guest versions in metadata). Every engine's stdout "
            "matched expected output after stripping trailing whitespace."
        )
        lines.append(
            "- Fresh CLI/process per measured iteration for Dinoe CLI, Linux chroot, gVisor "
            "`runsc do` + chroot, nixvm `run --root`, and microsandbox warm `msb exec`; unkernel "
            "times warm `vm.exec` calls inside one booted VM (boot time is reported separately in "
            "`agent_workloads.json`). Dinoe, Linux, gVisor and nixvm ran the pinned Alpine 3.22.8 "
            "rootfs directly/chrooted; unkernel ran its base busybox image and microsandbox its "
            "cached Alpine image (guest versions recorded in `agent_workloads.json` metadata). "
            "All engines matched expected stdout after stripping trailing whitespace."
        )
        lines.append("")
    lines.append("## Output consistency\n")
    lines.append(f"- Canonical stdout checksums match across all engines: **{summary['output_checks']['canonical']}**")
    lines.append(f"- Large workload stdout checksums match: **{summary['output_checks']['large']}**")
    if "agent" in summary["output_checks"]:
        lines.append(
            f"- Agent workload stdout matches expected output (trimmed): **{summary['output_checks']['agent']}**"
        )
    if "stats_valid" in summary["output_checks"]:
        lines.append(
            f"- Stored median/p95/mean/raw-sample statistics recomputed consistently: "
            f"**{summary['output_checks']['stats_valid']}**"
        )
    if summary["output_checks"]["details"]:
        lines.append("- Issues: " + "; ".join(summary["output_checks"]["details"]))
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    raw = load_raw()
    agent = load_agent()
    checks = check_outputs(raw)
    stats_issues = validate_canonical_stats(raw)
    checks["stats_valid"] = not stats_issues
    checks["details"].extend(stats_issues)
    agent_checks = validate_agent_outputs(agent) if agent is not None else None
    if agent_checks is not None:
        checks["agent"] = agent_checks["all_match"]
        checks["stats_valid"] = checks["stats_valid"] and agent_checks["stats_valid"]
        for detail in agent_checks.get("details", []):
            checks["details"].append(detail)
    summary = {
        "output_checks": checks,
        "agent_workloads": agent_summary(agent, agent_checks),
        "canonical_median_ms": canonical_table(raw),
        "canonical_p95_ms": canonical_p95_table(raw),
        "startup": startup_table(raw),
        "native_normalized": native_normalized(raw),
        "dinoe_normalized": dinoe_normalized(raw),
        "modules_and_rss": modules_and_rss(raw),
        "metadata": {
            "dinoe": raw["dinoe"]["metadata"],
            "engines": {
                k: raw[k].get("metadata", {}) for k in ["linux", "gvisor", "nixvm", "unkernel", "microsandbox"]
            },
        },
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n")
    OUT_MD.write_text(markdown(summary))
    print(f"wrote {OUT_JSON} and {OUT_MD}")
    if (
        not summary["output_checks"]["canonical"]
        or not summary["output_checks"]["large"]
        or summary["output_checks"].get("agent") is False
        or not summary["output_checks"].get("stats_valid", True)
    ):
        print("ERROR: output checksum mismatch")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
