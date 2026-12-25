#!/usr/bin/env python3
"""Fail if any cargo-fuzz release sha2 build lacks the soft-backend override.

cargo-fuzz sets its own RUSTFLAGS (coverage/sanitizer), which override
.cargo/config.toml build.rustflags. fuzz/run.sh propagates `sha2_backend="soft"`
through RUSTFLAGS; this check inspects Cargo fingerprints after the build so a
future regression cannot silently compile sha2 0.11.0's aarch64 UB path into
fuzz binaries.
"""

from __future__ import annotations

import glob
import json
import sys


def main() -> int:
    paths = sorted(
        glob.glob("fuzz/target/*/release/.fingerprint/sha2-*/lib-sha2.json")
    )
    if not paths:
        print("no cargo-fuzz sha2 release fingerprints found", file=sys.stderr)
        return 1
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            flags = json.load(handle).get("rustflags", [])
        normalized = [str(flag).replace("'", '"') for flag in flags]
        if not any('sha2_backend="soft"' in flag for flag in normalized):
            print(
                f"sha2 release build without soft backend override: {path} flags={flags}",
                file=sys.stderr,
            )
            return 1
    print(
        f"fuzz sha2 soft-backend override verified in {len(paths)} fingerprint(s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
