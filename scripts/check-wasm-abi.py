#!/usr/bin/env python3
"""Verify the release Dinoe WASM ABI surface without third-party packages.

Checks the binary magic/version, 0 imports, and the exact expected export
allowlist (79 C functions + memory + __data_end + __heap_base = 82 exports).
Update EXPECTED_EXPORTS deliberately when the ABI is versioned.
"""

from __future__ import annotations

import sys
from pathlib import Path

EXPECTED_EXPORTS = {
    "dinoe_abi_version",
    "dinoe_alloc",
    "dinoe_free",
    "dinoe_fsimage_add_char_device",
    "dinoe_fsimage_add_char_device_with_mode",
    "dinoe_fsimage_add_default_devices",
    "dinoe_fsimage_add_dir",
    "dinoe_fsimage_add_dir_with_mode",
    "dinoe_fsimage_add_file",
    "dinoe_fsimage_add_file_with_mode",
    "dinoe_fsimage_add_symlink",
    "dinoe_fsimage_apply_oci_layer",
    "dinoe_fsimage_encoded_copy",
    "dinoe_fsimage_encoded_len",
    "dinoe_fsimage_file_copy",
    "dinoe_fsimage_file_len",
    "dinoe_fsimage_load",
    "dinoe_fsimage_new",
    "dinoe_fsimage_new_empty",
    "dinoe_fsimage_validate",
    "dinoe_sandbox_add_arg",
    "dinoe_sandbox_add_char_device",
    "dinoe_sandbox_add_char_device_with_mode",
    "dinoe_sandbox_add_dir",
    "dinoe_sandbox_add_dir_with_mode",
    "dinoe_sandbox_add_env",
    "dinoe_sandbox_add_file",
    "dinoe_sandbox_add_file_with_mode",
    "dinoe_sandbox_add_group",
    "dinoe_sandbox_add_net_allow",
    "dinoe_sandbox_add_net_allow_tcp_inbound",
    "dinoe_sandbox_add_net_allow_udp",
    "dinoe_sandbox_add_net_allow_udp_inbound",
    "dinoe_sandbox_add_symlink",
    "dinoe_sandbox_attach_tty",
    "dinoe_sandbox_build",
    "dinoe_sandbox_close",
    "dinoe_sandbox_error_copy",
    "dinoe_sandbox_error_len",
    "dinoe_sandbox_exit_code",
    "dinoe_sandbox_expire_next_deadline",
    "dinoe_sandbox_fault_address",
    "dinoe_sandbox_fault_kind",
    "dinoe_sandbox_fault_pc",
    "dinoe_sandbox_fault_signal",
    "dinoe_sandbox_filesystem_copy",
    "dinoe_sandbox_filesystem_len",
    "dinoe_sandbox_fork",
    "dinoe_sandbox_load_snapshot",
    "dinoe_sandbox_network_complete",
    "dinoe_sandbox_network_pending_copy",
    "dinoe_sandbox_network_pending_len",
    "dinoe_sandbox_new",
    "dinoe_sandbox_next_wait_timeout_ns",
    "dinoe_sandbox_run",
    "dinoe_sandbox_run_steps",
    "dinoe_sandbox_set_filesystem",
    "dinoe_sandbox_set_gid",
    "dinoe_sandbox_set_max_output_bytes",
    "dinoe_sandbox_set_max_steps",
    "dinoe_sandbox_set_program",
    "dinoe_sandbox_set_program_name",
    "dinoe_sandbox_set_seed",
    "dinoe_sandbox_set_stdin",
    "dinoe_sandbox_set_uid",
    "dinoe_sandbox_snapshot_copy",
    "dinoe_sandbox_snapshot_len",
    "dinoe_sandbox_stderr_copy",
    "dinoe_sandbox_stderr_len",
    "dinoe_sandbox_step_limit",
    "dinoe_sandbox_stdout_copy",
    "dinoe_sandbox_stdout_len",
    "dinoe_sandbox_steps",
    "dinoe_sandbox_tty_close_input",
    "dinoe_sandbox_tty_read",
    "dinoe_sandbox_tty_resize",
    "dinoe_sandbox_tty_write",
    "dinoe_sandbox_unsupported_at",
    "dinoe_sandbox_unsupported_count",
    "memory",
    "__data_end",
    "__heap_base",
}


def read_u32(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise ValueError("truncated LEB128")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, pos
        shift += 7
    raise ValueError("invalid LEB128")


def inspect(path: Path) -> dict[str, int]:
    data = path.read_bytes()
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("not a WebAssembly 1.0 binary")
    pos = 8
    imports = 0
    exports: list[tuple[str, int]] = []
    while pos < len(data):
        section_id = data[pos]
        pos += 1
        size, pos = read_u32(data, pos)
        end = pos + size
        if end > len(data):
            raise ValueError("section overruns file")
        if section_id == 2:  # import section
            imports, _ = read_u32(data, pos)
        elif section_id == 7:  # export section
            count, pos = read_u32(data, pos)
            for _ in range(count):
                name_len, pos = read_u32(data, pos)
                name = data[pos : pos + name_len].decode("utf-8")
                pos += name_len
                kind = data[pos]
                pos += 1
                _, pos = read_u32(data, pos)
                exports.append((name, kind))
        pos = end
    if imports != 0:
        raise ValueError(f"expected 0 imports, found {imports}")
    names = [name for name, _ in exports]
    if len(names) != len(set(names)):
        raise ValueError("duplicate export names")
    actual = set(names)
    missing = sorted(EXPECTED_EXPORTS - actual)
    unexpected = sorted(actual - EXPECTED_EXPORTS)
    if missing or unexpected:
        raise ValueError(f"export mismatch: missing={missing} unexpected={unexpected}")
    kinds = dict(exports)
    functions = [name for name, kind in exports if kind == 0]
    if len(functions) != 79 or len(exports) != 82:
        raise ValueError(
            f"expected 79 function exports + 3 non-function exports, got {len(functions)}/{len(exports)}"
        )
    if kinds.get("memory") != 2 or kinds.get("__data_end") != 3 or kinds.get("__heap_base") != 3:
        raise ValueError("unexpected non-function export kinds")
    # The exact export surface above is ABI v11 (79 functions + memory + 2 globals).
    return {
        "abi": 11,
        "imports": imports,
        "exports": len(exports),
        "functions": len(functions),
    }


def check(path: Path) -> None:
    info = inspect(path)
    print(
        f"WASM ABI surface ok: {info['imports']} imports, {info['exports']} exports "
        f"({info['functions']} functions + memory + 2 globals), ABI {info['abi']}"
    )


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} PATH_TO_WASM", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    try:
        check(path)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"WASM ABI check failed for {path}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
