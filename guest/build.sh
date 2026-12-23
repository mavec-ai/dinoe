#!/bin/sh
# Rebuild the checked-in AArch64 guest ELF fixtures from guest/programs/*.c.
# Requires zig (tested with 0.17.x). The produced binaries are committed so
# `cargo test` and the SDK tests do not need a C compiler or zig installed.
set -eu

cd "$(dirname "$0")"
CC="${ZIG:-zig}"
OUT="fixtures"
mkdir -p "$OUT"

COMMON_FLAGS="-target aarch64-linux-musl -nostdlib -static -O2 -g0 \
  -ffreestanding -fno-builtin -fno-stack-protector \
  -fno-vectorize -fno-slp-vectorize \
  -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -mgeneral-regs-only -mbranch-protection=none -mno-outline-atomics \
  -Wl,-e,_start -Wl,--build-id=none -Wl,-z,noexecstack"

for src in programs/*.c; do
  name="$(basename "$src" .c)"
  echo "building guest/$name"
  # shellcheck disable=SC2086
  "$CC" cc $COMMON_FLAGS "$src" -o "$OUT/$name.elf"
done

ls -l "$OUT"
