#!/bin/sh
# Build Phase 0 freestanding AArch64 benchmark ELF fixtures.
# Requires zig 0.17.x; outputs are committed under bench/fixtures so tests and
# benchmark runs do not require zig.
set -eu
cd "$(dirname "$0")"
CC="${ZIG:-zig}"
OUT="fixtures"
mkdir -p "$OUT"
FLAGS="-target aarch64-linux-musl -nostdlib -static -O2 -g0 \
  -ffreestanding -fno-builtin -fno-stack-protector \
  -fno-vectorize -fno-slp-vectorize \
  -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -mgeneral-regs-only -mbranch-protection=none -mno-outline-atomics \
  -Wl,-e,_start -Wl,--build-id=none -Wl,-z,noexecstack"
for src in guest/bench_*.c; do
  name="$(basename "$src" .c)"
  # shellcheck disable=SC2086
  "$CC" cc $FLAGS "$src" -o "$OUT/$name.elf"
done
ls -l "$OUT"
