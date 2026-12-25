#!/bin/sh
# RUSTFLAGS intentionally carries quoted rustc --cfg syntax below.
# shellcheck disable=SC2089,SC2090
# Run Dinoe's coverage-guided fuzz targets.
#
# Usage:
#   fuzz/run.sh smoke     # bounded run counts; used by CI pull requests
#   fuzz/run.sh campaign  # timed libFuzzer campaign; used nightly/manual
#
# Environment overrides:
#   FUZZ_TARGETS="elf cpu ..."  subset of targets to run
#   FUZZ_RUNS=32                smoke runs per target
#   FUZZ_TIME_PER_TARGET=60     seconds per target in campaign mode
#   FUZZ_TOOLCHAIN=nightly      rustup toolchain (CI pins nightly-2026-07-02)
set -eu

cd "$(dirname "$0")/.."

toolchain=${FUZZ_TOOLCHAIN:-nightly}
export RUSTUP_TOOLCHAIN="$toolchain"

# cargo-fuzz sets its own RUSTFLAGS (sanitizer/coverage), which take precedence
# over .cargo/config.toml build.rustflags. Propagate the sha2 soft-backend cfg
# so fuzz binaries do not compile sha2 0.11.0's UB-prone aarch64 hardware path.
# The embedded quotes are intentional (rustc --cfg value syntax).
# shellcheck disable=SC2089,SC2090
case " ${RUSTFLAGS:-} " in
  *'sha2_backend="soft"'*) ;;
  *sha2_backend*)
    echo "RUSTFLAGS must not select a conflicting sha2_backend (expected soft)" >&2
    exit 2
    ;;
  *) RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg sha2_backend=\"soft\"" ;;
esac
export RUSTFLAGS

host_triple=${FUZZ_TARGET_TRIPLE:-$(rustc -vV | sed -n 's/^host: //p')}
if [ -z "$host_triple" ]; then
  echo "could not determine host target triple" >&2
  exit 1
fi

mode=${1:-smoke}
case "$mode" in
  smoke|campaign) ;;
  *)
    echo "usage: $0 [smoke|campaign]" >&2
    exit 2
    ;;
esac

if ! command -v cargo-fuzz >/dev/null 2>&1; then
  echo "cargo-fuzz is required: cargo install cargo-fuzz --version 0.13.2 --locked" >&2
  exit 1
fi

targets=${FUZZ_TARGETS:-"elf cpu network snapshot fsimage oci_layer mcp sandbox"}

case_num() {
  value=$1
  name=$2
  case "$value" in
    ''|*[!0-9]*)
      echo "$name must be a positive integer (got: $value)" >&2
      exit 2
      ;;
  esac
  if [ "$value" -lt 1 ]; then
    echo "$name must be at least 1 (got: $value)" >&2
    exit 2
  fi
}

if [ "$mode" = "smoke" ]; then
  runs=${FUZZ_RUNS:-32}
  case_num "$runs" FUZZ_RUNS
else
  secs=${FUZZ_TIME_PER_TARGET:-60}
  case_num "$secs" FUZZ_TIME_PER_TARGET
  if [ "$secs" -gt 240 ]; then
    echo "FUZZ_TIME_PER_TARGET must be <= 240 seconds (got: $secs)" >&2
    exit 2
  fi
fi

cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null

max_len_for() {
  case "$1" in
    elf) echo 131072 ;;
    cpu) echo 512 ;;
    network) echo 8192 ;;
    snapshot) echo 1200000 ;;
    fsimage) echo 65536 ;;
    oci_layer) echo 65536 ;;
    mcp) echo 16384 ;;
    sandbox) echo 131072 ;;
    *) echo 4096 ;;
  esac
}

for target in $targets; do
  if [ ! -d "fuzz/seeds/$target" ]; then
    echo "missing committed seed directory: fuzz/seeds/$target" >&2
    exit 1
  fi
  mkdir -p "fuzz/corpus/$target"
  max_len=$(max_len_for "$target")
  echo "=== fuzz target: $target ($mode, max_len=$max_len) ==="
  if [ "$mode" = "smoke" ]; then
    cargo fuzz run --target "$host_triple" "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- \
      -runs="$runs" -max_len="$max_len" -timeout=10 -print_final_stats=1
  else
    cargo fuzz run --target "$host_triple" "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- \
      -max_total_time="$secs" -max_len="$max_len" -timeout=10 -print_final_stats=1
  fi
done
