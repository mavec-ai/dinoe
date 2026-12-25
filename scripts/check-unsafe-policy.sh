#!/bin/sh
# Enforce the Phase 0.5 unsafe-code boundary:
# - every crate library/binary root except dinoe-wasm must forbid unsafe_code;
# - only dinoe-wasm may contain unsafe; it must deny unsafe_op_in_unsafe_fn;
# - no actual unsafe syntax appears in non-wasm crate sources.
set -eu
cd "$(dirname "$0")/.."

status=0

for crate in crates/*; do
  [ -d "$crate/src" ] || continue
  name=$(basename "$crate")
  if [ "$name" = "dinoe-wasm" ]; then
    if ! grep -q '^#!\[deny(unsafe_op_in_unsafe_fn)\]$' "$crate/src/lib.rs"; then
      echo "missing #![deny(unsafe_op_in_unsafe_fn)] in $crate/src/lib.rs" >&2
      status=1
    fi
    if grep -RIn --include='*.rs' 'allow(unsafe_op_in_unsafe_fn)' "$crate"; then
      echo "allow(unsafe_op_in_unsafe_fn) found in $crate" >&2
      status=1
    fi
    continue
  fi
  found_root=0
  for root in "$crate/src/lib.rs" "$crate/src/main.rs"; do
    [ -f "$root" ] || continue
    found_root=1
    if ! grep -q '^#!\[forbid(unsafe_code)\]$' "$root"; then
      echo "missing #![forbid(unsafe_code)] in $root" >&2
      status=1
    fi
  done
  if [ "$found_root" -eq 0 ]; then
    echo "crate $crate has no src/lib.rs or src/main.rs" >&2
    status=1
  fi
done

# Match unsafe syntax (blocks/functions/impls/traits/extern/modules) outside
# dinoe-wasm. Comments like "no unsafe code" and the forbid attribute are okay;
# explicitly reject relaxations of the forbid attribute too.
if grep -RInE --include='*.rs' '(^|[^[:alnum:]_])unsafe[[:space:]]*(\{|\(|fn\b|impl\b|trait\b|extern\b|mod\b)' crates --exclude-dir=dinoe-wasm --exclude-dir=target; then
  echo "unsafe syntax found outside crates/dinoe-wasm" >&2
  status=1
fi
if grep -RIn --include='*.rs' 'allow(unsafe_code)' crates --exclude-dir=dinoe-wasm --exclude-dir=target; then
  echo "allow(unsafe_code) found outside crates/dinoe-wasm" >&2
  status=1
fi

if [ "$status" -ne 0 ]; then
  exit 1
fi
echo "unsafe policy ok: only dinoe-wasm permits unsafe (deny(unsafe_op_in_unsafe_fn)); all other crate roots forbid unsafe_code"
