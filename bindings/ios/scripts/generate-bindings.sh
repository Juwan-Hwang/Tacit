#!/usr/bin/env bash
# Regenerate the Swift bindings committed under bindings/ios with tacit-bindgen.
#
#   bindings/ios/scripts/generate-bindings.sh            # build tacit-ffi for the host, write the files
#   bindings/ios/scripts/generate-bindings.sh --check    # fail if the committed files are out of date
#   ... --library path/to/libtacit_ffi.{dylib,so}        # use an already built tacit-ffi cdylib
#
# Outputs:
#   Sources/Tacit/Tacit.swift   Swift API (module `Tacit`)
#   Headers/TacitFFI.h          C header of the FFI layer (module `TacitFFI`)
#   Headers/module.modulemap    Clang module map for TacitFFI
#
# The generated code does not depend on the platform the library was built
# for, so the files can be regenerated on Linux, macOS or Windows.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$here/../.." && pwd)"
check=0
library=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) check=1 ;;
    --library) library="$2"; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

cd "$root"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
if [ -z "$library" ]; then
  cargo build -p tacit-ffi --locked
  case "$(uname -s)" in
    Darwin) library="$target_dir/debug/libtacit_ffi.dylib" ;;
    MINGW*|MSYS*|CYGWIN*) library="$target_dir/debug/tacit_ffi.dll" ;;
    *) library="$target_dir/debug/libtacit_ffi.so" ;;
  esac
fi
[ -f "$library" ] || { echo "library not found: $library" >&2; exit 1; }

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
cargo run -q -p tacit-bindgen --locked -- generate \
  --library "$library" --language swift \
  --config crates/tacit-ffi/uniffi.toml --no-format --out-dir "$out"

mkdir -p "$out/staged/Sources/Tacit" "$out/staged/Headers"
cp "$out/Tacit.swift" "$out/staged/Sources/Tacit/Tacit.swift"
cp "$out/TacitFFI.h" "$out/staged/Headers/TacitFFI.h"
cp "$out/TacitFFI.modulemap" "$out/staged/Headers/module.modulemap"

files="Sources/Tacit/Tacit.swift Headers/TacitFFI.h Headers/module.modulemap"
if [ "$check" = 1 ]; then
  status=0
  for f in $files; do
    if ! diff -u "$here/$f" "$out/staged/$f"; then
      echo "::error file=bindings/ios/$f::out of date; run bindings/ios/scripts/generate-bindings.sh" >&2
      status=1
    fi
  done
  [ "$status" = 0 ] && echo "Swift bindings are up to date."
  exit "$status"
fi

for f in $files; do
  mkdir -p "$(dirname "$here/$f")"
  cp "$out/staged/$f" "$here/$f"
done
echo "Wrote $files under bindings/ios"
