#!/usr/bin/env bash
# Build tacit-ffi as static libraries for Apple platforms and package them,
# with the committed C header and module map, into TacitFFI.xcframework.
# Requires macOS with Xcode and rustup.
#
#   bindings/ios/scripts/build-xcframework.sh
#
# Environment:
#   TACIT_PLATFORMS  space-separated subset of: ios ios-sim macos
#                    (default: "ios ios-sim macos")
#   TACIT_FEATURES   cargo features of tacit-ffi (default: "ble-corebluetooth";
#                    set to "" for none). The default `keyring` feature is
#                    always on. Add "sqlcipher" for an encrypted database.
#   TACIT_PROFILE    cargo profile (default: release)
#   IPHONEOS_DEPLOYMENT_TARGET  (default 13.0)
#   MACOSX_DEPLOYMENT_TARGET    (default 11.0)
#
# Slices:
#   ios      aarch64-apple-ios
#   ios-sim  aarch64-apple-ios-sim + x86_64-apple-ios (lipo)
#   macos    aarch64-apple-darwin + x86_64-apple-darwin (lipo); used by `swift test`
#
# Output: bindings/ios/TacitFFI.xcframework (not committed).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$here/../.." && pwd)"
platforms="${TACIT_PLATFORMS:-ios ios-sim macos}"
features="${TACIT_FEATURES-ble-corebluetooth}"
profile="${TACIT_PROFILE:-release}"
# rustc and the cc crate must agree on the deployment target, otherwise C
# objects (ring, zstd, sqlite) are built for the SDK's latest OS and fail to link.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-13.0}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"

[ "$(uname -s)" = Darwin ] || { echo "build-xcframework.sh needs macOS with Xcode" >&2; exit 1; }

cd "$root"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
profile_dir="$profile"
[ "$profile" = dev ] && profile_dir=debug

targets_for() {
  case "$1" in
    ios) echo "aarch64-apple-ios" ;;
    ios-sim) echo "aarch64-apple-ios-sim x86_64-apple-ios" ;;
    macos) echo "aarch64-apple-darwin x86_64-apple-darwin" ;;
    *) echo "unknown platform: $1" >&2; exit 2 ;;
  esac
}

feature_args=()
[ -n "$features" ] && feature_args=(--features "$features")

build="$here/build"
rm -rf "$build" "$here/TacitFFI.xcframework"
mkdir -p "$build/headers"
cp "$here/Headers/TacitFFI.h" "$here/Headers/module.modulemap" "$build/headers/"

xc_args=()
for platform in $platforms; do
  libs=()
  for target in $(targets_for "$platform"); do
    rustup target add "$target" >/dev/null
    echo "==> cargo build -p tacit-ffi --target $target --profile $profile ${feature_args[*]}"
    cargo build -p tacit-ffi --locked --target "$target" --profile "$profile" "${feature_args[@]}"
    libs+=("$target_dir/$target/$profile_dir/libtacit_ffi.a")
  done
  mkdir -p "$build/$platform"
  out="$build/$platform/libtacit_ffi.a"
  if [ "${#libs[@]}" -gt 1 ]; then
    lipo -create "${libs[@]}" -output "$out"
  else
    cp "${libs[0]}" "$out"
  fi
  lipo -info "$out"
  xc_args+=(-library "$out" -headers "$build/headers")
done

xcodebuild -create-xcframework "${xc_args[@]}" -output "$here/TacitFFI.xcframework"
echo "Built $here/TacitFFI.xcframework"
