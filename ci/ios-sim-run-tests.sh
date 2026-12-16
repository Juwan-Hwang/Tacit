#!/usr/bin/env bash
# Runs Rust test executables built for aarch64-apple-ios-sim inside a booted iOS
# simulator (`xcrun simctl spawn`), so they execute against the simulator's iOS
# runtime (libSystem, CommonCrypto, Security.framework) rather than macOS.
# usage: ci/ios-sim-run-tests.sh <file listing executables>
set -euo pipefail
list="$1"
udid=$(xcrun simctl list devices available -j \
  | jq -r '[.devices | to_entries[] | select(.key | test("iOS")) | .value[] | select(.name | test("iPhone"))][0].udid')
[ -n "$udid" ] && [ "$udid" != "null" ] || { echo "::error::no iPhone simulator available"; exit 1; }
echo "Using simulator $udid"
xcrun simctl boot "$udid" 2>/dev/null || true
xcrun simctl bootstatus "$udid" -b
tmp=$(mktemp -d)
fail=0
total=0
while IFS= read -r exe; do
  [ -n "$exe" ] || continue
  name=$(basename "$exe")
  total=$((total + 1))
  echo "::group::$name"
  if SIMCTL_CHILD_TMPDIR="$tmp/" SIMCTL_CHILD_RUST_BACKTRACE=1 \
      xcrun simctl spawn "$udid" "$exe" --test-threads=2; then
    echo "PASS $name"
  else
    echo "::error::$name failed in the iOS simulator"
    fail=$((fail + 1))
  fi
  echo "::endgroup::"
done < "$list"
xcrun simctl shutdown "$udid" || true
echo "$total test executables, $fail failed"
[ "$total" -gt 0 ] || { echo "::error::no test executables"; exit 1; }
[ "$fail" -eq 0 ]
