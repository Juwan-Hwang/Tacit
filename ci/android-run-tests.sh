#!/usr/bin/env bash
# Runs cross-compiled Rust test executables on a booted Android emulator/device.
# usage: ci/android-run-tests.sh <file listing executables>
# Every adb call reads /dev/null: `adb shell` would otherwise consume the list on stdin.
set -euo pipefail
list="$1"
dir=/data/local/tmp/tacit-tests
adb wait-for-device
adb shell "rm -rf $dir && mkdir -p $dir/tmp"
fail=0
total=0
while IFS= read -r exe; do
  [ -n "$exe" ] || continue
  name=$(basename "$exe")
  total=$((total + 1))
  echo "::group::$name"
  adb push "$exe" "$dir/$name" >/dev/null </dev/null
  adb shell "chmod 755 $dir/$name" </dev/null
  # `adb shell` propagates the remote exit status (adb >= 1.0.35).
  if adb shell "cd $dir && TMPDIR=$dir/tmp RUST_BACKTRACE=1 ./$name --test-threads=2" </dev/null; then
    echo "PASS $name"
  else
    echo "::error::$name failed on the emulator"
    fail=$((fail + 1))
  fi
  adb shell "rm -f $dir/$name" </dev/null
  echo "::endgroup::"
done < "$list"
echo "$total test executables, $fail failed"
[ "$total" -gt 0 ] || { echo "::error::no test executables"; exit 1; }
[ "$fail" -eq 0 ]
