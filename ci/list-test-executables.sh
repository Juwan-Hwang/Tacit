#!/usr/bin/env bash
# Reads `cargo test --no-run --message-format=json` output on stdin and prints the
# path of every test executable (one per line).
set -euo pipefail
jq -r 'select(.reason == "compiler-artifact" and .profile.test == true and .executable != null) | .executable'
