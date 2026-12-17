#!/bin/bash -eu
# OSS-Fuzz build script: builds every cargo-fuzz target and copies it to $OUT.
cd "$SRC/tacit"
cargo fuzz build -O --debug-assertions
FUZZ_TARGET_OUTPUT_DIR=fuzz/target/x86_64-unknown-linux-gnu/release
for target in $(cargo fuzz list); do
  cp "$FUZZ_TARGET_OUTPUT_DIR/$target" "$OUT/"
done
