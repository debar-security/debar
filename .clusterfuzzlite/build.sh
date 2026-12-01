#!/bin/bash -eu
RUSTUP_TOOLCHAIN="$(cat "$SRC/rust-toolchain-nightly")"
export RUSTUP_TOOLCHAIN
cd "$SRC/debar/fuzz"
cargo fuzz build -O --debug-assertions
for target in $(cargo fuzz list); do
  cp "target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
done
