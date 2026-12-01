#!/bin/bash -eu
RUSTUP_TOOLCHAIN="$(cat "$SRC/rust-toolchain-nightly")"
export RUSTUP_TOOLCHAIN
cd "$SRC/debar/fuzz"
cargo fuzz build -O --debug-assertions hang_probe
for target in hang_probe; do
  cp "target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
done
