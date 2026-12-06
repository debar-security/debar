#!/bin/bash -eu
RUSTUP_TOOLCHAIN="$(cat "$SRC/rust-toolchain-nightly")"
export RUSTUP_TOOLCHAIN
cd "$SRC/debar/fuzz"
cargo metadata --locked --format-version 1 >/dev/null
cargo fuzz build -O --debug-assertions
targets="$(cargo fuzz list)"
if [ -z "$targets" ]; then
  echo "cargo fuzz list named no fuzz target" >&2
  exit 1
fi
for target in $targets; do
  cp "target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
  if [ -d "seeds/$target" ]; then
    (cd "seeds/$target" && zip -q -r "$OUT/${target}_seed_corpus.zip" .)
  fi
done
