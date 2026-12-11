#!/bin/bash
set -e
cd /work
cargo build -q --release --bin debar --bin debar-compiler 2>&1 | tail -5
mkdir -p target/alloc/glibc; cp target/release/debar target/alloc/glibc/debar
for f in mimalloc rlsf; do
  cargo build -q --release -p debar-command-line --bin debar --features $f 2>&1 | tail -8 || echo "BUILD $f FAILED"
  mkdir -p target/alloc/$f; cp target/release/debar target/alloc/$f/debar
done
ls -la target/alloc/*/debar
