FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:99ce521d18330119973205ac941a46f3aa5a1b13eb41d193127d1a1321e95c84
COPY rust-toolchain-nightly $SRC/rust-toolchain-nightly
RUN rustup toolchain install "$(cat "$SRC/rust-toolchain-nightly")" --profile minimal
COPY . $SRC/debar
WORKDIR $SRC/debar
COPY .clusterfuzzlite/build.sh $SRC/
