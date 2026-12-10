FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:b68760c2629ebc6ebc1ac3338770e003dc915a596b71e63d446bd0effe9a90f5
COPY rust-toolchain-nightly $SRC/rust-toolchain-nightly
RUN rustup toolchain install "$(cat "$SRC/rust-toolchain-nightly")" --profile minimal
COPY . $SRC/debar
WORKDIR $SRC/debar
COPY .clusterfuzzlite/build.sh $SRC/
