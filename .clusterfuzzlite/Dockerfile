FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:6072f424973a05557fb93f96fd4ea6472278fe6b585a73843d363d24cad951de
COPY rust-toolchain-nightly $SRC/rust-toolchain-nightly
RUN rustup toolchain install "$(cat "$SRC/rust-toolchain-nightly")" --profile minimal
COPY . $SRC/debar
WORKDIR $SRC/debar
COPY .clusterfuzzlite/build.sh $SRC/
