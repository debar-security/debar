# Checking a release

A release is one archive per architecture, `debar-vX.Y.Z-linux-amd64.tar.gz` and `debar-vX.Y.Z-linux-arm64.tar.gz`, and `SHA256SUMS`, their digests. You can check that a download is the file that was released, that the project's own workflow built it, and, without trusting that workflow, that it follows from the source.

## The download is the file that was released

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

## The project's workflow built it

Each archive and `SHA256SUMS` have a signed attestation naming the workflow and the commit that made them:

```bash
gh attestation verify debar-vX.Y.Z-linux-amd64.tar.gz --repo debar-security/debar
```

## It follows from the source

The same commit gives the same archive, byte for byte, whoever builds it, so you can build it yourself and compare. You need git, Docker, a network connection to fetch the toolchain image and the dependencies, and a machine of the architecture you are checking:

```bash
git clone --branch vX.Y.Z https://github.com/debar-security/debar.git
cd debar
./in-toolchain cargo xtask release-archive
```

It prints the digest of the archive it wrote to `target/release-archive/` and of the two programs in it. The first is the line for your architecture in the `SHA256SUMS` you downloaded, `linux-amd64` on x86_64 and `linux-arm64` on aarch64. If you cloned in the folder that holds it:

```bash
grep linux-amd64 ../SHA256SUMS
```

Where you build it, when, with how many processors and under which user make no difference. What decides the bytes is all in the tagged commit:

- the source and its version;
- every dependency at the version and SHA-256 digest `Cargo.lock` names;
- the toolchain image, named by its digest in `toolchain-image`, which holds the Rust and C compilers, the linker, `tar` and `gzip`.

The task builds a copy of the commit that it takes out of git itself, so a changed, ignored or hidden file in your clone plays no part, and neither do git's settings. It refuses to build when a Cargo configuration outside the commit applies, such as one in a folder above the clone: `./in-toolchain` keeps those out. Cargo checks a dependency's digest when it downloads it, and `./in-toolchain` keeps the download for the next build in the Docker volume `debar-cargo-registry`: with a new volume, everything is downloaded and checked afresh.

The programs name the folders they were built from as `/debar` and `/dependencies`, so they tell nothing about the machine that built them, and the archive's files carry the time of the commit, no owner's name and fixed permissions.

Before a release is drafted, its workflow builds each archive a second time, on another machine, later, in another folder and with another number of processors at work, and stops when a single byte differs. The same check runs every night on `main`.

## What this does not show

The toolchain image is fetched by its digest, so everybody builds with the same one, but it cannot itself be built again byte for byte: it installs Debian packages, whose versions move on. A fault in it would be in every build alike. `toolchain.Dockerfile` says what it is made from, starting from the Rust project's published image.
