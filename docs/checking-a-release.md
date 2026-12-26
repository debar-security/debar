# Checking a release

A release is one archive per architecture, `debar-vX.Y.Z-linux-amd64.tar.gz` and `debar-vX.Y.Z-linux-arm64.tar.gz`, and `SHA256SUMS`, their digests. This page says where a release runs. It also says how to check that a download is whole, that the project's own release workflow built it for the version it names, and, without trusting that workflow, that it follows from the source.

An archive holds `debar`, the `debar-compiler` that `debar update` runs beside it, Debar's licence (`COPYING`), and the licences and notices of what the two programs hold of others: the linked crates and what Debar's own code took over (`THIRD-PARTY-NOTICES`), and Rust's standard library (`RUST-STANDARD-LIBRARY-NOTICES.html`). `debar --version` says which release a program is from.

## The systems it runs on

Linux on x86_64 (`amd64`) or aarch64 (`arm64`), with glibc 2.34 or later: Debian 12, Ubuntu 22.04, AlmaLinux 9, and later versions of each.

It does not start where glibc is older, as on Debian 11 and AlmaLinux 8, nor on a system without glibc, such as Alpine. There, run it in a container made from one of the systems above.

`debar scan` also asks the kernel for Landlock and seccomp, to confine itself. Where either is missing it refuses to start and says what is missing, unless `confinement.required` is off.

## The download is whole

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

This shows that the archive is the one `SHA256SUMS` names. Both come from the same place, so it does not show who made them. The next check does.

## The project's workflow built it, for this version

Each archive and `SHA256SUMS` have a signed attestation naming the workflow, the tag and the commit that made them. Give the version you mean to install, in the file's name and in the last line:

```bash
gh attestation verify debar-vX.Y.Z-linux-amd64.tar.gz \
  --repo debar-security/debar \
  --signer-workflow debar-security/debar/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

Keep all three options. With `--repo` alone, a file made by any workflow or branch of the repository passes, and so does an older release under a newer name. If `gh` does not know `--source-ref`, update it.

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

The notices are made from the same locked dependencies when the archive is built. The build stops when a linked crate brings no licence text and `licence-texts.toml` does not say where its text is, when a notice of Debar's own crates is for a file that is gone, and when a program would need a newer glibc than this page names.

Before a release is drafted, its workflow builds each archive a second time, on another machine, later, in another folder and with another number of processors at work, and stops when a single byte differs. The same check runs every night on `main`.

## What this does not show

The toolchain image is fetched by its digest, so everybody builds with the same one, but it cannot itself be built again byte for byte: it installs Debian packages, whose versions move on. A fault in it would be in every build alike. `toolchain.Dockerfile` says what it is made from, starting from the Rust project's published image.
