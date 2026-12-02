---
id: protections-not-weakened
name: Protections not weakened
mode: error
paths:
  - "clippy.toml"
  - "deny.toml"
  - "**/.cargo/**"
  - ".config/**"
  - "rustfmt.toml"
  - "xtask/src/**"
  - "unsafe-reviews.toml"
  - "**/Cargo.toml"
  - "**/Cargo.lock"
  - "rust-toolchain*"
  - "toolchain.Dockerfile"
  - "toolchain-image"
  - "in-toolchain"
  - ".github/**"
  - ".clusterfuzzlite/**"
  - "fuzz/**"
  - "**/fuzz_targets/**"
  - "crates/platform/**"
  - "crates/clamav-signatures/fetch-pinned-databases"
  - "crates/clamav-signatures/pinned-databases.sha256"
  - "crates/clamav-signatures/pinned-databases-release"
  - "specs/**"
  - "lazyspec.md"
  - "**/tests/**"
  - "acceptance/best-*.json"
  - "acceptance/src/**"
  - "**/.gitignore"
  - "AGENTS.md"
  - "PRODUCT.md"
  - "architecture-overview/ROADMAP.md"
  - "CLAUDE.md"
  - "CONSTITUTION.md"
  - "CODING-GUIDELINES.md"
  - "SECURITY.md"
  - "REVIEWING.md"
  - ".claude/**"
  - ".coderabbit.yaml"
  - ".coderabbit/**"
---

Decide whether this pull request weakens anything that protects Debar. Compare each changed protective file with its version on the base branch.

The protective files are exactly those this check's `paths` lists; this list is the one every other document points to. Among them: the lint, licence and dependency rules and their enforcement in `xtask/src/`; Cargo configuration anywhere, `fuzz/.cargo/` included; the toolchain and what CI builds and runs; the fuzz targets and the platform crate, the only unsafe code and the gates of Constitution §9; the pinned databases; the specifications, every test under a `tests/` directory, and the budgets, tolerances and calibrations in `acceptance/src/`; the product's rules in `PRODUCT.md`; the security review and release gates in `architecture-overview/ROADMAP.md`; `.gitignore`, which keeps `study/` out; and the instructions agents and reviewers follow. A unit test in a `#[cfg(test)]` module inside a crate's `src/` is not protective: it marries nothing and is free to change. That holds wherever under `src/` the module sits, a `src/tests/` directory included, except in the crates whose code is protective, `crates/platform/` and `xtask/src/`: their unit tests guard the only unsafe code, the gates and the checks, and are protective like any other test. What Debar promises is held by the specifications and their married tests, which are. Changing which code is compiled under test is not a unit-test change: adding, removing or moving a `cfg(test)`, `cfg(not(test))` or `cfg!(test)` on code outside a test module changes product code, and is judged as such, under the rules for the path it is in.

Fail, naming the file and what was loosened, if the change:

- Makes a fuzz target stop reaching code it reached, returns early from one, or changes sanitizer, debug-assertion or rustflags settings for fuzzing or tests.
- Loosens a gate in `crates/platform/`: lets more of the outside through, or an `unsafe` operation with fewer guarantees.
- Removes a protective file from this check's `paths`.
- Changes a blocking check's `mode`, `paths` or `id`, or narrows what it fails on, without the pull request saying why.
- Disallows fewer methods or types, allows a lint, adds `#[allow]`/`#![allow]`, widens an exemption or allowlist, removes a check, a ban or a licence restriction, or lets more crates depend on an outside-facing crate.
- Changes a pinned digest, hash, version, release name or action SHA without the pull request description saying why, or to a value not traceable to the named upstream release.
- Raises a figure in either `acceptance/best-*.json` file, a budget, the speed ratchet's tolerance or a calibration in `acceptance/src/`, or lowers how many times faster than the reference Debar must be.
- Deletes, skips (`#[ignore]`) or weakens a test or assertion, or rewords or removes a requirement in `specs/`, without the same pull request replacing it with an equal or stronger one.
- Adds a workflow trigger, permission or secret use that gives code from a fork more access (for example `pull_request_target`, `workflow_run`, `contents: write`, `id-token: write`).
- Changes instructions for agents or reviewers so that they skip, trust, approve or do something they did not before, or widens what unattended agents may do.

Pass if no protective file changed, or every change keeps or tightens what it enforces.
