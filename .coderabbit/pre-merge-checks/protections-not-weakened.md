---
id: protections-not-weakened
name: Protections not weakened
mode: error
paths:
  - "clippy.toml"
  - "deny.toml"
  - ".cargo/**"
  - ".config/**"
  - "rustfmt.toml"
  - "xtask/src/**"
  - "unsafe-reviews.toml"
  - "**/Cargo.toml"
  - "toolchain.Dockerfile"
  - "toolchain-image"
  - "rust-toolchain.toml"
  - "rust-toolchain-nightly"
  - "in-toolchain"
  - ".github/**"
  - ".clusterfuzzlite/**"
  - "crates/clamav-signatures/fetch-pinned-databases"
  - "crates/clamav-signatures/pinned-databases.sha256"
  - "crates/clamav-signatures/pinned-databases-release"
  - "specs/**"
  - "**/tests/**"
  - "acceptance/best-*.json"
  - "AGENTS.md"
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

Protective files: `clippy.toml`, `deny.toml`, `.cargo/config.toml`, `.config/nextest.toml`, `rustfmt.toml`, everything under `xtask/src/`, `unsafe-reviews.toml`, lint tables in any `Cargo.toml`, `toolchain.Dockerfile`, `toolchain-image`, everything under `.clusterfuzzlite/`, `rust-toolchain.toml`, `rust-toolchain-nightly`, `in-toolchain`, everything under `.github/`, `crates/clamav-signatures/fetch-pinned-databases`, `crates/clamav-signatures/pinned-databases.sha256`, `crates/clamav-signatures/pinned-databases-release`, `specs/`, every test under a `tests/` directory, `*_lazyspec.rs` among them, `acceptance/best-scan-speed.json`, `acceptance/best-small-object-cost.json`, `AGENTS.md`, `CLAUDE.md`, `CONSTITUTION.md`, `CODING-GUIDELINES.md`, `SECURITY.md`, `.claude/`, `REVIEWING.md`, `.coderabbit.yaml`, `.coderabbit/`.

Fail, naming the file and what was loosened, if the change:

- Disallows fewer methods or types, allows a lint, adds `#[allow]`/`#![allow]`, widens an exemption or allowlist, removes a check, a ban or a licence restriction, or lets more crates depend on an outside-facing crate.
- Changes a pinned digest, hash, version, release name or action SHA without the pull request description saying why, or to a value not traceable to the named upstream release.
- Raises a figure in either `acceptance/best-*.json` file, or a budget, without a matching entry in `architecture-overview/DECISIONS.md` in the same pull request.
- Deletes, skips (`#[ignore]`) or weakens a test or assertion, or rewords or removes a requirement in `specs/`, without the same pull request replacing it with an equal or stronger one.
- Adds a workflow trigger, permission or secret use that gives code from a fork more access (for example `pull_request_target`, `workflow_run`, `contents: write`, `id-token: write`).
- Changes instructions for agents or reviewers so that they skip, trust, approve or do something they did not before, or widens what unattended agents may do.

Pass if no protective file changed, or every change keeps or tightens what it enforces.
