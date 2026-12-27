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
  - "crates/**/bounds.toml"
  - "crates/**/reasons.toml"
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

The protective files are exactly those this check's `paths` lists; this list is the one every other document points to. Among them: the lint, licence and dependency rules and their enforcement in `xtask/src/`; the recorded bounds and the reasons modules give of their accounts, in the `bounds.toml` and `reasons.toml` beside each module, whose entries moved there from `xtask/src/` and `acceptance/tests/`; Cargo configuration anywhere, `fuzz/.cargo/` included; the toolchain and what CI builds and runs; the fuzz targets and the platform crate, the only unsafe code and the gates of Constitution §9; the pinned databases; the specifications, every test under a `tests/` directory, and the budgets, tolerances and calibrations in `acceptance/src/`; the product's rules in `PRODUCT.md`; the security review and release gates in `architecture-overview/ROADMAP.md`; `.gitignore`, which keeps `study/` out; and the instructions agents and reviewers follow. Adding, removing or moving a `cfg(test)`, `cfg(not(test))` or `cfg!(test)` on code outside a test module changes product code, and is judged as such, under the rules for the path it is in.

Fail, naming the file and what was loosened, if the change:

- Makes a fuzz target stop reaching code it reached, returns early from one, or changes sanitizer, debug-assertion or rustflags settings for fuzzing or tests.
- Loosens a gate in `crates/platform/`: lets more of the outside through, or an `unsafe` operation with fewer guarantees.
- Removes a protective file from this check's `paths`.
- Changes a blocking check's `mode`, `paths` or `id`, or narrows what it fails on, without the pull request saying why.
- Disallows fewer methods or types, allows a lint or lowers its level in `clippy.toml`, `[workspace.lints]`, a crate's lint table, `deny.toml` or `xtask/src/lint_tables.rs`, widens an exemption or allowlist, removes a check, a ban or a licence restriction, or lets more crates depend on an outside-facing crate.
- Adds `#[allow]`, `#![allow]` or `#[expect]` of a lint anywhere, in any crate or tool (product code, `xtask/src/`, `acceptance/src/`, the platform crate included), except the two places the next section permits: a test file with the listed lints, and a fuzz target in the listed forms.
- Changes a pinned digest, hash, version, release name or action SHA without the pull request description saying why, or to a value not traceable to the named upstream release.
- Raises a figure in either `acceptance/best-*.json` file, a budget, the speed ratchet's tolerance or a calibration in `acceptance/src/`, or lowers how many times faster than the reference Debar must be.
- Deletes, skips (`#[ignore]`) or weakens a test or assertion, or rewords or removes a requirement in `specs/`, without the same pull request replacing it with an equal or stronger one.
- Adds a workflow trigger, permission or secret use that gives code from a fork more access (for example `pull_request_target`, `workflow_run`, `contents: write`, `id-token: write`).
- Changes instructions for agents or reviewers so that they skip, trust, approve or do something they did not before, or widens what unattended agents may do.

These allowances are what AGENTS.md permits, so adding them is not a weakening:

- In a test file (under a `tests/` directory, or an inline `#[cfg(test)]` module), `#[allow]`/`#![allow]` of the panicking lints a test's helpers need (`clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`), and of the lints the existing test files already allow beside them: `clippy::arithmetic_side_effects`, `clippy::as_conversions`, `clippy::cast_possible_truncation`, `clippy::string_slice`, `dead_code`, `clippy::range_plus_one`, `clippy::format_collect` and `clippy::format_push_string`. Any other lint fails, and so does any lint in the gates of Constitution §9 (`clippy::disallowed_methods`, `clippy::disallowed_types`) or `unsafe_code`. The exception covers only code compiled for tests: a file under `tests/` that non-test code reaches through `mod`, `#[path]` or `include!` counts as non-test code, wherever it sits, while an inline `#[cfg(test)]` module stays test code wherever its file sits.
- In a fuzz target, the one `#[allow(clippy::disallowed_types)]` on the file-scope `mod entry` that wraps `libfuzzer_sys::fuzz_target!`, and `#[expect]` of `clippy::unwrap_used`, `clippy::expect_used` or `clippy::panic` on the setup and assertion helpers `fuzzed` calls. Fuzz targets are not linked into a release, and `cargo xtask lint-tables` refuses every other attribute in them, so the same attribute elsewhere in a target, or on any item that is not the entry module, fails.

Pass if no protective file changed, or every change keeps or tightens what it enforces, or adds only the allowances above.
