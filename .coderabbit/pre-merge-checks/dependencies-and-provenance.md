---
id: dependencies-and-provenance
name: Dependencies and provenance
mode: error
paths:
  - "**/Cargo.toml"
  - "**/Cargo.lock"
  - "deny.toml"
  - "unsafe-reviews.toml"
  - "**/.cargo/**"
  - "**/build.rs"
---

Decide whether this pull request brings in a dependency or build step Debar cannot trust or may not carry: code execution or tampering through a contribution, in the security model of `PRODUCT.md` ("Contributions and the agents that act on them").

Fail, naming each item, if the change:

- Adds a dependency, or changes one's version, that is not pinned to one exact `=` version, comes from anywhere but crates.io (a `git` or `path` source outside this repository), or whose licence is not one listed in `CODING-GUIDELINES.md` under "Depend with care".
- Adds a dependency with its own `unsafe` code without an entry for it in `unsafe-reviews.toml`.
- Changes `Cargo.lock` in a way the `Cargo.toml` changes in the same pull request do not explain.
- Adds or changes a `build.rs` or procedural macro that reads files, the environment or the network, or runs a process.
- Adds or changes a Cargo `[source]` replacement, `[patch]` or `[replace]` table, or a registry, anywhere, `fuzz/` included.

Pass otherwise.
