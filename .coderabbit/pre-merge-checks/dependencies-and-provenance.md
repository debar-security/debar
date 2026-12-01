---
id: dependencies-and-provenance
name: Dependencies and provenance
mode: error
---

Decide whether this pull request brings in code Debar cannot trust or may not carry.

Fail, naming each item, if the change:

- Adds a dependency, or changes one's version, that is not pinned to one exact `=` version, comes from anywhere but crates.io (a `git` or `path` source outside this repository), or whose licence is not one listed in `CODING-GUIDELINES.md` under "Depend with care".
- Adds a dependency with its own `unsafe` code without an entry for it in `unsafe-reviews.toml`.
- Changes `Cargo.lock` in a way the `Cargo.toml` changes in the same pull request do not explain.
- Adds or changes a `build.rs` or procedural macro that reads files, the environment or the network, or runs a process.
- Adds code whose structure, names or constants look translated or copied from another scanner's source (Constitution §3), or says it is a port of one.
- Puts into a committed file anything about how a reference scanner works inside: its source, internal function or file names, or study notes (Constitution §4). Naming a supported signature format and the user-visible surface Debar is compatible with is allowed.

Pass otherwise.
