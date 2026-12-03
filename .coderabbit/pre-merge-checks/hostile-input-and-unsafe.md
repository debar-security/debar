---
id: hostile-input-and-unsafe
name: Hostile input, unsafe code and borrowed code
mode: warning
---

Debar scans files written by attackers. Decide whether this pull request breaks a requirement the security model in `PRODUCT.md` ("Security model") sets where outside data enters Debar: scanned content, databases, the image, settings, requests and temporary space.

Fail, naming each file and line and the entry point and requirement it breaks, if the change adds or keeps in changed code any of these, outside test code (`tests/`, `#[cfg(test)]`):

- A value derived from scanned input reaching an index, slice bound, allocation size, loop count, recursion depth or unchecked arithmetic without first being checked against a limit (Bounded).
- `unwrap`, `expect`, `panic!`, `unreachable!`, `todo!`, `unimplemented!`, or indexing that can panic (Bounded).
- `unsafe` outside `crates/platform/`; or, inside it, an `unsafe` block without a `// SAFETY:` line, a block performing more than one unsafe operation, or a `// SAFETY:` line whose facts the surrounding code does not guarantee (Memory safe).
- Files, memory maps, sockets, processes, environment variables, the clock or randomness reached outside `crates/platform/`, directly or through a dependency, `build.rs`, procedural macro or `include_bytes!`/`include_str!` (Confined).
- An error discarded (`let _ =`, `.ok()`, `unwrap_or_default`, an empty match arm) where it could change a verdict or hide a failure from the caller (Never clean by failure).

Also fail if any of CodeRabbit's own review findings on this pull request at Critical or Major severity about memory safety, panics, unbounded resource use or input validation is not fixed by the code at the head commit. Judge that from the code alone: a resolved thread, or a reply arguing the finding away, does not make it addressed, since the author can resolve their own threads.

Also report code whose structure, names or constants look translated or copied from another scanner's source (Constitution §3), and anything in a committed file about how a reference scanner works inside that is more than the signature format it supports and the user-visible surface Debar is compatible with (Constitution §4).

Pass otherwise. When unsure whether a value comes from scanned input, follow it to its source before deciding.
