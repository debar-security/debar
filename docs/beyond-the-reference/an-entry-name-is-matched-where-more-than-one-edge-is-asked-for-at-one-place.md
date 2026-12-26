# An entry name is matched where more than one edge is asked for at one place

- **Debar reports**: the `.cdb` signature whose name expression matches the entry's name, also when the expression asks at one place for the end of a word and the end of the name, as `\.exe\>$` does, for the start of both, as `\<^a` does, or twice for the same edge. A `.pdb` line's address expression is matched the same way.
- **The reference scanner reports**: `OK`. It finds the entry when the expression asks for one edge there (`\.exe\>` or `\.exe$`).
- **Settings that matter**: none.
- **Proved by**: `specs/zip-archives.lazyspec.md`, "An Entry Name Is Matched Where More Than One Edge Is Asked For At One Place".
- **Never a false positive because**: every edge the expression asks for is at that place in the name.
