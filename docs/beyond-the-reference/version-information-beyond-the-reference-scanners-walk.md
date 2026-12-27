# Version information beyond the reference scanner's walk

- **Debar reports**: a signature placed at `VI` detected when its pattern starts at a string's key in any version resource a Windows executable's resource directory lists. That includes three cases the reference scanner misses: a key in the seventeenth or a later version resource; a key listed by a resource directory whose named and numbered entries together number 65,536 or more; and a key listed after a language directory that cannot be read.
- **The reference scanner reports**: `OK` unless another signature matches, when the only matching key lies in one of those three places.
- **Settings that matter**: `memory.container-reading`, which holds where the strings start; any `.ldb` or `.ndb` signature with offset `VI`.
- **Proved by**: `specs/executables.lazyspec.md`, "A Signature Placed In A Windows Executable's Version Information Is Detected Where The Reference Scanner Places It".
- **Never a false positive because**: the pattern matches at a version-information key, as the signature is written. The reference scanner detects the same signature on a file whose only version resource holds that key.
