# An icon the reference scanner judges alike on only one of its builds is detected

- **Debar reports**: a logical signature naming `IconGroup1` or `IconGroup2` detected when a Windows executable's icon is like an icon signature in the named groups as the reference scanner judges it on amd64 or on arm64, whichever platform Debar runs on.
- **The reference scanner reports**: the detection on one of its builds and `OK` on the other, for an icon whose likeness to an icon signature lies within rounding of the threshold. Run on the same file, databases and settings, its amd64 and arm64 builds disagree on a few such icons.
- **Settings that matter**: none; any `.ldb` signature with `IconGroup1` or `IconGroup2`, and `MaxIconsPE` (`--max-iconspe`, `limits.icon-group-entries`) at a value that reaches the icon.
- **Proved by**: `specs/executables.lazyspec.md`, "A Windows Executable Whose Icon Is Like An Icon Signature In The Named Groups Is Detected".
- **Never a false positive because**: the detection is one the reference scanner itself makes on the same file, databases and settings, on its other build, under the same signature name and class.
