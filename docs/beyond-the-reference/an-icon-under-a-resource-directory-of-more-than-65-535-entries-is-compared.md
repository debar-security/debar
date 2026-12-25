# An icon under a resource directory of more than 65,535 entries is compared

- **Debar reports**: the detection of a logical signature naming `IconGroup1` or `IconGroup2` when the icon that matches is listed under a resource directory whose named and ID entries together number more than 65,535.
- **The reference scanner reports**: `OK` for such an executable, where it detects the same icon listed under a directory of fewer entries.
- **Settings that matter**: none beyond those of `docs/beyond-the-reference/an-icon-the-reference-scanner-judges-alike-on-only-one-of-its-builds-is-detected.md`.
- **Proved by**: `specs/executables.lazyspec.md`, "A Windows Executable Whose Icon Is Like An Icon Signature In The Named Groups Is Detected".
- **Never a false positive because**: the icon Debar detects is in the file, as an extraction independent of Debar shows, and the reference scanner detects that same icon under the same signature names and class when an ordinary executable holds it. The proof, run on both of the reference scanner's builds, is recorded in the study folder. Admitted by the owner's decision on pull request #209.
