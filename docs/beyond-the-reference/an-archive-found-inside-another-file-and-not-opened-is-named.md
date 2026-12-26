# An archive found inside another file and not opened is named

- **Debar reports**: `damaged-structure`, `encrypted-archive-member` or `zip64-member-sizes` for a file in whose bytes a ZIP local header, a cabinet or a Windows program is found and then not opened, and for a file that holds a ZIP whose end records do not agree on one directory, or whose directory lists a member that is not where it should be or not as it says, such as the last volume of a split archive. The file is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/zip-archives.lazyspec.md`, "An Archive Found Inside Another File And Not Opened Is Named".
- **Never a false positive because**: no detection is added. A mark is named only where most of the header behind it is as its format has it, or where more is found behind such marks than a scan reads.
