# A ZIP archive holding content no member was scanned from is named as not wholly scanned

- **Debar reports**: `bytes-in-use`, with the cause `not-accounted-for`, for a ZIP archive holding bytes between its start and its end record that no scanned member was read from and that are no record of its own; `damaged-structure` for one whose local header and directory disagree about a member, whose end records, wherever in the file they lie, do not agree on one directory, or whose first header a program may pass over to start at another. The archive is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/zip-archives.lazyspec.md`, "A ZIP Archive Holding Content No Member Was Scanned From Is Incomplete, Naming It".
- **Never a false positive because**: no detection is added. An archive is named only on what its own headers, directory and bytes hold.
