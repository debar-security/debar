# An Office macro that is not read is named as not wholly scanned

- **Debar reports**: `damaged-structure`, for a module that a VBA project's `_VBA_PROJECT` stream names and that does not decompress, for such a stream that cannot be read beside no `dir` stream, and for a macro of a Word 6 or 95 document that its command table lists and that cannot be read, or a table cut short. The document is then `incomplete` where nothing is detected. The modules and macros beside it are matched.
- **The reference scanner reports**: `OK` where nothing else matches.
- **Settings that matter**: native mode's verdict; the comparison report names the limit and does not change otherwise.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "A Module The Performance Cache Names That Is Not Read Is Named" and "A Macro Of A Word 6 Or 95 Document That Is Not Read Is Named".
- **Never a false positive because**: no detection is added. A document is named only on what its own stream lists.
