# An OLE2 document whose content was not all accounted for is named as not wholly scanned

- **Debar reports**: `bytes-in-use` or `content-found-and-not-handed-on`, with the cause `not-accounted-for`, for an OLE2 document in which bytes its own allocation tables say are in use were scanned in no part, or content was found and lost. The document is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content".
- **Never a false positive because**: no detection is added. A document is named only on what its own tables and streams state.
