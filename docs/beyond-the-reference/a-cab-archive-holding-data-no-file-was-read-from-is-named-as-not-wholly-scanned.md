# A CAB archive holding data no file was read from is named as not wholly scanned

- **Debar reports**: `bytes-in-use` or `content-found-and-not-handed-on`, with the cause `not-accounted-for`, for a cabinet that holds data in no folder, in a folder no file lies in, or in a folder past what its files cover; `damaged-structure` for one whose MSZIP blocks hold bytes before their mark, or that states one thing twice and not alike, such as where its files are listed or the length of a stored block. The archive is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/cabinet-archives.lazyspec.md`, "A CAB Holding Data No File Was Read From Is Incomplete, Naming It".
- **Never a false positive because**: no detection is added. An archive is named only on what its own tables and folders hold.
