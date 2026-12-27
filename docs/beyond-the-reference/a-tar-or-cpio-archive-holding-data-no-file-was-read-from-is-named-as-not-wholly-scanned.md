# A tar or CPIO archive holding data no file was read from is named as not wholly scanned

- **Debar reports**: `bytes-in-use`, with the cause `not-accounted-for`, for an archive in which the data of an entry was read into nothing that is scanned; `damaged-structure` for one that is cut short, that gives a size not written as its format defines or, for a tar, that has a header in no form ordinary archives have. The archive is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/tar-archives.lazyspec.md`, "A TAR Holding Data No File Was Read From Is Incomplete, Naming It"; `specs/cpio-archives.lazyspec.md`, "A CPIO Holding Data No Entry Was Read From Is Incomplete, Naming It".
- **Never a false positive because**: no detection is added. An archive is named only on what its own headers and data hold.
