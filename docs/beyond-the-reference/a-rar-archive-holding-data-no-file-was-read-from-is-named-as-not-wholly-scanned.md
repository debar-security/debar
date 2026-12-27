# A RAR archive holding data no file was read from is named as not wholly scanned

- **Debar reports**: `bytes-in-use` or `content-found-and-not-handed-on`, with the cause `not-accounted-for`, for a RAR archive in which a block's data or part of what a file decodes to was read into nothing that is scanned; `damaged-structure` for one with a file that does not decode to the size and the checksum its header lists, or `missing-volume` where that file continues a solid stream that began in an earlier volume. The archive is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/rar-archives.lazyspec.md`, "A RAR Archive Holding Data No File Was Read From Is Incomplete, Naming It".
- **Never a false positive because**: no detection is added. An archive is named only on what its own headers and data hold.
