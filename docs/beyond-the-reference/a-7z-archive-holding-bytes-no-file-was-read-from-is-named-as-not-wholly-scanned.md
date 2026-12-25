# A 7z archive holding bytes no file was read from is named as not wholly scanned

- **Debar reports**: `bytes-in-use` or `content-found-and-not-handed-on`, with the cause `not-accounted-for`, for a 7z archive holding packed data, or decoded data of a folder, that no scanned file was read from, or whose header holds content beside its lists of folders and files; `damaged-structure` for one that gives no header and holds more bytes, or whose packed data reaches past its header. The archive is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/seven-zip-archives.lazyspec.md`, "A 7z Archive Holding Bytes No File Was Read From Is Incomplete, Naming Them".
- **Never a false positive because**: no detection is added. An archive is named only on what its own header and packed data hold.
