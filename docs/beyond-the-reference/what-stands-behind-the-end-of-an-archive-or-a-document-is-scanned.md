# What stands behind the end of an archive or a document is scanned

- **Debar reports**: the detections in an archive, document or other file of a known format that stands directly behind the end of a ZIP, RAR, 7z, ARJ, LHA, EGG or ALZ archive, a compiled AutoIt script, an NSIS installer, an OLE2, PDF or RTF document or a Flash file, in what a program there holds, and in an LHA or tar archive or a DMG image whose first bytes pass for another format.
- **The reference scanner reports**: only what matches in the outer file's own bytes there, and what its type signatures find anywhere in a file.
- **Settings that matter**: native mode only, with `limits.depth`, `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`. The comparison report does not change.
- **Proved by**: `specs/content-behind-an-end.lazyspec.md`, both of its requirements.
- **Never a false positive because**: the bytes matched are the file's own, read as a file cut out from there would be, and each format is opened by its own module, whose checks hold there as anywhere.
