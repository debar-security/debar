# A RAR 1.4 self-extracting archive is named as not wholly scanned

- **Debar reports**: in native mode, a file marked `RSFX` at offset 28 that holds a RAR 1.4 archive, as a RAR 1.4 self-extractor does, is not wholly scanned: `debar scan` reports an `extra-not-scanned` finding naming `not-built`, and no detection from the archive. Only `debar comparison-report --unproved-extra-content` scans the archive, from its `RE~^` marker to the file's end, as extra content.
- **The reference scanner reports**: only what the carrier's own bytes match; it does not find a RAR 1.4 archive inside another file.
- **Settings that matter**: RAR archive scanning on (the default), and `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`.
- **Proved by**: `specs/rar-archives.lazyspec.md`, "A RAR Archive Inside Another File Is Scanned From Its Marker".
- **Never a false positive because**: no detection in the archive is reported until a comparison proves it, and none can yet: no extractor independent of Debar opens RAR 1.4 (`docs/not-scanned/not-yet/rar-1-4-self-extracting-archives.md`).
