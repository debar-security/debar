# Every stream of an Excel workbook is scanned

- **Debar reports**: in native mode, the detections in each stream of an Excel 97 to 2003 workbook the reference scanner opens without scanning its streams, in what a compressed one inflates to, and in what those streams hold. A stream the extra-content limits leave out is an `extra-not-scanned` finding naming the limit.
- **The reference scanner reports**: for such a workbook, only what the file's own bytes, its record listing and its pictures match. It scans the streams of any other workbook, as Debar does.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; the streams are extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves them out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "Every Stream Of An Excel Workbook Is Scanned In Native Mode, Whatever Else It Holds".
- **Never a false positive because**: each stream is read from the file by the same rules, and is the same object, as in a workbook whose streams the reference scanner does scan. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
