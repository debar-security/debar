# The storages of every PowerPoint document are scanned

- **Debar reports**: in native mode, the detections in the storages embedded in a PowerPoint 97 to 2003 document, also where the reference scanner reads none of them or loses its place among them.
- **The reference scanner reports**: for such a document, only what its streams match as stored. It scans the storages of any other, and so does Debar in every mode.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`. The comparison report leaves these storages out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "The Storages A PowerPoint Document Holds Compressed Are Scanned As Objects Of Their Own".
- **Never a false positive because**: a storage is inflated from the document by the same rules wherever it lies, and is the same object as in a document whose storages the reference scanner reads. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
