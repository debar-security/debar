# Compressed streams of every OLE2 document are scanned as stored and inflated

- **Debar reports**: in native mode, the detections in what a compressed stream inflates to, also in a document whose streams the reference scanner scans only as stored, and the detections in its stored bytes, those after its compressed data included, also where the reference scanner scans only what it inflates to.
- **The reference scanner reports**: for a Word, PowerPoint or macro document, only what such a stream matches as stored; for any other, only what it inflates to.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; what Debar adds is extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves it out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "No Compressed OLE2 Stream Goes Unscanned In Native Mode".
- **Never a false positive because**: the stored bytes are the file's own, and the inflated ones are what the reference scanner's own reading of a compressed stream gives, in a document where it makes one. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
