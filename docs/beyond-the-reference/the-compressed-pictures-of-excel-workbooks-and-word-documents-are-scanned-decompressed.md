# The compressed pictures of Excel workbooks and Word documents are scanned decompressed

- **Debar reports**: in native mode, the detections in what the compressed EMF, WMF and PICT pictures of an Excel or Word 97 to 2003 document, and of an Excel 5 or 95 workbook, decompress to, and in what those pictures hold. A picture that is not read whole is named, so such a file is not reported clean.
- **The reference scanner reports**: for a picture in a workbook's drawing group, what its bytes match as they are stored, still compressed; for any other, only what the stream that holds it matches. Debar reports the same detections beside its own.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content`, `limits.extra-content-work` and `limits.file-size`; the decompressed pictures are extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves them out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "The Compressed Pictures Of Excel Workbooks And Word Documents Are Scanned Decompressed In Native Mode".
- **Never a false positive because**: a picture is decompressed by the rules its format states and is the same object as the same picture stored outside a document. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
