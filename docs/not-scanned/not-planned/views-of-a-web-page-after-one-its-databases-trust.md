# Views of a web page after one its databases trust

- **What**: The views of a web page, and the files in its `data:` URIs, that come after a view whose hash the databases list as a false positive, in a page whose own hash is not listed.
- **What Debar does instead**: Matching of the page ends at the trusted view, as the scanner whose signatures Debar supports ends it. With nothing detected, the file is reported not wholly scanned, naming `web-page-views-after-a-trusted-view` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). A page whose own hash is listed, or that lies in a file whose hash is, is trusted whole and names nothing.
- **Named**: `web-page-views-after-a-trusted-view`
- **Why**: Not planned. A detection in a later view would be one that scanner does not make, and no comparison has proved such detections (Constitution §1).
- **Status**: Not planned. Decided 2026-12-22.
