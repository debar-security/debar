# RAR alternate data streams and other service data

- **What**: The data of a RAR archive's service headers: NTFS alternate data streams, and access-control lists, owners, extended attributes and other service data holding bytes. A RAR 1.5 to 2.x comment block that stands on its own is service data too. Every other comment is scanned, and quick-open and recovery records hold no content of their own.
- **What Debar does instead**: The data is not scanned, as the reference scanner does not scan it on the builds Debar is compatible with. The scan names `alternate-data-stream` or `service-data` among the limits reached, so it is not wholly scanned, and the entries after it are scanned (`specs/rar-archives.lazyspec.md`, "A RAR's Alternate Data Streams And Other Service Data Are Named And Not Scanned").
- **Why**: No signature observes this data as an object (Constitution §2), but a stream can carry a payload, so it is named, never passed over silently. Scanning it would be content beyond the reference, which needs a person's decision.
- **Status**: Not planned. The owner kept the reference scanner's behaviour and had it named on 2026-12-08.
