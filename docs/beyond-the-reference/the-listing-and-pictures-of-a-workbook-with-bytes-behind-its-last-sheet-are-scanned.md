# The listing and pictures of a workbook with bytes behind its last sheet are scanned

- **Debar reports**: in native mode, the detections in the record listing of an Excel 97 to 2003 workbook and in the pictures of its drawing group, also where the `Workbook` stream holds bytes behind its last sheet that are no records. Excel leaves such bytes in workbooks it embeds in other documents, PowerPoint presentations among them.
- **The reference scanner reports**: for such a workbook, only what the file's own bytes match. It takes the bytes for records and gives up the listing and the pictures at the first that cannot be one.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; the listing and the pictures are extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves them out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "Bytes Behind The Last Sheet Of A Workbook Keep Neither Its Listing Nor Its Pictures Back".
- **Never a false positive because**: they are the listing and the pictures the reference scanner itself scans in the same workbook without those bytes. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
