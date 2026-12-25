# What the end records of a ZIP archive tell of differently

- **What**: A member that only one of several statements in a ZIP archive tells of, where the archive's end records do not agree on one directory, or a member its directory lists that is not where it says or not as it says.
- **What Debar does instead**: Every member found by its own header is scanned, and the scan names `damaged-structure`, so with nothing detected the file is not wholly scanned. `debar comparison-report --unproved-extra-content` scans what can be read by the other statement (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan"). An old spreadsheet cuts a long embedded archive into records. Where the header of one falls inside the archive's own directory, the scan names `damaged-structure` too, though every member was scanned.
- **Why**: Programs that open such an archive differ in what they extract, so no comparison proves what it holds.
- **Status**: Not planned.
