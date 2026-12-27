# ZIP members whose sizes are ZIP64 fields

- **What**: A ZIP member whose local header says its sizes are in a ZIP64 field that is missing, too short or told twice with other sizes, or whose central directory gives it more bytes than its local header.
- **What Debar does instead**: The archive is matched as its own bytes and the other members are scanned. What each way of reading such a header gives is scanned in native mode where a directory leads to it (`specs/zip-archives.lazyspec.md`, "What Any Reading Of A ZIP Extracts Is Scanned In Native Mode"). With nothing detected, the file is reported not wholly scanned, naming `zip64-member-sizes` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). A member whose ZIP64 field every program reads alike is scanned.
- **Named**: `zip64-member-sizes`
- **Why**: Not built yet. No piece or issue builds it.
- **Status**: Not yet. No issue.
