# ZIP members whose sizes are ZIP64 fields

- **What**: A ZIP member whose local header gives its sizes in a ZIP64 extra field, or whose central directory does and gives it more bytes than its local header.
- **What Debar does instead**: The archive is matched as its own bytes and the other members are scanned. A member whose local header gives its sizes in the field is not scanned. One whose local header gives a size of its own, smaller than the field's, is scanned to that size and no further. With nothing detected, the file is reported not wholly scanned, naming `zip64-member-sizes` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `zip64-member-sizes`
- **Why**: Not built yet. No piece or issue builds it.
- **Status**: Not yet. No issue.
