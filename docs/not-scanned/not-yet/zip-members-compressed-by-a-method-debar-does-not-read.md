# ZIP members compressed by a method Debar does not read

- **What**: ZIP members compressed by a method other than stored, Deflate, Deflate64, bzip2 or Implode, such as LZMA, PPMd, Shrink and Reduce.
- **What Debar does instead**: The archive is matched as its own bytes and the other members are scanned; the content of such a member is not. With nothing detected, the file is reported not wholly scanned, naming `zip-member-compression-method` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `zip-member-compression-method`
- **Why**: Not built yet. No piece or issue builds these methods.
- **Status**: Not yet. No issue.
