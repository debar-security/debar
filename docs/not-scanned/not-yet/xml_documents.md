# Office and Hangul documents in XML

- **What**: Word and Excel 2003 XML documents, XDP packages, and HWPML documents, named `hwp-xml-document`.
- **What Debar does instead**: The file is matched as its own bytes, and read as whatever container Debar already reads it as; the format's own parts are not extracted. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `excel-2003-xml-document`, `hwp-xml-document`, `word-2003-xml-document`, `xdp-package`
- **Why**: Not built yet. Roadmap piece 6 (format modules) is in progress and has no issue for these yet.
- **Status**: Not yet. Roadmap piece 6.
