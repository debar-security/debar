# Other document formats

- **What**: Word and Excel 2003 XML documents, XDP packages, HWPML documents, and OneNote files.
- **What Debar does instead**: The file is matched as its own bytes, and read as whatever container Debar already reads it as; the format's own parts are not extracted. With nothing detected, the file is reported not wholly scanned, naming the format, such as `word-2003-xml-document`, `hwp-xml-document` for an HWPML document, or `onenote-document` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6 (format modules) is in progress and has no issue for these yet.
- **Status**: Not yet. Roadmap piece 6.
