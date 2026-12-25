# XML documents the file types do not recognise

- **What**: A Word or Excel 2003 XML document in UTF-16, with quotes, a declaration or a prefix the type signatures do not expect, or with more than 1,024 bytes before its first element, an HWPML document without a byte order mark, and any of these documents where the bytes behind it are no text and the file is taken for binary data, or where the mark of another format, such as an NSIS installer's, stands in the first 1,024 bytes and the file is taken for that.
- **What Debar does instead**: The file is matched as its own bytes, and the files, pictures and scripts it holds are not scanned. With nothing detected, it is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `excel-2003-xml-document`, `hwp-xml-document`, `word-2003-xml-document`
- **Why**: Debar opens the documents the type signatures recognise. A file only Debar recognises needs a kind of its own, as RAR 4 archives found by Debar alone have.
- **Status**: Not yet.
