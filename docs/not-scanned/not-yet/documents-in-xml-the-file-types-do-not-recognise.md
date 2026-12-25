# Documents in XML the file types do not recognise

- **What**: Word and Excel 2003 XML documents and HWPML documents that the file types of the signature databases do not recognise as such, for example because the XML declaration is missing or written in another way.
- **What Debar does instead**: The file is matched as its own bytes and as text; the document's own parts are not extracted. With nothing detected, the file is reported not wholly scanned, naming the document (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `excel-2003-xml-document`, `hwp-xml-document`, `word-2003-xml-document`
- **Why**: A document the file types recognise is opened (`specs/xml-documents.lazyspec.md`). The reference scanner does not open the others either.
- **Status**: Not yet.
