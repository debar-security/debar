# Parts of documents that are XML

- **What**: In a Word or Excel 2003 XML document, an HWP document saved as XML and an XDP package: the text of the document as a content of its own, and a file the document only names by its address.
- **What Debar does instead**: The files, pictures, scripts and PDFs such a document holds are scanned (`specs/xml-documents.lazyspec.md`). Its text is matched as bytes of the file, with references and markup as they are written.
- **Why**: The text is neither packed nor encoded. A named file holds no content of its own here.
- **Status**: Not planned.
