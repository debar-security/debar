# What lies behind the end of a ZIP archive

- **What**: Bytes behind a ZIP archive's end record and its comment, such as a 7z, tar or gzip file joined to it.
- **What Debar does instead**: The archive is matched as its own bytes, those included, and a ZIP member found there is scanned, as is a RAR archive that ends the file (`docs/beyond-the-reference.md`, "A RAR archive ending a ZIP, tar or similar object is scanned"). Another format found there is not opened, and nothing names it, so an otherwise complete scan with nothing detected reports nothing found.
- **Why**: Not built yet. Programs that read the ZIP do not read what is behind it.
- **Status**: Not yet.
