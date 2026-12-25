# Password-protected ZIP, 7z, RAR and OLE2 content

- **What**: Content that needs a password: encrypted ZIP members, encrypted 7z folders and headers, encrypted RAR files and headers, and the encrypted parts of an OLE2 document.
- **What Debar does instead**: Nothing is decrypted.
  - A stored ZIP member flagged as encrypted is matched as the bytes the archive stores for it.
  - A compressed ZIP member flagged as encrypted, a deflated one for example, is decoded as if it were not encrypted. When that decoding fails, the member produces no object and nothing of it is matched on its own.
  - An archive with an encrypted header has no entry tested or scanned. In an archive with a readable header, no file of an encrypted folder is scanned, and the files of its other folders are.
  - A protected OLE2 document's streams are matched as stored.
  - An encrypted RAR file is tested and not scanned, and an archive with encrypted headers has no entry tested or scanned; either names `encrypted` among the limits reached, so the scan is not wholly scanned. A RAR 5 file whose encryption record has a version other than 0 is read as if it had no encryption record, as the reference scanner reads it: tested as not encrypted, its stored bytes scanned or its compressed data decoded; the record names no `encrypted`, and the limits any other file meets, such as `decoder`, still apply (`specs/rar-archives.lazyspec.md`, "An Encrypted RAR File Is Tested And Not Scanned").
  - For the ZIP, 7z and OLE2 content above, with nothing detected, the file is reported not wholly scanned, naming `encrypted-archive-member` or `encrypted-document` with the cause `encrypted` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Debar tries no password: reading a password database is listed as not built (`architecture-overview/ARCHITECTURE.md`, "What is not scanned").
- **Status**: Not yet. Reported; decrypting is not built.
