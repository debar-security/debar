# LHA archives the file types do not recognise

- **What**: An archive whose first file is compressed by `-pm1-` or `-pm2-`, an LHA archive that stands behind other bytes, such as an LHA self-extractor, one whose first header's method mark is damaged, and one with the mark of another format in its first 1,024 bytes that the file types put before LHA's, such as a stored ZIP file's or a stored NSIS installer's.
- **What Debar does instead**: The file is matched as its own bytes and nothing is unpacked from it as an LHA, as in the scanner whose signatures Debar supports: its file-type database does not recognise any of them. A ZIP file found inside is still opened. A file that starts with an LHA header and that Debar takes for plain binary data, or for the format of a mark behind that header, as it does the first of these and the last, is reported not wholly scanned when nothing is detected, naming `lha-archive` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). Nothing names the others.
- **Named**: `lha-archive`
- **Why**: A file only Debar recognises needs a kind of its own, as RAR 4 archives found by Debar alone have.
- **Status**: Not yet. Roadmap piece 6.
