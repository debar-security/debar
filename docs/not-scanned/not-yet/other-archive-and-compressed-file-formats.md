# Other archive and compressed-file formats

- **What**: ALZ, EGG, XAR, CHM, BinHex and SIS files, and a BinHex file in a mail message's text.
- **What Debar does instead**: The file is matched as its own bytes; nothing is unpacked from it. With nothing detected, the file is reported not wholly scanned, naming the format, such as `xar-archive` or `chm-file` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). So is an EGG self-extractor found inside another file.
- **Why**: Not built yet. Roadmap piece 6 lists "the other archives".
- **Status**: Not yet. Roadmap piece 6.
