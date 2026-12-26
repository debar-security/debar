# BinHex data in a text

- **What**: BinHex data that starts further down a text, that of a mail message included, or in a text of UTF-16. A BinHex file is opened (`specs/binhex-files.lazyspec.md`), also one attached to a mail message and one that is all of a message's text.
- **What Debar does instead**: The text is matched as its own bytes; nothing is unpacked from the data. With nothing detected, the text is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `binhex-file`
- **Why**: Not built yet. Roadmap piece 6 lists "the other archives".
- **Status**: Not yet. Roadmap piece 6.
