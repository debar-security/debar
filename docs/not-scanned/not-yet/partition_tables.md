# Partition tables

- **What**: Partition tables (MBR, GPT and APM), in a disk image or inside a DMG.
- **What Debar does instead**: The image is matched as its own bytes; no file in it is read. Its mark counts wherever in a file it lies. It is named whatever other format the file starts as: a program, picture, document, archive or text whose first bytes leave room for it is scanned as what it starts as, and names it too. An MBR partition table with an entry that does not hold together, such as a partition that ends past the file's end, is not recognised. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `apple-partition-map`, `gpt-partition-table`, `mbr-partition-table`
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
