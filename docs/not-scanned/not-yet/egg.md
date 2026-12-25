# EGG archives

- **What**: EGG archives, and EGG self-extractors found inside another file.
- **What Debar does instead**: The file is matched as its own bytes; nothing is unpacked from it. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `egg-archive`
- **Why**: Not built yet. Roadmap piece 6 lists "the other archives".
- **Status**: Not yet. Roadmap piece 6.
