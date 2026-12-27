# Self-extracting archives of no named format

- **What**: Files a database's type rules call self-extracting without naming the archive's format.
- **What Debar does instead**: The file is matched as its own bytes; nothing is unpacked from it. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `self-extracting-archive`
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
