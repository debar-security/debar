# Btrfs volumes

- **What**: Btrfs volumes, in a disk image or inside a DMG.
- **What Debar does instead**: The image is matched as its own bytes; no file in it is read. Its mark counts only at its place in a volume that starts the file. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `btrfs-volume`
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
