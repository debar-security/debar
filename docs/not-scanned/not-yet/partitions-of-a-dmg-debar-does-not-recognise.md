# Partitions of a DMG Debar does not recognise

- **What**: A partition of a DMG that holds a file system or other content Debar has no name for, an old Apple disk driver included.
- **What Debar does instead**: The partition is matched as its own bytes; no file in it is read. With nothing detected, the DMG is reported not wholly scanned, naming `partition`, unless the partition is 1,536 bytes or shorter, free space or a piece of a partition map. So is one of a disk image outside a DMG, where nothing else names the disk's partition table (`specs/partition-tables.lazyspec.md`, "A Partition Table Is Named Unless Every Reader Reads The Disk Alike") (`specs/apple-disk-images.lazyspec.md`, "A Partition Of A DMG Debar Does Not Recognise Is Named").
- **Named**: `partition`
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
