# Changes an HFS+ volume's journal still holds

- **What**: The changes in the journal of an HFS+ volume that was not closed cleanly, which macOS makes to the volume before it opens it.
- **What Debar does instead**: The volume is read as it stands, and the journal as the file it is. With nothing detected, the volume is `incomplete`, naming `not-built` (`specs/hfs-plus-volumes.lazyspec.md`, "What An HFS+ Volume Holds That Debar Cannot Read Is Named").
- **Why**: Volumes in disk images are closed cleanly, and no other reader was found that makes these changes, so no comparison could prove it.
- **Status**: Not planned. Decided 2026-12-25.
