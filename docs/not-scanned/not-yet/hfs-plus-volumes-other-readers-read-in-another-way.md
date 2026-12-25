# HFS+ volumes other readers read in another way

- **What**: What another reader finds in a damaged HFS+ volume and Debar does not, such as the content behind an empty piece in the middle of a fork, or in one of two further pieces that overlap. Also a volume with hard links to folders, as backups of macOS hold them, and an HFS+ volume that is a file of its own, with no DMG or partition table around it: that one is matched only as its own bytes.
- **What Debar does instead**: The volume is opened and its files are scanned as Debar reads them. A volume that contradicts itself names `damaged-structure`, and one with hard links to folders names `not-built`, so with nothing detected the file is `incomplete`, never `clean` (`specs/hfs-plus-volumes.lazyspec.md`, "What An HFS+ Volume Holds That Debar Cannot Read Is Named"). A volume that is a file of its own names `hfs-plus-partition`, with the cause `not-built`.
- **Named**: `hfs-plus-partition`
- **Why**: A damaged volume has no one reading that is right. Hard links to folders are not built yet.
- **Status**: Not yet.
