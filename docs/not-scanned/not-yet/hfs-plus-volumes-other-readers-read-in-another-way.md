# HFS+ volumes other readers read in another way

- **What**: What another reader finds in a damaged HFS+ volume and Debar does not, such as the content behind an empty piece in the middle of a fork, or in one of two further pieces that overlap. Also an HFS+ volume that is a file of its own, with no DMG or partition table around it: that one is matched only as its own bytes.
- **What Debar does instead**: The volume is opened and its files are scanned as Debar reads them. Debar does not yet check a volume as the format's own checker does, so it cannot tell a whole volume from one that hides content this way: every HFS+ volume it recognises is named `hfs-plus-partition`, with the cause `not-built`, and with nothing detected the file is `incomplete`, never `clean` (`specs/hfs-plus-volumes.lazyspec.md`, "What An HFS+ Volume Holds That Debar Cannot Read Is Named").
- **Named**: `hfs-plus-partition`
- **Why**: Not built yet.
- **Status**: Not yet. [#898](https://github.com/debar-security/debar/issues/898). The name goes once a volume is checked as a whole.
