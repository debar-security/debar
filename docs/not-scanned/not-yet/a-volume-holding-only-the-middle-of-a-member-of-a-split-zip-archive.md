# A volume holding only the middle of a member of a split ZIP archive

- **What**: A file that is one volume of a split ZIP archive and holds only a stretch from inside one member's data: no header starts in it and no directory ends it.
- **What Debar does instead**: The file is matched as its own bytes. Nothing in it says it is part of an archive, so nothing is named, and an otherwise complete scan with nothing detected reports nothing found. The first volume, any volume a member starts in and the last one are named `damaged-structure` (`specs/zip-archives.lazyspec.md`, "An Archive Found Inside Another File And Not Opened Is Named").
- **Why**: Compressed or encrypted bytes with no header around them cannot be told from any other data.
- **Status**: Not planned. Join the volumes and scan the whole archive.
