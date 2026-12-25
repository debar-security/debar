# Files an HFS+ volume compresses with LZBITMAP

- **What**: A file on an HFS+ volume whose `com.apple.decmpfs` attribute names a method other than stored, zlib, LZVN and LZFSE (1, 3, 4 and 7 to 12), such as LZBITMAP (13 and 14).
- **What Debar does instead**: The packed bytes are matched as they are. With nothing detected, the file is `incomplete`, naming `undecoded-compression` (`specs/hfs-plus-volumes.lazyspec.md`, "What An HFS+ Volume Holds That Debar Cannot Read Is Named").
- **Why**: No tool in common use writes them on HFS+.
- **Status**: Not yet. [#898](https://github.com/debar-security/debar/issues/898).
