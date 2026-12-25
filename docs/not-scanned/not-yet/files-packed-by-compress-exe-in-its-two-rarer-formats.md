# Files packed by COMPRESS.EXE in its two rarer formats

- **What**: Files of the format QuickBASIC's installer used, which start with `SZ` and a space, and files of the later KWAJ format, which start with `KWAJ`.
- **What Debar does instead**: The file is matched as its own bytes; nothing is unpacked from it, and it is not named, because no signature database gives such a file a type of its own. The common format, `SZDD`, is unpacked (`specs/szdd-files.lazyspec.md`).
- **Why**: Not built.
- **Status**: Not yet. No roadmap piece plans it.
