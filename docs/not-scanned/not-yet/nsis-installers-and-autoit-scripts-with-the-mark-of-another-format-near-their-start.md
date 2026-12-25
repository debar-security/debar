# NSIS installers and AutoIt scripts with the mark of another format near their start

- **What**: The data of an NSIS installer without its program, or a compiled AutoIt script without its program, that is a file or a member of its own and has the mark of another format in its first 1,024 bytes, such as a ZIP or 7z archive's directly behind a small installer. The file types take the whole for the other format, or for plain data.
- **What Debar does instead**: The file is matched as its own bytes, and an archive found inside it is still opened. The installer's or the script's files are not unpacked. With nothing detected, the file is reported not wholly scanned, naming what it starts as (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). One that lies in its program, as each of them does when it can run by itself, is opened.
- **Named**: `autoit-script`, `nsis-installer`
- **Why**: A file only Debar recognises needs a kind of its own, as RAR 4 archives found by Debar alone have.
- **Status**: Not yet.
