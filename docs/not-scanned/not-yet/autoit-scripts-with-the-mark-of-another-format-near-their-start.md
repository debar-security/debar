# AutoIt scripts with the mark of another format near their start

- **What**: A compiled AutoIt script without its program that is a file or a member of its own and has the mark of another format in its first 1,024 bytes, such as a ZIP or 7z archive's directly behind a small script. The file types take the whole for the other format, or for plain data.
- **What Debar does instead**: The file is matched as its own bytes, and an archive found inside it is still opened. The script's files are not unpacked. With nothing detected, the file is reported not wholly scanned, naming what it starts as (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). A script that lies in its program, as it does when it can run by itself, is opened.
- **Named**: `autoit-script`
- **Why**: Not built yet. Debar opens an LHA or tar archive, a DMG image and an NSIS installer that the file types take for another format, but not a script.
- **Status**: Not yet.
