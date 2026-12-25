# What follows a RAR archive's end block

- **What**: Bytes after the end block of a RAR archive, a second whole archive among them.
- **What Debar does instead**: They are matched as part of the file's own bytes, and nothing in them is opened or named (`specs/rar-archives.lazyspec.md`, "A RAR Archive Holding Data No File Was Read From Is Incomplete, Naming It").
- **Why**: The archive ends at its end block. RAR's own programs and 7-Zip open the first archive only, so a file there reaches no one who opens the archive.
- **Status**: Not planned.
