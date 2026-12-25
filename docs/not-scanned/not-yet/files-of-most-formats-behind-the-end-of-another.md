# Files of most formats behind the end of another

- **What**: A file of another format that stands behind the end of an archive, document or disk image, directly or after other bytes, where the databases' type signatures recognise that format only at a file's start: an OLE2, HWP or TNEF file, a file packed by COMPRESS.EXE or a RAR 1.4 archive. The same holds for an LHA archive, for a compiled AutoIt script behind most formats, and for a 7z archive behind another.
- **What Debar does instead**: It is matched as part of the outer file's own bytes. It is not opened, and mostly not named, so what it holds compressed is not matched and the outer file can be `clean`. Behind a TNEF or HWP 3 file, a file packed by COMPRESS.EXE and a RAR 1.4 archive the scan names the bytes that follow.
- **Why**: Not built yet: [#1001](https://github.com/debar-security/debar/issues/1001).
- **Status**: Not yet. #1001.
