# Files of most formats behind the end of another

- **What**: A file of another format that stands behind the end of an archive, document or disk image, directly or after other bytes. This concerns every format the databases' type signatures recognise only at a file's start, such as OLE2, HWP and TNEF files, files packed by COMPRESS.EXE and RAR 1.4 archives. It also concerns an LHA archive or a compiled AutoIt script behind a file of another format, and a 7z archive behind another.
- **What Debar does instead**: It is matched as part of the outer file's own bytes. It is not opened, and mostly not named, so what it holds compressed is not matched and the outer file can be `clean`. Where the outer file is itself a TNEF or HWP 3 file, a file packed by COMPRESS.EXE or a RAR 1.4 archive, the scan names the bytes that follow. What stands behind a ZIP or RAR archive has pages of its own.
- **Why**: Not built yet: [#1001](https://github.com/debar-security/debar/issues/1001).
- **Status**: Not yet. #1001.
