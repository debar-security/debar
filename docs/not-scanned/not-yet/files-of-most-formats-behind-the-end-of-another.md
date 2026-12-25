# Files of most formats behind the end of another

- **What**: A file of another format that stands behind the end of an archive, document or disk image, directly or after other bytes. This concerns every format the databases' type signatures recognise only at a file's start, such as OLE2, HWP and TNEF files, files packed by COMPRESS.EXE and RAR 1.4 archives. It also concerns an LHA archive or a compiled AutoIt script behind a file of another format, and a 7z archive behind another.
- **What Debar does instead**: It is matched as part of the outer file's own bytes. It is not opened, and mostly not named, so what it holds compressed is not matched and the outer file can be `clean`. Some outer files have the bytes that follow them named, among them TNEF and HWP 3 files, files packed by COMPRESS.EXE, RAR 1.4 archives, and gzip and xz files. Two pages tell more of single outer formats: `docs/not-scanned/not-yet/what-lies-behind-the-end-of-a-zip-archive.md` and `docs/not-scanned/not-yet/what-follows-a-rar-archives-end-block.md`.
- **Why**: Not built yet: [#1001](https://github.com/debar-security/debar/issues/1001).
- **Status**: Not yet. #1001.
