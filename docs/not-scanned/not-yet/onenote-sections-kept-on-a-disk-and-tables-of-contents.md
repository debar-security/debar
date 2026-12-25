# OneNote sections kept on a disk and tables of contents

- **What**: In a section (`.one`) as the desktop program keeps it on a disk: everything but the embedded files the reference scanner reads, such as an embedded file after one that does not fit in the file, a file taken out of the section, and an object's values. And a notebook's table of contents (`.onetoc2`).
- **What Debar does instead**: The embedded files the reference scanner reads are scanned (`specs/onenote-files.lazyspec.md`). The rest is matched as bytes of the file, in which it lies as it is. With nothing detected, the file is reported not wholly scanned, naming `onenote-document`.
- **Named**: `onenote-document`
- **Why**: Not built yet: [#978](https://github.com/debar-security/debar/issues/978) for sections and [#979](https://github.com/debar-security/debar/issues/979) for tables of contents.
- **Status**: Not yet.
