# Parts of OneNote sections saved online

- **What**: In a section handed out by OneDrive or SharePoint: a file its page only names, kept on a server; and as contents of their own a page's values shorter than 64 bytes, its texts of two-byte characters up to U+20FF, its numbers, and a list of objects an object refers to whose entries all end in a zero byte. A page that names objects the section does not hold is not named. The pieces of a part handed out in several are not joined.
- **What Debar does instead**: The files a section holds are scanned (`specs/onenote-files.lazyspec.md`). All these are matched as bytes of the section, in which they lie as they are. Pieces are scanned each by itself, and the section names `not-built`.
- **Why**: A named file holds no content of its own here; short values and such texts are no files.
- **Status**: Not planned. Decided 2026-12-23.
