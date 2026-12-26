# Files behind a ZIP archive that stands behind another file

- **What**: A file that stands directly behind the end of a ZIP archive, where that archive itself stands behind the end of another archive or document.
- **What Debar does instead**: The ZIP archive is opened and scanned. What stands behind it is matched as part of the outer file's own bytes, and is not named, so what it holds compressed is not matched and the outer file can be `clean`. A format whose mark the type signatures look for anywhere in a file is mostly found there all the same. Behind a ZIP archive that starts the file, what follows is scanned (`specs/content-behind-an-end.lazyspec.md`).
- **Why**: Not built yet. A ZIP archive is read from its end record, and which one is its own cannot be told surely behind other bytes. Following every one costs too much work on crafted files and names regular archives that hold others.
- **Status**: Not yet. [#1071](https://github.com/debar-security/debar/issues/1071).
