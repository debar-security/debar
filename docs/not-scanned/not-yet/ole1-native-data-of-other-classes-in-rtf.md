# OLE1 native data of other classes in RTF

- **What**: The native data of an OLE1 object embedded in an RTF document whose class is not `Package` and whose native data does not start as a compound file, such as an equation.
- **What Debar does instead**: The native data is read as a package, as the scanner whose signatures Debar supports reads it, so any file found that way is scanned. The rest of the native data is not read as its own class, and the scan names `not-built`, so a scan with nothing detected is reported not wholly scanned (`specs/rtf-documents.lazyspec.md`, "An RTF Document's Embedded Objects Are Scanned As Objects Of Their Own").
- **Why**: Not built yet. [#317](https://github.com/debar-security/debar/issues/317) builds it.
- **Status**: Not yet. [#317](https://github.com/debar-security/debar/issues/317).
