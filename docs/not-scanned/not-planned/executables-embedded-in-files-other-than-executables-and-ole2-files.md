# Executables embedded in files other than executables and OLE2 files

- **What**: A Windows executable lying in the bytes of a ZIP or any other kind of file that is neither an executable nor an OLE2 file, outside the files that object holds, and one inside an executable that was itself found at an offset in another file.
- **What Debar does instead**: The holding object is scanned and the executable's bytes are matched as part of it; the executable is not an object of its own, is not named and counts against no limit. A ZIP's members are still each scanned as objects of their own, and an executable inside one is found there. An executable found after the start of an executable or an OLE2 file is an object of its own (`specs/nested-objects.lazyspec.md`, "A Windows Executable Found Inside Another File Is Scanned As An Object Of Its Own").
- **Why**: Not planned. The reference scanner does not search these objects' bytes for executables either, so no signature observes such an executable as an object and no detection it makes is lost; searching them would add detections beyond the reference.
- **Status**: Not planned. Decided 2026-12-17.
