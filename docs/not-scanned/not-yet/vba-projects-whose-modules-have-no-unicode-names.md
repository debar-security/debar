# VBA projects whose modules have no Unicode names

- **What**: The project text of a VBA project whose `dir` stream leaves out the optional Unicode name of a module.
- **What Debar does instead**: Each stream of the project is matched as an object of its own, with the module sources still compressed; the project's text is not written out, as the scanner whose signatures Debar supports does not write it either. With nothing detected, the file is reported not wholly scanned, naming `vba-project-without-unicode-module-names` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `vba-project-without-unicode-module-names`
- **Why**: Not built yet. A detection in that text would be one that scanner does not make, so it needs a comparison's proof first (Constitution §1).
- **Status**: Not yet. No issue.
