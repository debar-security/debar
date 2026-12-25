# EGG self-extractors no type signature names

- **What**: The EGG archive in a self-extracting program, unless a type signature in use names it (`CL_TYPE_EGGSFX`). The official signatures hold no such one.
- **What Debar does instead**: The program is matched as its own bytes; the archive is neither opened nor named. With such a type signature the archive is opened (`specs/egg-archives.lazyspec.md`, "An EGG Inside A Program Is Opened Where A Type Signature Names It").
- **Why**: Debar finds archives inside programs by the type signatures, as the scanner whose signatures Debar supports does.
- **Status**: Not yet.
