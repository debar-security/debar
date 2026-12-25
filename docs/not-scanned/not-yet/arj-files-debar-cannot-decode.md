# ARJ files Debar cannot decode

- **What**: Encrypted ("garbled") files of an ARJ archive, files compressed by a method other than 0 to 4, files that go on in another volume, and files whose content does not decode or does not match the size and check their header lists. Also what an ARJ behind a program holds past the place where the reference scanner ends it.
- **What Debar does instead**: Each file the reference scanner reads is tested against container signatures, the archive's other files are scanned, and what decodes of a damaged file is scanned as far as the scanner whose signatures Debar supports hands it on. The archive is reported not wholly scanned, naming `encrypted`, `undecoded-compression`, `missing-volume` or `damaged-structure`, or `arj-archive` with the cause `damage` for an archive behind a program (`specs/arj-archives.lazyspec.md`).
- **Why**: An encrypted file needs a password. No ARJ release is known to write another method. A volume holds only its own part of a file.
- **Status**: Never silent. Encrypted files: with password support for the other archives.
