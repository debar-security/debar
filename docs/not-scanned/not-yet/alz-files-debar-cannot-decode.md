# ALZ files Debar cannot decode

- **What**: Encrypted files of an ALZ archive, files of a method no ALZ writer is known to use, files of an archive in several volumes that go on in another one, and files that do not decode or do not match the size and check their header lists.
- **What Debar does instead**: Each file is tested against container signatures, the archive's other files are scanned, and what decodes of a damaged file is scanned as far as the scanner whose signatures Debar supports hands it on. The archive is reported not wholly scanned, naming `encrypted`, `undecoded-compression`, `missing-volume` or `damaged-structure` (`specs/alz-archives.lazyspec.md`, "An ALZ File Debar Cannot Decode Is Named" and "A Damaged ALZ Is Never Clean"). A sound archive can be named `damaged-structure` as well: when four bytes that start a record of an EGG or of an ALZ stand by chance in a name or behind its end mark, which for random bytes happens about once in 250 million.
- **Why**: An encrypted file needs a password. A volume holds only its own part of a file.
- **Status**: Never silent. Encrypted files: with password support for the other archives.
