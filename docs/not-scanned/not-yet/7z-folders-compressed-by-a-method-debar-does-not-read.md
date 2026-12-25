# 7z folders compressed by a method Debar does not read

- **What**: A 7z folder that is not encrypted (see "Password-protected ZIP, 7z, RAR and OLE2 content") and is not one of these: a single copy, LZMA, LZMA2 or PPMd coder; one of them followed by the x86 or ARM branch filter; or BCJ2 with its main, call and jump streams each copy, LZMA, LZMA2 or PPMd. That leaves out other methods such as Deflate, and other filters such as Delta and the PowerPC, IA-64, SPARC, ARM Thumb and ARM64 branch filters, alone or after LZMA2.
- **What Debar does instead**: The file that starts the folder's decoding is not scanned. Each later file of that folder is cut from what was decoded before the failure, followed by zeros, and is scanned when its own check holds or it has none. The scan names `damaged-structure` among the limits reached, and with nothing detected is reported not wholly scanned (`specs/seven-zip-archives.lazyspec.md`).
- **Why**: Not built yet. [#263](https://github.com/debar-security/debar/issues/263) is where it is decided which of them to build.
- **Status**: Not yet. [#263](https://github.com/debar-security/debar/issues/263).
