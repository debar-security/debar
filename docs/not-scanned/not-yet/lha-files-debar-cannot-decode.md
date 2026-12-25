# LHA files Debar cannot decode

- **What**: Files of an LHA or LZH archive compressed by a method no public description covers (any but `-lh0-` to `-lh7-`, `-lhx-`, `-lzs-`, `-lz4-`, `-lz5-` and `-pm0-` to `-pm2-`), and files whose data does not decode or does not give the size and CRC-16 their header lists. Some `-pm2-` files of real archives are among these: what the public description of the method decodes them to fails their CRC-16.
- **What Debar does instead**: Each file is tested against container signatures and the archive's other files are scanned, those behind a damaged header among them. A file that decodes to its listed size is scanned whatever its CRC-16, when the scanner whose signatures Debar supports scans it. The archive is reported not wholly scanned, naming `undecoded-compression` or `damaged-structure` (`specs/lha-archives.lazyspec.md`). A file name of more than 65,535 bytes, which only a level 3 header can hold, is cut there for container signatures, and the archive names `damaged-structure`.
- **Why**: No packer in use is known to write another method.
- **Status**: Never silent.
