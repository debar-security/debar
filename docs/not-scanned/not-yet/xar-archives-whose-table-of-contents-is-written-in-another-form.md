# XAR archives whose table of contents is written in another form

- **What**: What only another reading of the table of contents would find in a XAR archive whose table is not in the plain form that `xar`, `pkgbuild`, `productsign` and `bsdtar` write, such as one with a comment, a document type or a namespace of its own. Also data in an encoding Debar does not know.
- **What Debar does instead**: The table is read as far as it can be, and every file it describes is scanned. With nothing detected, the archive is reported not wholly scanned, naming `damaged-structure` (`specs/xar-archives.lazyspec.md`, "A XAR Archive Whose Table Of Contents Is Not In The Plain Form Is Read All The Same, And Always Named"). Data in an unknown encoding is scanned as it lies and names `undecoded-compression`.
- **Why**: XML can say one thing in many ways, and the reference scanner's reading of the rare ones differs in ways that cannot all be known. A form that no known program writes is therefore never reported clean.
- **Status**: The form is widened when a program is found to write another.
