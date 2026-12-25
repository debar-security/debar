# Sparse files in tar archives

- **What**: The file a sparse entry of a tar archive stands for: one of GNU tar's own type `S`, or one whose extended header describes a sparse file (GNU tar's three versions, star's and Solaris tar's).
- **What Debar does instead**: The bytes stored for it are scanned as the file, without its holes, as the reference scanner scans them. A scan with nothing detected is reported not wholly scanned, naming `not-built` (`specs/tar-archives.lazyspec.md`, "A Sparse File In A TAR Is Named As Not Built").
- **Why**: Not built yet. The holes are not put back, so a signature on the whole file, on its size or across a hole cannot match.
- **Status**: Not yet. [#948](https://github.com/debar-security/debar/issues/948).
