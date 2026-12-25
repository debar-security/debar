# RAR files continued in another volume

- **What**: A file in a RAR archive marked as a volume that continues into the next volume, or that continues from an earlier one.
- **What Debar does instead**: Its header is tested against container signatures, its content is not scanned, and the scan names `missing-volume` among the limits reached, so it is not wholly scanned (`specs/rar-archives.lazyspec.md`, "A RAR Split Across Volumes Is Read As The One Volume Scanned"). The entries after it are scanned, as extra content where the reference scanner stops (`docs/beyond-the-reference.md`, "RAR entries after one that continues into a missing volume are scanned"), except after a file a size limit refuses ("RAR content beyond the reference no comparison proves yet").
- **Why**: A scan sees one file; the other volumes are not in it.
- **Status**: Not scanned; a scan of one file cannot hold the other volumes.
