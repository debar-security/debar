# What the reference scanner passes over in an HFS+ volume is scanned

- **Debar reports**: the detections in files compressed with LZVN or LZFSE, or stored by the same means; in the part of a fork beyond its first eight pieces; in extended attributes and the text of symbolic links; in the files after one that cannot be read; in bytes behind the end of a file, beside the volume's header, in the parts of the volume's own files that hold nothing of the volume, or behind the volume, unless they are one byte repeated; in what a compressed file's attribute holds beside content that lies in its resource fork; in a volume of any version or size of a block that bears the mark of HFS+, or whose spare header alone is whole; and in an HFS+ volume wrapped in an HFS one.
- **The reference scanner reports**: only the forks of regular files, by their first eight pieces, and what files compressed with zlib unpack to, up to the first that cannot be read.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/hfs-plus-volumes.lazyspec.md`, "What The Reference Scanner Passes Over In An HFS+ Volume Is Scanned Too".
- **Never a false positive because**: every detection is a signature's own, in bytes the volume's own catalog and attributes say a file holds, as macOS would read them, or in bytes that lie in the volume beside them.
