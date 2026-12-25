# RAR comments the reference scanner drops

- **What**: A RAR archive comment whose data fails its CRC-32 or RAR 1.4 checksum, one in an archive whose headers up to and including its first file header fail theirs, and one its own header refuses, such as a RAR 5 comment of a method above 5: a RAR 5 comment is decoded only for methods up to 5, though a file of method 6 or 7 is decoded.
- **What Debar does instead**: The comment is not scanned, as the reference scanner does not scan it, whatever the settings, and the scan names `damaged-structure` among the limits reached, so it is not wholly scanned (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan"). Only a comparison report asked for it with `--unproved-extra-content` scans it.
- **Why**: No independent extractor shows such a comment to be in the file, so no comparison can prove a detection in it beyond the reference's (Constitution §1).
- **Status**: Not scanned until such a proof exists.
