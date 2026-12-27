# Files of an ISO 9660 image its two main trees do not give whole are scanned

- **Debar reports**: the detections in the El Torito boot images of an ISO 9660 image, in a file of several extents joined, in a file stored interleaved, in a file packed by zisofs as it unpacks, in the files of a later descriptor's tree, a path table's directory, an earlier session or a directory record left after others were removed, and in the files after one that lies past the end of the image, with what is left of that one.
- **The reference scanner reports**: only what the files of the primary and the first Joliet tree give, each extent as a file of its own, up to the first file it cannot read whole.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content`, `limits.extra-content-work` and `memory.container-reading`, which holds the list of the files; the files are extra content (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/iso-9660-images.lazyspec.md`, "What An ISO 9660 Image Holds Beside Its Two Main Trees Is Scanned As Extra Content".
- **Never a false positive because**: the bytes scanned are those the image's own structures name as a file, and a detection in one is the detection the same file gives on its own.
