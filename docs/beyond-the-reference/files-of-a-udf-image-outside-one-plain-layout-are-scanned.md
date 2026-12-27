# Files of a UDF image outside one plain layout are scanned

- **Debar reports**: the detections in every file a UDF volume lists that the reference scanner passes over: one whose entry is of the extended kind, whose bytes lie in several extents, inside its own entry or in stretches never recorded, whose name lies past its directory's first sector, a named stream, and every file of a volume with a virtual, sparing or metadata partition, of sectors of another size, or whose descriptors come in another order. Also those of a UDF volume beside an ISO 9660 one.
- **The reference scanner reports**: only the files it finds by walking the sectors forward through descriptors of one fixed order, up to the first file it cannot read; of an image that holds an ISO 9660 volume too, only what that volume lists.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content`, `limits.extra-content-work` and `memory.container-reading`, which holds the list of the files; the files are extra content (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/udf-images.lazyspec.md`, "What A UDF Image Holds Beside Those Files Is Scanned As Extra Content".
- **Never a false positive because**: the bytes scanned are those the image's own structures name as a file, and a detection in one is the detection the same file gives on its own.
