# Apple disk images that are encrypted, sparse, not whole or not known as one

- **What**: Encrypted DMG images, sparse images and sparse bundles, one segment of a DMG in several, a DMG whose trailer is cut off, damaged at its mark, followed by other bytes or at the front of the file.
- **What Debar does instead**: A segment is opened as far as it goes, naming `missing-volume`, or `damaged-structure` where its trailer states a property list that does not lie in the file, and is `incomplete` with nothing detected (`specs/apple-disk-images.lazyspec.md`, "A DMG Holding Content Debar Cannot Read Is Incomplete, Naming It"). An encrypted image and a sparse one are matched as their own bytes and named `dmg-image`, with the cause `encrypted` or `not-built`. The others, and the bands of a sparse bundle, are not recognised as disk images: they are matched as their own bytes, and nothing says the image was not opened. The checksum tables of a DMG are matched as part of it, and nothing says when one is damaged.
- **Named**: `dmg-image`
- **Why**: The scanner the signatures were written for knows a DMG only by the last 512 bytes of the file.
- **Status**: Not yet.
