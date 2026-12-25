# A disk image that holds what nothing in it leads to is named as not wholly scanned

- **Debar reports**: `bytes-in-use`, with the cause `not-accounted-for`, for an ISO 9660 or a UDF image with a sector that is not one byte repeated, was scanned in none of the image's parts and is no structure Debar read, such as a file no directory lists. The image is then `incomplete` where nothing is detected.
- **The reference scanner reports**: nothing found, and no word that content was left out.
- **Settings that matter**: native mode only. The comparison report does not change.
- **Proved by**: `specs/iso-9660-images.lazyspec.md`, "What Nothing In An ISO 9660 Image Leads To Is Named", and `specs/udf-images.lazyspec.md`, "What Nothing In A UDF Image Leads To Is Named".
- **Never a false positive because**: no detection is added. An image is named only for bytes that are in it.
