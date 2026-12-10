> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Image fuzzy hashes

What a scan does with a picture that a loaded image fuzzy hash signature (`fuzzy_img#`) could test, as a user of the supported signature format observes it. PNG and GIF pictures are fingerprinted; JPEG, TIFF and BMP pictures are not yet.

## An Image's Fuzzy Hash Is Matched By The Signatures That Test It

- A PNG or GIF file is detected by a logical signature whose image fuzzy hash subsignature carries the hash the reference scanner computes for it, whatever the PNG's colour type, depth or interlacing.
- The same picture inside a ZIP archive is detected the same way.
- A picture whose hash differs is not detected by it.

## An Image Is Hashed From Its First Picture Whatever Follows It

- An animated GIF gives the hash of its first frame, not of a later one.
- A PNG or GIF followed by bytes that are not part of it gives the hash it gives alone.

## An Image's Hash Is The Same On Every Platform

- The PNG and GIF of these requirements give the same hashes, the reference scanner's, on x86_64 and on arm64.

## An Image Is Hashed Only When Its Bytes Are A Format It Is Typed As

- A file typed as a GIF whose mark is neither `GIF87a` nor `GIF89a` gets no hash and no `not-scanned` finding.

## A Damaged Image Gives The Hash Of What Decodes, Or None

- A PNG cut short inside its picture data, a PNG ending right after its picture data, and a GIF cut short inside its first frame get no hash.

## An Image Debar Does Not Hash Leaves Its File Not Wholly Scanned

- A file with no detection holding a picture that a loaded signature could test and that gets no hash is `incomplete`, never `clean`.
- Its result names the picture in a `not-scanned` finding with `what` `fact` and `fact` `picture-fingerprint`, and `cause`: `damage` for a damaged PNG or GIF, `unsupported` for a picture over 512 MiB decoded, and `not-built` for a JPEG, TIFF or BMP picture.

## An Image Is Decoded Only When A Loaded Signature Tests Its Hash

- With no image fuzzy hash signature loaded, a damaged PNG leaves its file `clean`, with no `not-scanned` finding.

## A Picture Larger Than memory.picture Allows Is Not Decoded, And The Setting Is Named

- A picture whose decoding needs more memory than `memory.picture` allows gets no hash, and its file is `incomplete`, naming `memory.picture` among the limits reached.

## matching.picture-hashes Off Decodes No Picture And Names Each One

- With `matching.picture-hashes` off, a picture a loaded signature could test gets no hash, and its file is `incomplete`.
- Its result names the picture in a `not-scanned` finding with `what` `fact`, `fact` `picture-fingerprint`, `cause` `setting` and `setting` `matching.picture-hashes`.
