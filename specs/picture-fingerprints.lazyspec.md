> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Picture fingerprints

What a scan does with a picture that a loaded signature's picture fingerprint subsignature (`fuzzy_img#`) could test, as a user of the supported signature format observes it. PNG, GIF, JPEG, BMP and TIFF pictures are fingerprinted.

## A Picture's Fingerprint Is Matched By The Signatures That Test It

- A PNG, GIF, JPEG, BMP or TIFF file is detected by a logical signature whose picture fingerprint subsignature carries the fingerprint the reference scanner computes for it.
- The same picture inside a ZIP archive is detected the same way.
- A signature for any target (`Target:0`) detects it as one for pictures (`Target:5`) does.
- A picture whose fingerprint differs is not detected by it.

## Every Picture The Reference Fingerprints Is Fingerprinted At The Default Settings, Or Names memory.picture-or-script

- At the default settings, each PNG and GIF the reference scanner fingerprints gets the same fingerprint, and each it does not fingerprint gets none: every PNG colour type and depth, interlaced or not, with a palette with or without transparency, with one or two colour profiles, cut short or ending after its data; and every GIF87a and GIF89a, interlaced or not, with a transparent colour, a frame smaller than or past its screen, indices past its palette, cut short, animated or followed by other bytes; and every JPEG, baseline or progressive, grey, colour at each sampling of its components, or of four components with or without an Adobe colour transform, with restart markers, with its components in separate scans, of 100 scans, cut short, without its end marker, with corrupt entropy data or followed by other bytes; and every BMP of each header, bit count and compression, with a palette of any size or indices past it, with bit fields of any width, stored top row first, coded in runs with deltas, literals and runs past a row's end, with its pixels at any offset, cut short, or followed by other bytes; and every TIFF of either byte order, grey, RGB, CMYK or with alpha, of 1, 8 or 16 bits or of 32-bit floats, uncompressed or compressed as PackBits, LZW, Deflate, Group 4 or JPEG with or without shared tables, with a predictor, in strips or tiles cropped by the picture's edge, of every colour, compression, layout and size the reference does not read, at and past the reference's size bounds, or damaged in its header, directory, values or data.
- One that needs more memory than the default `memory.picture-or-script` of 576 MiB gets none, and its file is `incomplete`, naming `memory.picture-or-script`, until the setting is raised: a progressive JPEG of more than about 94 megapixels at 4:4:4 or 141 at 4:2:2, or a JPEG of more than about 66 megapixels whose components arrive in separate scans. So does a TIFF with an entry of more than about 7,500,000 values.
- An A4 page scanned at 1200 dpi, 9,921 by 14,031 pixels, saved as a progressive JPEG, gets one at the default at 4:2:0, and at 4:4:4 only with `memory.picture-or-script` at 1 GiB.

## A Picture Is Fingerprinted From Its First Frame Whatever Follows It

- An animated GIF gives the fingerprint of its first frame, not of a later one.
- A PNG or GIF followed by bytes that are not part of it gives the fingerprint it gives alone.

## A Picture's Fingerprint Is The Same On Every Platform

- The PNG, GIF, JPEG, BMP and TIFF of these requirements give the same fingerprints, the reference scanner's, on x86_64 and on arm64.

## A Picture Is Fingerprinted Only When Its Bytes Are A Format It Is Typed As

- A file typed as a GIF whose mark is neither `GIF87a` nor `GIF89a` gets no fingerprint and no `not-scanned` finding.

## A Damaged Picture Gives The Fingerprint Of What Decodes, Or None

- A PNG cut short inside its picture data, a PNG ending right after its picture data, and a GIF cut short inside its first frame get no fingerprint.
- A JPEG cut short, without its end marker or with corrupt entropy data gets the fingerprint of what decodes, the rows it lacks grey.
- A progressive JPEG of 100 scans gets a fingerprint, and one of 101 none.
- A JPEG whose decoder fails, or panics, gets none.
- A picture whose decoder panics writes nothing to standard error, and its scan ends as for any other damaged picture.
- A BMP cut short in its headers, palette or pixels, or whose runs or deltas leave its picture, gets none; one whose runs end early gets the fingerprint of its picture with the pixels left black.
- A TIFF cut short in its header, directory or data, or whose PackBits, LZW, Deflate, Group 4 or JPEG data is corrupt, gets none; so does one whose Deflate data codes its distances with a single code longer than one bit.

## A Picture Debar Does Not Fingerprint Leaves Its File Not Wholly Scanned

- A file with no detection holding a picture that a loaded signature could test and that gets no fingerprint is `incomplete`, never `clean`.
- Its result names the picture in a `not-scanned` finding with `what` `fact` and `fact` `picture-fingerprint`, and `cause`: `damage` for a damaged PNG, GIF, JPEG, BMP or TIFF, `unsupported` for a picture over 512 MiB decoded, a 12-bit, arithmetic-coded or lossless JPEG, or a BMP wider than 65,535 pixels, taller than 65,535 pixels unless stored top row first, compressed as JPEG, PNG or CMYK or with a header of a size the reference does not read, or a TIFF of a colour, sample format, plane layout or compression the reference does not read or past one of its size bounds.
- A picture over 512 MiB decoded is refused from its header, and a damaged PNG or GIF is charged only for the rows it decodes, so the rest of a file holding several of either is still scanned and detected.
- A JPEG is charged before it is decoded for all the work its header and length allow, and may be charged more as its scans are read, for the symbols and the coefficient places its decoder goes over in them, so one whose charge passes what is left of the scan work leaves its file `incomplete` with a `not-scanned` finding naming `limits.scan-work`, even where it would decode in less.

## A Picture Is Decoded Only When A Loaded Signature Tests Its Fingerprint

- With no picture fingerprint subsignature loaded, a damaged PNG leaves its file `clean`, with no `not-scanned` finding.

## A Picture Larger Than memory.picture-or-script Allows Is Not Decoded, And The Setting Is Named

- A picture whose decoding needs more memory than `memory.picture-or-script` allows gets no fingerprint, and its file is `incomplete`, naming `memory.picture-or-script` among the limits reached.
- Inside a 7z archive whose PPMd model takes 256 MiB, it may hold about 192 MiB less than `memory.picture-or-script`; inside one whose model takes 64 MiB, nearly all of it. It never gets less than what matching one object may hold, or the setting where that is less, however much the archive's decoder holds.

## A Streamed Picture Holds Memory For Its Width, Not Its Height

- A PNG that is not interlaced, a BMP not coded in runs, or a TIFF of many strips, is fingerprinted within a `memory.picture-or-script` far smaller than its decoded picture, however many rows it has.
- An interlaced PNG, a BMP coded in runs, or a TIFF in one strip, of the same size is not, since all its rows are held.

## A Baseline JPEG Of One Scan Holds Memory For A Row Of Its Blocks, Not Its Picture

- A baseline JPEG whose first scan holds every component, grey, colour with its luma sampled once or twice each way, or of four components, is fingerprinted within a `memory.picture-or-script` far smaller than its decoded picture, however many rows it has.
- A progressive JPEG of the same size is not, since every component's coefficients are held, nor is a baseline one whose components arrive in separate scans, since its whole picture is held beside them.

## matching.picture-hashes Off Decodes No Picture And Names The Pictures Left

- With `matching.picture-hashes` off, a picture a loaded signature could test gets no fingerprint, and its file is `incomplete`.
- Its result names the pictures left, whether the file is one or holds them at any depth, in a `not-scanned` finding with `what` `fact`, `fact` `picture-fingerprint`, `cause` `setting` and `setting` `matching.picture-hashes`.

## Decoding A Picture Never Costs More Than Twice What It Is Charged

- The instructions spent fingerprinting a picture are at most twice the work units it is charged to `limits.scan-work`, at the 35 instructions a unit stands for.
- This holds for pictures whose bytes do work without giving pixels: a GIF whose first frame is clear codes in one-byte sub-blocks, a GIF with a comment of one-byte sub-blocks before its first frame, and a PNG with many empty chunks or text chunks before its picture data.
- This holds for JPEGs declaring a large picture in a few bytes, of 100 progressive scans, of many scans each a few bytes, or with a restart marker after every block.
- This holds for JPEGs with many segments of any kind, before their first scan or between two scans, and for a JPEG strip of a TIFF with such segments, at any number of them.
- This holds for BMPs declaring a large picture in a few bytes, stored bottom row first, and coded in runs of many deltas or literals.
- This holds for TIFFs declaring a large picture in a few bytes, of many one-row strips, of strips sharing one Deflate stream or one JPEG, of one-row JPEG strips, of a JPEG strip declaring a second, larger frame, of LZW data of clear codes, of PackBits data of no-ops, with a long value list or many directory entries.
