> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# LHA archives

What a scan finds inside an LHA or LZH archive, and how each file in it is tested, as a user of the supported signature format observes it.

## An LHA's Files Are Scanned As Objects Of Their Own

- Each file, stored (`-lh0-`, `-lz4-`, `-pm0-`) or compressed (`-lh1-`, `-lh4-` to `-lh7-`, `-lzs-`, `-lz5-`), under a header of level 0, 1, 2 or 3, is an object one level below the archive, holding the file's bytes.
- A directory, and a file of five bytes or fewer, is not an object.
- A detection in a file is reported on the file.

## Each LHA File Is Tested Against Container Signatures By Its Name, Sizes And Position

- The name tested is the folders and the file name its header gives, joined by `/`, with every byte that is not printable ASCII written as `%` and two hexadecimal digits.
- The sizes are the packed size, without the header's extensions, and the original size.
- The position counts the archive's files from 0; a directory is not tested and not counted.
- A file is tested even when it is not scanned: one compressed by an unknown method, or refused by a limit.

## An LHA File The Reference Scanner Loses Is Scanned

- A file compressed by `-lh2-`, `-lh3-`, `-lhx-`, `-pm1-`, `-pm2-` or by LHARK's own `-lh7-`, and one whose packer left out the last byte of its data, is an object of its own when the bytes decoded have the size and the CRC-16 its header lists, and leaves no finding.
- So is a file behind a damaged header, and one behind the archive's end.

## An LHA File Debar Cannot Decode Is Named

- A file compressed by any other method leaves the archive `incomplete`, never `clean`, naming `undecoded-compression` among the limits reached.
- The files after it are scanned.

## A Damaged LHA Is Never Clean

- An archive cut short at any byte of a header or of a file, one with a header that cannot be read, one whose header check is of fewer than two bytes, a file whose data does not decode or does not give the CRC-16 its header lists, and a directory with data name `damaged-structure` among the limits reached.
- An archive cut within the first six bytes of a header behind an end mark is not named: nothing of that header's file is left in it.
- The files before and after the damage are scanned, as is a file with a wrong CRC-16.
- With one byte of a header changed, inserted or deleted, or two bytes side by side changed, a detection in a file is still made or the archive is not `clean`; also in an archive that stands behind another's end mark. This holds for a file still recognised as an LHA, for which its first header's method mark must be whole and in its place.

## What An LHA Holds Beside Its Files' Own Bytes Is Scanned

- A comment, and every other header extension or field whose contents Debar does not read, is scanned.
- Bytes that are in no file and in no header are not named when they stand behind the end mark, no file follows them and they hold no method mark that one such change would make whole, with a header level behind it. What stands there in a format Debar knows is scanned or named (`specs/content-behind-an-end.lazyspec.md`).
- Bytes that a file's packed size holds behind the file's data name `bytes-in-use` with the cause `not-accounted-for`, unless they repeat one byte or are one or two behind compressed data.

## An LHA File A Limit Refuses Is Named

- A file larger than the file-size limit is not scanned and names `file-size`; the files after it are scanned.
- The scan-size limit ends the archive, and is named.
- With `memory.decoder` below the window of a file's method, the file is not decoded and `memory.decoder` is named.
