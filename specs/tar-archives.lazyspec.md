> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# TAR archives

What a scan finds inside a TAR archive, and how each entry is tested, as a user of the supported signature format observes it.

## A TAR's Files Are Scanned As Objects Of Their Own

- Each regular file, and each entry of an unknown type, is an object one level below the archive, holding the bytes its header declares.
- Directories, links and devices are not objects, and neither are long names or extended headers.
- A detection in a file is reported on the file.

## Each TAR Entry Is Tested Against Container Signatures By Its Name, Size And Position

- The name tested is the first 100 bytes of the header, to its first zero byte.
- Both sizes tested are the size the header declares, and the position counts files from 1.
- The container tested is the archive, of its own kind.

## A TAR Header Whose Checksum Is Wrong Is Passed Over

- The block after it is read as the next header.
- `damaged-structure` is named among the limits reached, so a TAR holding one with nothing detected is not wholly scanned.

## A Standard TAR Stops At A Header Without Its Magic

- The files before that header are still scanned.

## A TAR File Cut Short By The End Of The Archive Is Scanned With Zeros After It

- The file holds the bytes the archive still has, then zeros, at most 512, up to its declared size.

## A TAR File Over A Size Limit Is Cut To The Whole 512-Byte Blocks Within It

- A file larger than the file-size limit, or than what remains of the scan-size limit, is cut to the blocks that fit, and those bytes are scanned.
- The limit is reported when limit alerts are asked for.

## A File Starting With A TAR Header Without The Standard Magic Is Typed As An Old TAR

- A header whose checksum holds makes binary data an old TAR, and its files are scanned.
