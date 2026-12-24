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

## What Follows A TAR's End Is Scanned As Extra Content

- An archive ends at its first header that starts with a zero byte. What follows that end, from its first block that is not all zeros, is an object one level below the archive.
- Where a header lies further on in it, what follows from the first such header is another object, a TAR, so an archive appended to another is read.
- An entry in what follows that the end of the archive cuts short is no damage of the archive, as old writers leave what an earlier write held after the end: the archive handed on ends before that entry, and what is left of the entry's data is an object of its own. Where a header lies further on in that data, the data ends there, and what follows from that header is read the same way.
- An entry whose header holds but has no name has its data scanned as a file, and what follows it as the rest.
- Each is extra content (`extra-content`), scanned after the archive's files; an archive ended by zeros alone has none.
- The comparison report neither scans nor names it.

## A TAR Holding Data No File Was Read From Is Incomplete, Naming It

- An archive with nothing detected is `incomplete`, never `clean`, when the data of one of its entries was read into no file handed on for scanning and nothing else names it.
- The data of a long name or of extended headers names `bytes-in-use` with the cause `not-accounted-for`, unless it reads as one: a path of at most 4,095 bytes with no name in it longer than 255 and no control character, or extended records of at most 96 KiB each.
- The data of an entry of type `N`, `A`, `E` or `I` always names it.
- A file or header the end of the archive cuts short, and a size that is not written as the format defines or that the reference scanner reads otherwise, such as one in base 256, name `damaged-structure`.
- An intact archive whose files are all scanned names nothing.
- Nothing here is named in the comparison report.

## A TAR Whose Sizes Disagree Is Scanned As Each Of Them Gives Its Files

- A file's size is stated by its header, and may be stated again by the extended header before it or by one for every file after it. The files the header's size gives are scanned as the reference scanner reads them.
- A reader may take the next header to be elsewhere than the reference scanner does where an archive states a size that differs from the header's, states one for every file or before another extended header or long name, or has a link that declares a size or an extended header that declares none. From there on every block that is a header is read, wherever it lies, and past the archive's end too. The data after each header the reference scanner passes over is scanned as extra content (`extra-content`), by the header's own size and by each size stated for it.
- A block is a header there, and in what follows the end, when its checksum holds in any way a reader takes it: the sum of its bytes, signed or not, in octal wherever the digits stand in the field, in base 64 or in base 256.
- A header there, or a link anywhere, whose size is written otherwise than the format defines names `damaged-structure`.
- A size stated for an entry the end of the archive cuts short, in what follows the end, is read in the same way.
- A link that declares a size has the data after it scanned too, unless a header or nothing but zeros follows it: writers give a hard link the size of its file and no data.
- A size counts as stated wherever a line of the extended header's blocks holds a length, blanks and `size=`, though it lies past the size the extended header declares.
- A size in an extended header that is not a number, two that differ for one file, and one that is larger than what is left of the archive name `damaged-structure`, and so does a size for every file that differs from the size a header gives.
- Sizes that agree add nothing.
- The comparison report neither scans nor names any of it.

## A Sparse File In A TAR Is Named As Not Built

- An entry of type `S`, or whose extended header describes a sparse file (`GNU.sparse.`, `SCHILY.realsize` or `SUN.holesdata`), has its stored data scanned as it is, and the archive with nothing detected is `incomplete`, naming `not-built`.
- The comparison report does not name it.
