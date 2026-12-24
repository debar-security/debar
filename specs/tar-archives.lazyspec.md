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
- Where a header whose checksum holds lies further on in it, what follows from the first such header is another object, so an archive appended to another is read.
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

## A TAR That Readers Could Take Differently Is Named And Its Other Files Are Scanned

- GNU tar, bsdtar, 7-Zip, busybox, and the readers of Go, Python and Java take most headers alike, and then an archive names nothing for how it is written. Where they could take one otherwise than the reference scanner does, it names `damaged-structure`, whether or not anything is found in it.
- They take alike: a checksum or size in octal after any spaces, ended by a space, a zero byte or its field, the checksum followed by nothing but those; a size left empty; a folder that declares a size; and a link that declares one, as old writers give it that of its file, where a header or zeros follow.
- They do not take alike:
  - a checksum or size written otherwise;
  - a size stated again and not alike, for every file, before another extended header or long name, or as something that is no number, wherever a line of the extended header's blocks holds a length, blanks and `size=`;
  - an extended header or long name that declares no data;
  - an entry that holds data and whose name, long name or extended path ends in a slash, or that has a prefix and no name;
  - a size on a device, a pipe or a volume's label, on a link that other data follows, and on a hard link with the POSIX mark that comes after an extended header or has another version than `00`.
- A header whose name could start a file of another kind, which holds a sign no path needs, `MZ` or a CPIO's mark at its start, or bytes after its end, is not taken for one where only its place says so: after a link that declares a size, or first in what follows the archive's end.
- From the first header they could take otherwise, and from a link or folder that declares a size, on, every block that is a header is read, wherever it lies and past the archive's end too. The data after each header the reference scanner passes over is scanned as extra content (`extra-content`), by the header's own size and by each size stated for it.
- What follows the end is held to the same rules, up to an entry the end cuts short.
- The comparison report neither scans nor names any of it.

## A Sparse File In A TAR Is Named As Not Built

- An entry of type `S`, or whose extended header describes a sparse file (`GNU.sparse.`, `SCHILY.realsize` or `SUN.holesdata`), has its stored data scanned as it is, and the archive with nothing detected is `incomplete`, naming `not-built`.
- The comparison report does not name it.
