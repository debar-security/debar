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

- An archive ends at its first header that starts with a zero byte. What follows that end, from its first block that is not all zeros, is an object one level below the archive. An ISO 9660 or UDF image or an HFS+ volume there begins at its own start, the zeros before its first mark included.
- Where blocks that are no header lie between the archive's last entry and that end, as when something follows an archive without its closing zeros, what follows begins at the first of them. Where they come after a damaged header that has the mark of a tar, it begins behind that header, whether or not a sound one came before. This holds too for a tar behind another's end.
- Where a header whose checksum holds lies further on in it, what follows from the first such header is another object, so an archive appended to another is read.
- An entry in what follows that the end of the archive cuts short is no damage of the archive, as old writers leave what an earlier write held after the end: the archive handed on ends before that entry, and what is left of the entry's data is an object of its own. Where a header lies further on in that data, the data ends there, and what follows from that header is read the same way.
- An entry whose header holds but has no name has its data scanned as a file, and what follows it as the rest. The archive names `damaged-structure`, as only a folder with a prefix has no name in a known form.
- Each is extra content (`extra-content`), scanned after the archive's files; an archive ended by zeros alone has none.
- The comparison report neither scans nor names it.

## A TAR Holding Data No File Was Read From Is Incomplete, Naming It

- An archive with nothing detected is `incomplete`, never `clean`, when the data of one of its entries was read into no file handed on for scanning and nothing else names it.
- A file or header the end of the archive cuts short, and a size that is not written as the format defines or that the reference scanner reads otherwise, such as one in base 256, name `damaged-structure`.
- An intact archive whose files are all scanned names nothing.
- A file typed as a TAR that is shorter than one 512-byte header and does not have the standard magic, such as a short text that starts with `[aliases]`, holds no file and names nothing.
- Nothing here is named in the comparison report.

## A TAR With A Header In No Known Form Is Named And Its Other Files Are Scanned

- Programs do not read every header alike, so an archive can give one of them a file another does not see. A header is known only when every byte of it is in a form that ordinary archives have, as measured in those of GNU tar, bsdtar, star, pax, busybox, 7-Zip, and of Python, Go, Java, Perl, Ruby, JavaScript, Haskell and Erlang, old and new. An archive with any other header names `damaged-structure`, whether or not anything is found in it.
- The known forms of the fields:
  - a name, a link's name, an owner's name and a prefix are text, then zero bytes. A link's name stands only in a link, a long name or an extended header; a file may hold there the digest that Alpine's packager writes. Only a folder has no name, and then it has a prefix. A name says nothing of damage by the characters in it.
  - the checksum, the size, the mode and a device's numbers are octal digits after any spaces, with nothing but spaces and zero bytes after them. The checksum is the sum of the bytes taken as unsigned. The size is given; it is left empty only in a volume's label. None of them is spaces alone, but for an owner's number of seven spaces and a zero byte. An owner's number and the time may also be in base 256, the first within 32 bits and the second within 64.
  - the mark is none, GNU's, that of POSIX with version `00` or with zeros after it or after a space, or that of old star at the header's end. What follows it is as the writers of that mark leave it, and zeros elsewhere.
- The known types, each under the marks it was measured with: a file (`0`, a zero byte, `7`), a link (`1`, `2`), a device, a folder, a pipe (`3` to `6`), GNU's folder list, sparse file, volume label, long name and long link (`D`, `S`, `V`, `L`, `K`), and extended headers (`x`, `X`, `g`).
- What an entry holds is known too:
  - a file with data is not named as a folder by its long name or its extended path, nor by its header where no long name stands in for that; one of type zero is not so named whatever stands before it, nor is a long name or a long link;
  - a folder's list is names, each after the letter GNU tar gives it and before a zero byte, and zeros after the last, and none of its blocks reads as a header with data by its numbers alone;
  - an entry of another type has no data. A hard link and a folder of old writers may still declare a size, where zeros or a header follow;
  - a long name is a path of at most 4,095 bytes with no name in it longer than 255 and no control character, with at most one zero byte after it;
  - extended headers are whole records of at most 96 KiB each, with keys that readers know, or in capitals a maker's name whose keys none of them knows, as POSIX leaves to makers, a path that is not empty and holds no end of line, and a size that is the header's own. One for every file gives no path and no size;
  - before a file stand at most one long name, one long link and one extended header after them, and any for every file before all of those. A file follows them.
- From the first header that is not known, every block that is a header is read, wherever it lies and past the archive's end too. The data after each header the reference scanner passes over is scanned as extra content (`extra-content`), by the header's own size and by each size stated for it.
- From a hard link or folder that declares a size, headers are read the same way, and one of them that is not known names the archive.
- The first header of what follows the end is held to the same forms. Where it is known, what follows is read as a tar whatever its name begins with, so tars joined to one another name nothing.
- The comparison report neither scans nor names any of it.

## A Sparse File In A TAR Is Named As Not Built

- An entry of type `S`, or whose extended header describes a sparse file (`GNU.sparse.`, `SCHILY.realsize` or `SUN.holesdata`), has its stored data scanned as it is, and the archive with nothing detected is `incomplete`, naming `not-built`.
- The comparison report does not name it.
