> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# CPIO archives

What a scan finds inside a CPIO archive (old binary in either byte order, `odc`, `newc` and `crc`), and how each entry is tested, as a user of the supported signature format observes it.

## A CPIO's Entries Are Scanned As Objects Of Their Own

- Each entry whose header declares a size above zero is an object one level below the archive, holding the bytes its header declares.
- An old binary archive scans only its regular files, and the data of its other entries as extra content in a scan alone; the other three kinds scan every such entry whatever its mode.
- An entry declaring size zero, such as a directory or the trailer, is not an object.
- An entry declaring five bytes or fewer is not an object either.
- An old binary header is read in the byte order of its own magic, so one archive may mix both.
- A detection in an entry is reported on the entry.

## Each CPIO Entry Is Tested Against Container Signatures By Its Name, Size And Position

- The name tested is the entry's name cleaned to ASCII, at most 512 bytes; an entry with no name takes the name before it.
- Both sizes tested are the size the header declares.
- The position counts every header from 1, those declaring size zero and the trailer included.
- The container tested is the archive, of its own kind.
- An entry is tested even when it is not scanned.

## A CPIO Is Read Past Its Trailer Until A Header Of Zeros

- The entries after the trailer are scanned too.
- A header whose magic is all zeros after the trailer ends the archive.

## A CPIO Ends At A Header It Cannot Read

- The entries before that header are still scanned.
- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.
- A header whose magic is wrong, even another kind's or one that only starts with a zero byte, whose numbers cannot be read, or whose first 513 name bytes run past the end of the archive cannot be read.
- A name declared longer than the bytes left, whose first 513 bytes are there, is tested with those bytes, and the damage is named.

## A CPIO Entry Cut Short By The End Of The Archive Is Scanned As Far As It Goes

- The entry holds the bytes the archive still has, and is tested by the size its header declares.
- An entry starting at the end of the archive is tested, and not scanned.
- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.

## A CPIO Ends At The First Entry A Scan Limit Refuses

- The entries after it are neither tested nor scanned.
- The limit is reported when limit alerts are asked for.

## What Follows A CPIO's End Is Scanned As Extra Content

- What follows the header of zeros that ends an archive, from its first byte that is not zero, is an object one level below the archive. An ISO 9660 or UDF image or an HFS+ volume there begins at its own start, the zeros before its first mark included.
- Where a whole header of the archive's own kind lies further on in it, what follows from the first such header is another object, so an archive appended to another is read.
- An entry in what follows that the end of the archive cuts short is no damage of the archive, as old writers leave what an earlier write held after the end: the archive handed on ends before that entry, and what is left of the entry's data, or of its header after the magic number, is an object of its own. Where a header lies further on in that data, the data ends there, and what follows from that header is read the same way.
- Each is extra content (`extra-content`), scanned after the archive's entries; an archive ended by zeros alone has none.
- The comparison report neither scans nor names it.

## A CPIO Holding Data No Entry Was Read From Is Incomplete, Naming It

- An archive with nothing detected is `incomplete`, never `clean`, when bytes of one of its entries were read into nothing handed on for scanning and nothing else names them.
- An entry's name of more than 4,096 bytes with its zero byte, longer than any path, names `bytes-in-use` with the cause `not-accounted-for`.
- Bytes other than zeros between the end of an entry's name and the end of the size its header gives the name name `bytes-in-use` too.
- An intact archive names nothing, and neither does one that ends with an entry and has no trailer.
- Nothing here is named in the comparison report.
