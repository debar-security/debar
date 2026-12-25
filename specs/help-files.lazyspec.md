> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Windows help files

What a scan finds inside a compiled Windows help file (CHM), as a user of the supported signature format observes it. Such a file holds pages, pictures and scripts, listed by name, some stored as they are and most in one section compressed with LZX.

## A Help File's Pages Are Scanned As Objects Of Their Own

- Each listed file is an object one level below the help file, in the order of the listing, holding the bytes at its offset and length within its section, stored or compressed.
- A detection in a file is reported on the file.
- A file of length zero is not an object. The files the format keeps for itself, whose names start with `::`, are not objects of a comparison report.
- A file that only starts with the letters `ITSF`, without the rest of the format's marks, holds nothing and names nothing.

## Each Help File Entry Is Tested Against Container Signatures By Its Name, Size And Position

- Every listed file is tested before it is extracted, whether or not it is then scanned.
- The name tested is the bytes of the name as stored, up to its first zero byte.
- The compressed size tested is zero, the real size is the size the entry declares, and the position counts listed files from 0.
- The container tested is the help file, of its own kind.

## A Damaged Help File Keeps What Its Listing And Its Section Still Give

- A stored file cut short by the end of the help file holds its whole 512-byte pieces in a comparison report. A scan also scans the bytes after them.
- A compressed file holds what was decoded before the damage, and the files whose data does not depend on the damaged part are scanned whole.
- A help file whose header or listing cannot be read is not opened.
- A help file whose directory declares more chunks than the file holds, or holds a chunk that is not as it says, keeps its files.
- A help file whose listing puts a file past the length its section declares keeps its other files.
- In each of these cases `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.

## What A Help File Holds Beside Its Listed Files Is Scanned In Native Mode

- Scanned are the stretches of either section that no listed file covers, the files the listing's reader passes over, the compressed data past the length the section declares, the bytes between and after the parts of the file, the space the chunks of its listing and of its index leave unused, and a file read from where its data starts when a misleading table makes the reference scanner read it otherwise.
- Every file of a help file that repeats the format's first identifier in place of its second is scanned too. The Free Pascal tools write such files, and the reference scanner does not open them: a comparison report holds none of their files.
- Such content is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.
- A stretch of one byte repeated is not scanned and names nothing.
- A limit that leaves it out is named, and the scan is not wholly scanned.

## A Help File's Page Over A Size Limit Is Cut To Fit

- A file larger than `limits.file-size`, or than what is left of `limits.scan-size`, is scanned up to that size, and the limit is named among the limits reached.
- Once `limits.objects` or `limits.scan-size` is spent, no later file is tested or scanned.
