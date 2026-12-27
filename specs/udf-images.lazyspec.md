> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# UDF disk images

What a scan finds inside a UDF disk image, and how each file is tested, as a user of the supported signature format observes it.

## A UDF Image's Files Are Scanned As Objects Of Their Own

- A file of one recorded extent is an object one level below the image, holding the bytes its file entry states.
- A file the image lists under two names is scanned once.
- A detection in a file is reported on the file.

## What A UDF Image Holds Beside Those Files Is Scanned As Extra Content

- A file is scanned however its bytes are stored: in several extents, in extents listed by another block, with stretches never recorded, or inside its own entry.
- A file in a directory of any depth, a hidden one, one named as deleted whose entry is still there, and a named stream of a file are scanned.
- Two files over the same blocks whose stretches never recorded lie elsewhere are two files.
- The files of a volume of sparing tables, of a virtual allocation table or of a metadata file, and of sectors of 512 to 4,096 bytes, are scanned.
- The scan is wholly scanned when nothing else was left out.

## Damage To A UDF Image Is Named And What Is Left Of It Is Scanned

- A file the end of the image cuts short is scanned as far as it goes, and so is every whole file before it.
- `damaged-structure` is named, and the scan is not wholly scanned.
- An image that ends before its volume is described names it too.
- A field no system reads as it stands is named too: a map of another length than its kind has, a spared packet that begins inside another, a metadata file in another form than the standard's, an extent that ends inside a block with another after it.

## What A UDF Image States In Several Ways Is Read In Each Or Named

- Where the two sequences that describe a volume place its partition differently, the files of both places are scanned.
- So are those of a metadata file and of its mirror, and of each virtual allocation table an image can be read by.
- A contradiction that is not read both ways is named `damaged-structure`: a name that calls a file a directory, a file of another length than its extents have, or two of these things that each have several descriptions.

## A File An ISO 9660 Volume And A UDF One In One Image Both List Is Scanned Once

- The files the ISO 9660 volume lists are scanned as those of any ISO 9660 image.
- A file only the UDF volume lists is scanned as extra content.
- The scan is wholly scanned when nothing else was left out.

## What Nothing In A UDF Image Leads To Is Named

- Each sector of the image that is not one byte repeated is scanned in one of its parts, or is a structure Debar read. The scan is otherwise not wholly scanned, and names `bytes-in-use` with the cause `not-accounted-for`.
- So a file no directory lists is named, and so is one whose directory was not read.
- What writers leave beside the files names nothing, and is scanned as extra content: what stands before the volume, and what is left in the blocks the volume says are free and in those it keeps elsewhere.
- The bytes of a structure count as read only where Debar used them and they hold what the format has there. What a descriptor, a file's entry with its attributes, or a list of extents or of free space holds beside them is scanned as extra content, and so is what lies in a file's last block behind its end.
- What structures beside each other leave this way is scanned as one stretch, though each of them leaves only a little, and though only zeros lie between them.
- Where volumes in sectors of two lengths or beginnings leave such stretches beside each other, the scan names `bytes-in-use` with the cause `not-accounted-for`.
- A stretch of up to 72 such bytes, not counting zeros around it, is too short to be content: it is not scanned by itself and names nothing. Nor is a name.
- An image that also holds an ISO 9660 volume is looked at once for both.
