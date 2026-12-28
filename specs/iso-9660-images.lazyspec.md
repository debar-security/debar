> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# ISO 9660 disk images

What a scan finds inside an ISO 9660 disk image, with its Joliet names and its boot images, and how each file is tested, as a user of the supported signature format observes it.

## An ISO 9660 Image's Files Are Scanned As Objects Of Their Own

- Each file of the primary tree, then each file only the Joliet tree lists, is an object one level below the image, holding the bytes its directory record states.
- A file both trees list, or one tree lists twice, is scanned once.
- An image behind other bytes, and one of raw sectors of 2,336, 2,352 or 2,448 bytes, is read alike.
- A detection in a file is reported on the file.

## Each Directory Record Of An ISO 9660 Image Is Tested Against Container Signatures By Its Name And Size

- The records of both trees are tested, directories included, a file both list under each of its names.
- The name tested is the record's own, without its directory, up to its first `;`; a Joliet name is tested as UTF-8.
- Both sizes tested are the size the record states, and the position is 0.
- The container tested is the image.

## What An ISO 9660 Image Holds Beside Its Two Main Trees Is Scanned As Extra Content

- A boot image no directory lists is scanned, and so is one that goes on past the listed file it starts with or holds.
- The extents of a file of several are scanned each and, joined, as the one file they are.
- A file stored interleaved is scanned as it reads.
- A file packed by zisofs is scanned as stored and as it unpacks, also where only its directory record still says that it is packed.
- One packed by the second version of zisofs is scanned as stored only, and names `undecoded-compression`. A file stored interleaved in an image of raw sectors names `not-built`. Neither scan is wholly scanned.
- A directory is read as far as, and where, its own first record says, not only the record that leads to it.
- A directory only Rock Ridge fields lead to, or call one, is read.
- The scan is wholly scanned when nothing was left out.

## Damage To An ISO 9660 Image Is Named And What Is Left Of It Is Scanned

- A file the end of the image cuts short is scanned as far as it goes, and so is every whole file after it. A boot image is treated alike.
- `damaged-structure` is named, and the scan is not wholly scanned.
- A directory without a record, and a record whose length or name length is broken, are named; the records after it are read.
- An image whose directories are missing, or whose descriptors lead to none, is not wholly scanned and names it too.

## What An ISO 9660 Image States Twice In Two Ways Is Read Both Ways Or Named

- Where the two places that hold a file's first block or its size disagree, the file is scanned as each of them states it.
- Where both disagree, the file is scanned as each side states it, and `damaged-structure` is named, since a mix of the two may be meant.

## Each Session Of An ISO 9660 Image Is Read And No File Is Scanned Twice For Two Marks Of One Volume

- An image of several sessions holds a mark for each: the files each session lists are scanned, also where an earlier session's mark is damaged.
- Where a mark can stand for a volume in two places, both are read.
- The descriptors of one volume can hold several marks: the volume is read for the first and passed over for the others.

## What Nothing In An ISO 9660 Image Leads To Is Named

- Each sector of the image that is not one byte repeated is scanned in one of its parts, or is a structure Debar read. The scan is otherwise not wholly scanned, and names `bytes-in-use` with the cause `not-accounted-for`.
- So a file no directory lists is named, and so is one whose directory was not read.
- What writers leave beside the files names nothing, and is scanned as extra content: what stands before the descriptors of a session, the block that names the writer's version, a writer's checksums and the second copy of a partition table.
- The bytes of a structure count as read only where Debar used them and they hold what the format has there. What a volume descriptor, a boot catalog or a directory record holds beside them, up to the end of a descriptor's sector, is scanned as extra content, and so is what lies in a file's last block behind its end.
- What structures beside each other leave this way is scanned as one stretch, though each of them leaves only a little, and though only zeros lie between them.
- Where volumes in sectors of two lengths or beginnings leave such stretches beside each other, the scan names `bytes-in-use` with the cause `not-accounted-for`.
- A stretch of up to 72 such bytes, not counting zeros around it, is too short to be content: it is not scanned by itself and names nothing. Nor is a name.
- Of an image that starts inside other bytes, only what its own descriptor says it holds is looked at.
- A partition may start with the volume descriptors of the disk it lies in, sixteen sectors into that disk. Where their root directory states its own place counted from the disk's start, the partition is read as they list it too: a file its own descriptors list is scanned once, and any other is scanned as extra content. What they list before the partition is named `damaged-structure`. Where no root states its place, the descriptors name `bytes-in-use`.
