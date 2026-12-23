> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Apple disk images

What a scan finds inside an Apple disk image (DMG), as a user of the supported signature format observes it.

## A DMG's Property List And Partitions Are Scanned As Objects Of Their Own

- A file whose last 512 bytes start with `koly` is a disk image. Its property list is an object one level below it, and so is the partition each block table of that list describes, in the list's order, after the list.
- A partition holds what its blocks unpack to, one after another in the order of their first sectors: stored, zeros, or compressed with ADC, zlib or bzip2.
- A partition is an HFS+ partition when it starts as one, and a partition of any kind otherwise.
- A detection in a partition is reported on the partition.
- The disk image inside another file, such as a ZIP, is opened too.

## A DMG's Block Tables Are The Data Its Property List Holds Under Its Resource Fork's Blocks

- A block table is the text of the `data` element after a `Data` key, inside the array or dictionary after the `blkx` key, inside the dictionary after a key of the list's own dictionary.
- Its text is base64, and characters base64 does not use are passed over.
- A block table too short for its header, without its mark, or shorter than the count of its blocks says is passed over, and the ones after it are read.
- A property list that is not well formed gives the block tables some way before the damage; one whose text ends within about 512 bytes of it may be lost.

## A DMG Ends At The First Partition That Cannot Be Unpacked

- The partitions before it are still scanned.
- A block outside the bytes before the property list, compressed data that does not decode, or one that unpacks to more than its sectors hold ends the image.
- A scan names `damaged-structure` for bytes that are not there or do not decode, and is not wholly scanned. Data that unpacks to more than its sectors hold is scanned whole.

## A DMG Ends At The First Partition A Scan Limit Refuses

- The size held against the limits is the count of sectors the partition's blocks declare.
- The limit is reported when limit alerts are asked for, and the partitions after it are not scanned.

## What The Reference Scanner Passes Over In A DMG Is Scanned Too

- A scan also scans, and `debar comparison-report` leaves out, each of these:
- A partition with blocks compressed with LZFSE or LZMA, or with gaps between its blocks, or whose blocks unpack to another size than they declare, with every block at the place its first sector says.
- The partitions after the one that ends the image, and those of block tables the reference scanner does not read, in a damaged property list or in the image's resource fork.
- The other data of the property list, such as a licence.
- A partition's content as a file of its own, so that a file system or an archive it starts with is opened, or named when Debar does not open it.

## A DMG Holding Content Debar Cannot Read Is Incomplete, Naming It

- `undecoded-compression` is named for a block compressed by a method Debar does not know, `damaged-structure` for a block or property list that is damaged, and `missing-volume` for one segment of an image of several.
- `bytes-in-use` is named, with the cause `not-accounted-for`, for bytes of the image's data fork no scanned partition was read from, unless they are left over: each table's checksum is that of what its blocks hold, and the image's checksum that of its tables. Bytes left over are scanned as an object of their own.
- An image that is whole, with nothing detected, is `clean`.
