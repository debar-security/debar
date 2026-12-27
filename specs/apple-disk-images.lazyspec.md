> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Apple disk images

What a scan finds inside an Apple disk image (DMG), as a user of the supported signature format observes it.

## A DMG's Property List And Partitions Are Scanned As Objects Of Their Own

- A file whose last 512 bytes start with `koly` is a disk image. Its property list is an object one level below it, and so is the partition each block table of that list describes, in the list's order, after the list.
- A partition holds what its blocks unpack to, one after another in the order of their first sectors: stored, zeros, or compressed with ADC, zlib or bzip2, its blocks marked as randomised among them.
- A partition is an HFS+ partition when it starts as one, and a partition of any kind otherwise.
- A detection in a partition is reported on the partition.
- The disk image inside another file, such as a ZIP, is opened too.

## A DMG's Block Tables Are The Data Its Property List Holds Under Its Resource Fork's Blocks

- A block table is the text of the `data` element after a `Data` key, inside the array or dictionary after the `blkx` key, inside the dictionary after a key of the list's own dictionary.
- Its text is base64, and characters base64 does not use are passed over.
- A block table too short for its header, without its mark, or shorter than the count of its blocks says is passed over, and the ones after it are read.
- A property list that is not well formed gives the block tables some way before the damage; a table whose text ends less than about 512 bytes before the damage may be among those lost. A declaration at its start that the format allows, whatever its comments and quotes hold, loses none.
- What the list's document type declares is followed: an entity stands for its text. One that is not declared, holds markup that is not well formed, refers to itself, or grows out of proportion to the list is damage where the list refers to it.
- A property list is read in the encodings the reference scanner reads: the single-byte and multi-byte ones that agree with ASCII, UTF-16, big-endian UCS-4, and EBCDIC. One that declares an encoding its text is not in gives no block tables.

## A DMG Ends At The First Partition That Cannot Be Unpacked

- The partitions before it are still scanned.
- A block outside the bytes before the property list, compressed data that does not decode, or one that unpacks to more than its sectors hold ends the image. A zlib block that is cut short does not, even before its first byte.
- A scan names `damaged-structure` for bytes that are not there or do not decode, for data that unpacks to more than its sectors hold, and for a block that starts before the one before it ends, and is not wholly scanned. All that such a block unpacks to is scanned.

## A DMG Ends At The First Partition A Scan Limit Refuses

- The size held against the limits is the count of sectors the partition's blocks declare.
- The limit is reported when limit alerts are asked for, and the partitions after it are not scanned.

## What The Reference Scanner Passes Over In A DMG Is Scanned Too

- A scan also scans, and `debar comparison-report` leaves out, each of these:
- A partition with blocks compressed with LZFSE or LZMA, or with gaps between its blocks, or whose blocks unpack to another size than they declare, each block at the place its first sector says, or right after the block before it where the two overlap. A block compressed with LZMA is unpacked from every xz stream it holds, wherever in the block one ends.
- The partitions after the one that ends the image, and those of block tables the reference scanner does not read, in a damaged property list or in the image's resource fork.
- The disk that the partitions make up side by side, each at the first sector its block table states, when a volume or a partition of that disk is not one of the partitions, such as a file system that lies across two of them. So too when no partition map of the disk says which volumes it holds and no single partition is the whole disk. An image whose partitions overlap on that disk names `damaged-structure`.
- The other data of the property list and of the resource fork, such as a licence, each once, and a block table's data as a whole when it goes on behind its last block.
- A partition's content as a file of its own, so that a file system or an archive it starts with is opened, or named when Debar does not open it.

## A DMG Holding Content Debar Cannot Read Is Incomplete, Naming It

- `undecoded-compression` is named for a block compressed by a method Debar does not know, `damaged-structure` for a block or property list that is damaged, and `missing-volume` for one segment of an image of several. A trailer that states a property list outside the file is damage alone, whatever number of segments it states.
- `bytes-in-use` is named, with the cause `not-accounted-for`, for bytes of the image's data fork no scanned partition was read from, unless they are left over: each table's checksum is that of what its blocks hold, and the image's checksum that of its tables. Bytes left over are scanned as objects of their own, and so are all bytes before the trailer that lie outside the data fork and the property list, whatever the checksums say.
- An image that is whole, with nothing detected and nothing named, is `clean`.

## A Partition Of A DMG Debar Does Not Recognise Is Named

- A partition in which Debar recognises no volume, disc image or partition table is named `partition`, whatever format it starts as: it may hold a volume another reader finds, such as an HFS+ volume that starts further in, one wrapped in an HFS volume whose own mark is missing or swapped, or one whose bytes are swapped. So is the disk that the partitions make up side by side, when it is scanned as an object of its own.
- A partition is not named when it holds one byte repeated, or no more than 1,536 bytes, which is where the first volume header of an HFS+ volume ends. Nor is one of at most 64 KiB that holds only an Apple partition map, or only a GUID partition table's header or its entries for the kinds of partition Debar knows.
- The comparison report does not name it, as the reference scanner says nothing of it.
