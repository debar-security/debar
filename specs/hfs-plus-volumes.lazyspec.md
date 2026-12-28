> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# HFS+ volumes

What a scan finds inside an HFS+ volume that a disk image holds, as a user of the supported signature format observes it.

## The Files Of An HFS+ Volume Are Scanned As Objects Of Their Own

- A partition of a disk image that starts as an HFS+ volume is opened, case-sensitive (HFSX) or not. Each regular file's data fork is an object one level below the volume, and so is its resource fork, after it, in the order of the volume's catalog.
- What a file compressed with zlib unpacks to is an object too, before the file's forks.
- An empty fork is no object, and nor is a folder.
- A detection in a file is reported on that file's object.

## An HFS+ Volume Ends At The First File That Cannot Be Read

- The files before it are still scanned.
- Compressed content that is damaged behind the size its file declares is read up to that size, and ends nothing.
- A fork whose blocks lie outside the volume, compressed content that does not decode, and a fork or unpacked content larger than `limits.file-size` each end the volume.
- `debar comparison-report` shows nothing of the files after it. A scan goes on with them, and names `damaged-structure` or `file-size` for the file it could not read.

## What The Reference Scanner Passes Over In An HFS+ Volume Is Scanned Too

- A scan also scans, and `debar comparison-report` leaves out, each of these:
- A file compressed with LZVN or LZFSE, or stored by the same means, in its attribute or its resource fork.
- The part of a fork beyond its first eight pieces.
- Each extended attribute of a file, and the text of a symbolic link.
- Bytes that lie behind the end of a file in its last block, before or after the volume's header, or behind the volume, unless they are one byte repeated.
- A volume of a disk image that bears the mark of HFS+ or HFSX where one has its header, whatever version, size of a block or number of blocks that header states; and one whose header is damaged or leads to none of its files but whose spare header is whole, also where that one lies at the end of a partition longer than the volume.
- Bytes of the volume's own files that hold nothing of the volume: free nodes and free space in the nodes of its trees, its bitmap behind the last block, its startup file, and what stands in place of its spare header, unless they are one byte repeated. Such bytes that follow zeros, and those before or after the volume's header or behind the volume that do, are scanned from where they start too.
- What a compressed file's attribute holds beside its header where the content lies in the resource fork, unless it is one byte repeated.
- Stored content of one byte more than its file declares, both with its first byte and without it.
- An HFS+ volume wrapped in an HFS one, as disk images of early macOS versions hold it.

## What An HFS+ Volume Holds That Debar Cannot Read Is Named

- `undecoded-compression` is named for a file compressed by a method Debar does not know, and `damaged-structure` for a volume, a file or an attribute that is damaged or not all there.
- `damaged-structure` is named too where a volume contradicts itself: its two headers name different files, its catalog's index leads to a leaf that the row of leaves passes by, its map of further pieces names one place twice, a resource fork holds a list of compressed blocks beside the one it names, whichever of them the reference scanner reads, a list of compressed blocks passes over content its resource holds behind them, a compressed file declared empty is not, or bytes follow the end of what a compressed attribute or block unpacks to.
- A partition that also bears the mark of another volume, such as APFS, XFS, SquashFS, Btrfs, UDF or ISO 9660, is scanned as that too, which names or opens it.
- `mbr-partition-table` is named where an MBR lists partitions beside the volume.
- `not-built` is named for a volume whose journal holds changes not yet made to it.
- The HFS volume around a wrapped HFS+ one is not opened itself, and is named `hfs-volume`.
- A volume that does not hold up as a whole names `damaged-structure`, also one whose files were all scanned. It holds up when its two headers agree; each of its trees is whole and in order from its root to its leaves; every file and folder has its thread, and every thread its file or folder; every folder leads to the root and counts what lies in it; every hard link leads to a file that counts its links; every fork's pieces are as many blocks as it states and hold its length; every further piece and every attribute belongs to a file; no two forks share a block; its map says in use exactly the blocks that something holds; and its header counts the files, folders and free blocks there are.
- A volume that holds up, and of which nothing else is named here, adds nothing to the verdict: a disk image that holds only such a volume and no detection is `clean`.
- Dates, owners, permissions, what the Finder keeps, reserved fields and the way a name is spelled in Unicode do not decide whether a volume holds up.
- `not-built` is named for a volume with hard links to folders, as backups of macOS hold them, for Debar does not check those.
- `not-built` is named too for a volume that holds anything but zeros where nothing of it lies: in its first 1,024 bytes, behind its header in the header's block, around its spare header, behind the volume, or behind the end of a file or an attribute in its blocks. Another reader may take such bytes for part of another format. What lies in free blocks and in the free space of its trees is scanned and not named.
- A volume that also bears a mark of another format Debar knows, anywhere it would be known by if the volume had no header, is not `clean` for the volume alone. The volume is read as that format too where the mark is one of mail, of a tar file, of another volume or of a disk image; for any other mark `not-built` is named. A mark that lies whole in a file, away from the file's end, is judged with that file.
- `bytes-in-use` is named, with the cause `not-accounted-for`, for blocks the volume sets aside for a file behind the file's end, or for no file, that hold anything but one byte repeated.
- A volume other readers read in another way than Debar is `incomplete` too: one with an empty piece in the middle of a fork, further pieces that overlap, keys of another length than the format gives them, or every number written the other way round.
