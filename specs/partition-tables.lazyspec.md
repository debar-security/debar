> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Partition tables

What a scan finds on a disk image that holds a partition table, as a user of the supported signature format observes it. A disk image can be the scanned file, or a file inside another, such as a ZIP member.

## The Partitions Of A Disk Image Are Scanned As Objects Of Their Own

- An image with a master boot record (MBR), a GUID partition table (GPT) or an Apple partition map is opened. Each partition is an object one level below the image, in the order of the table.
- Of an MBR, the first sector is an object too, before the partitions. The logical partitions of an extended partition come at its place in the table.
- A GPT is read with sectors of 512, 1024, 2048 or 4096 bytes. Where its two tables differ, the partitions of the first are followed by those of the second.
- A partition is an HFS+ partition when it starts as one, and a partition of any kind otherwise.
- A detection in a partition is reported on the partition.

## An Image's Own Bytes Are Matched Before The Partitions Its Boot Record Lists

- A scan that stops at its first detection reports the one in the image's own bytes, and opens no partition of an MBR or of a GPT with sectors larger than 512 bytes.
- The partitions of a GPT with sectors of 512 bytes and of an Apple partition map are scanned before the image's own bytes.

## A Partition Table The Reference Scanner Refuses Shows No Partition In A Comparison Report

- `debar comparison-report` shows no partition of an MBR that lists one lying outside the image, of a GPT whose two headers or tables fail their checksums, and of an Apple partition map that states another size than the image's.
- It shows the partitions up to a damaged link in a chain of logical partitions, and none after it.
- It shows those among the first 50 entries of a table, and no others.

## What The Reference Scanner Passes Over On A Disk Image Is Scanned Too

- A scan also scans, and `debar comparison-report` leaves out, each of these:
- The partitions of a table the reference scanner refuses, as far as they lie in the image.
- The partitions past the 50th entry, and those after a damaged link.
- The logical partitions of an extended partition of type `0F` or `85`, and those in the third and fourth entry of a chained record.
- The partitions of a GPT whose entries are not 128 bytes long, or whose sectors are 8192 bytes long.
- The partitions of every table an image holds, whatever kind it is taken for: an MBR, both tables of a GPT and an Apple partition map that lie on one disk.
- The partitions of an MBR read with sectors of 1024, 2048, 4096 and 8192 bytes, where the middle of each partition it lists lies in the image.
- The range of an MBR entry of type `EE` or `ED` that starts behind the second sector, up to where a GPT starts.
- The entries of an Apple partition map that lie behind those its count says.
- The bytes in no partition: the tables themselves, and the space before, between and behind the partitions, unless they are one byte repeated. Where such bytes start with sectors of zeros, they are scanned from the first other sector too.
- A partition's content as a file of its own, so that an archive or a further partition table it starts with is opened.

## What A Partition Table Lists And The Image Does Not Hold Is Named

- `damaged-structure` is named when a partition does not lie wholly in the image, when a chain of logical partitions leads to no record or back to one it has passed, and when neither header of a GPT is whole.
- In a DMG that stores such a disk as it is, whole or with its zeros left out, nothing is damaged. A range that ends within the disk size the DMG states is not damaged, and neither is a GPT whose zeros are left out.
- An HFS+ volume with a boot record of its own is not damaged in a partition.
- `fat-volume`, `ntfs-volume` or `exfat-volume` is named when the first sector is also that of such a volume, whatever kind the image is.
- An image that is whole names no damage.
- A Linux kernel whose code stands where the partitions of an MBR would be listed is `clean`, and so are other bytes that only hold the mark of an MBR where one would.

## A Partition Table Is Named Unless Every Reader Reads The Disk Alike

- A disk that bears the mark of a partition table is named with the cause `not-built`, `mbr-partition-table`, `gpt-partition-table` or `apple-partition-map`, whatever kind of file it is taken for and wherever it is found, unless the disk is sound: every reader finds the same partitions in it, Debar hands each of them on, and nothing lies beside them.
- An MBR is sound when each status is known, each partition has a kind and lies on the disk, and each chained record of an extended partition lies behind the one before it, lists one partition within the extended one and at most one record more. An entry that starts at the first sector is read as the disc image the disk starts with, and is no partition of a sound disk where there is none. A kind that holds a table of its own (BSD, Minix, Solaris, UnixWare) keeps the name, and so does a partition table, volume or disc image that stands where an entry leads when it is counted in larger sectors.
- A GPT is sound when both headers and both lists are there, agree with their checksums and with each other, list entries of 128 bytes, and stand behind an MBR that holds only the entry that stands for the GPT, or beside it only partitions the GPT lists too.
- An Apple partition map is sound when it is there in blocks of the size its driver map states, each of its entries is marked and counts them alike, and the first alone lists the map. The number of blocks its driver map states is not asked for: one macOS program that writes discs states it wrongly in every image, and no reader looks for a partition by it. Maps in blocks of two sizes must list the same partitions.
- Partitions of a sound disk do not lie over each other or over a table, all its tables list the same partitions, and every byte outside its partitions, tables and first sector is zero. The boot code in the first sector is scanned and keeps no name. On a disk that starts with an ISO 9660 or UDF volume, the bytes beside the partitions are those of the volume ("iso-9660-images.lazyspec.md", "udf-images.lazyspec.md").
- A partition of a sound disk in which Debar recognises no volume, disc image or partition table is named `partition`, as one of a DMG is ("apple-disk-images.lazyspec.md", "A Partition Of A DMG Debar Does Not Recognise Is Named").
- The partitions of a DMG are judged as the disk they make up. A piece of a table alone, such as the first sector of a disk or the blocks of a map, whose entries all lead behind its end is not named; nor is the GPT header a DMG's own bytes start with, when all its entries lead behind the end of the file and the DMG holds the disk in other runs.
- A table is named by its mark alone when other readers read it and Debar does not: an MBR, a GPT or an Apple partition map with its numbers written the other way round, an MBR whose entries all start at the first sector, and an Apple partition map in blocks of any size its driver map states.
- An MBR that only stands for the GPT beside it is not named beside that GPT.
- The boot sector of a FAT volume is no MBR where each of its entries is empty or starts with the volume itself, as some writers of floppy images leave it: the file is named `fat-volume` alone. With an entry that starts elsewhere, or one of an extended partition or of a GPT, it is named `mbr-partition-table` too.

## A Disk Image That Starts As Another Kind Of File Is Opened Too

- An image with an MBR is opened where the MBR's mark is found in its own bytes, whatever kind of file its first bytes are those of, such as an executable, a picture or a PDF document.
- What is found in its bytes behind the mark, such as an archive between two partitions, is scanned after the partitions.
- A file with the mark of an MBR whose partitions do not check out keeps its own kind, and is scanned as that.
- An image with a GPT or an Apple partition map and an MBR is of the MBR's kind, unless the mark of an archive or a web page stands before the MBR's: then it keeps the kind of its map.
- A partition table of an image that keeps its own kind is read too, whatever that kind is, such as a GPT behind the text of a letter.
