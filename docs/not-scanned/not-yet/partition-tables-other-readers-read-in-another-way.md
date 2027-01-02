# Partition tables other readers read in another way

- **What**: What an operating system or another reader finds by the partition table of a disk image and Debar does not, such as the partitions of a table within a partition (a BSD, Minix, Solaris or UnixWare one), or of a table written in another order of bytes or with entries of an unusual size.
- **What Debar does instead**: The tables are opened, and their partitions and the bytes beside them are scanned as Debar reads them. The disk is checked as a whole. Where its tables are damaged, disagree, lie over each other, or can be read in two ways, or where bytes that are not zero stand outside every partition, table and first sector, it is named `mbr-partition-table`, `gpt-partition-table` or `apple-partition-map`, with the cause `not-built`, and with nothing detected the file is `incomplete`. A partition in which Debar recognises no volume is named `partition` (`specs/partition-tables.lazyspec.md`, "A Partition Table Is Named Unless Every Reader Reads The Disk Alike").
- **Named**: `apple-partition-map`, `gpt-partition-table`, `mbr-partition-table`
- **Why**: Not built yet.
- **Status**: Not yet. [#899](https://github.com/debar-security/debar/issues/899).
