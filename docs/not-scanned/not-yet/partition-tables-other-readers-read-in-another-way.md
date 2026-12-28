# Partition tables other readers read in another way

- **What**: What an operating system or another reader finds by the partition table of a disk image and Debar does not, such as the partitions of a table within a partition (a BSD, Minix, Solaris or UnixWare one), or of a table written in another order of bytes or with entries of an unusual size.
- **What Debar does instead**: The tables are opened, and their partitions and the bytes beside them are scanned as Debar reads them. Debar cannot yet tell a disk every reader reads alike from one they do not: every disk that bears the mark of a partition table is named `mbr-partition-table`, `gpt-partition-table` or `apple-partition-map`, with the cause `not-built`, and with nothing detected the file is `incomplete`; the boot sector of a FAT volume that lists nothing but the volume itself is no table, and names `fat-volume` alone (`specs/partition-tables.lazyspec.md`, "A Disk With A Partition Table Is Named Though Its Partitions Are Scanned").
- **Named**: `apple-partition-map`, `gpt-partition-table`, `mbr-partition-table`
- **Why**: Not built yet.
- **Status**: Not yet. [#899](https://github.com/debar-security/debar/issues/899). The names go once a disk is checked as a whole.
