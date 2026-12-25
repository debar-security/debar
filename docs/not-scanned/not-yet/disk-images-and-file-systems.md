# Disk images and file systems

- **What**: ISO 9660 and UDF images, HFS, APFS, exFAT, NTFS, FAT, ext2, ext3, ext4, XFS, Btrfs and SquashFS volumes, as a file, in a partition of a disk image or inside a DMG. An HFS+ volume that is a file of its own, with no DMG or partition table around it. Also every other file system, such as EROFS, F2FS, JFFS2, UBIFS, JFS, NILFS2, romfs and UFS, a FAT volume without a boot signature, such as one for an Atari, and LUKS and LVM volumes.
- **What Debar does instead**: The image, and each partition a partition table lists, is matched as its own bytes; no file in it is read. With nothing detected, a file of a kind named first is reported not wholly scanned, naming it, such as `iso-9660-image`, `apfs-volume` or `ntfs-volume`, wherever in the file its mark lies. Debar does not recognise the other file systems: a file that is one such volume, with no partition table around it, is reported nothing found, and nothing says it was not opened (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
