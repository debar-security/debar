# Other file systems

- **What**: HFS, APFS, exFAT, NTFS, FAT, ext2, ext3, ext4, XFS and SquashFS volumes, in a disk image or inside a DMG. Also every other file system, such as EROFS, F2FS, JFFS2, UBIFS, JFS, NILFS2, romfs and UFS, a FAT volume without a boot signature, such as one for an Atari, and LUKS and LVM volumes.
- **What Debar does instead**: The image is matched as its own bytes; no file in it is read. With nothing detected, a file of a kind named first is reported not wholly scanned, naming it, such as `apfs-volume` or `ntfs-volume`, wherever in the file its mark lies. Debar does not recognise the other file systems: a file that is one such volume, with no partition table around it, is reported nothing found, and nothing says it was not opened (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `apfs-volume`, `exfat-volume`, `ext-volume`, `fat-volume`, `hfs-volume`, `ntfs-volume`, `squashfs-volume`, `xfs-volume`
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
