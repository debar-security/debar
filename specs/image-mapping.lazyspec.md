> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Mapping the image

How Debar maps a compiled image so that no one but the operator can change or shorten the bytes it reads while it uses them.

## An Image Is Mapped In Place Only From A Local Filesystem Or An Overlay The Administrator Vouches For, And Otherwise From A Private Copy

- An image on ext2, ext3 or ext4, XFS, Btrfs, F2FS, ZFS or tmpfs is mapped in place.
- An image on any other filesystem, such as overlay, NFS, SMB, FUSE, 9p, virtiofs or vboxsf, is copied into an unnamed file in `image.copy-directory`, and the copy is mapped.
- An image on overlay is mapped in place instead when `image.map-overlay-in-place` is on.
- `image.copy-directory` may be on any of the filesystems an image is mapped in place from, or on overlay.
- `image.copy-directory` may be one other users can write, such as a sticky `/var/tmp`: the copy is created exclusively, unlinked, and used only once it has no links left.
- Once copied, a change to the image or its shortening changes none of the bytes Debar reads.
- The copy leaves no name in `image.copy-directory`.

## A Copied Image Is Only The Length Its Header Declares, Into A Directory With Room For It

- An image whose header declares no length, or a length other than its own, is refused before anything is made in `image.copy-directory`.
- An image is refused before anything is written, naming the room it needs and the room `image.copy-directory` has, when that filesystem has less room than the image declares.
