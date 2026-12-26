> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Mapping the image

How Debar maps a compiled image so that no one but the operator can change or shorten the bytes it reads while it uses them.

## An Image Is Mapped In Place From A Local Filesystem, And Otherwise From A Private Copy

- An image on ext2, ext3 or ext4, XFS, Btrfs, F2FS, ZFS or tmpfs is mapped in place.
- An image on any other filesystem, such as overlay, NFS, SMB, FUSE, 9p, virtiofs or vboxsf, is copied into an unnamed file in `image.copy-directory`, and the copy is mapped, unless it is on overlay whose lower layers the operator vouches for, or in a shared folder written only by the updater, below.
- `image.copy-directory` may be on any of the filesystems an image is mapped in place from, or on overlay.
- `image.copy-directory` may be one other users can write, such as a sticky `/var/tmp`: the copy is created exclusively, unlinked, and used only once it has no links left.
- Once copied, a change to the image or its shortening changes none of the bytes Debar reads.
- The copy leaves no name in `image.copy-directory`.

## An Image Shown As Owned By The User Debar Runs As Is Used Only When The Kernel Confirms It

- Where a user namespace, or a mount that maps users, shows every user without a number there as one, usually 65534, and Debar runs as that user, an image of another such user is refused, though its owner's number is Debar's own.
- The refusal says that the number can stand for others, and to make root the image's owner or run Debar as the user who owns it, under a number of its own.
- An image truly of the user Debar runs as is used, in a user namespace or outside one, and so is an image of the administrator, shown as 0.
- The same holds for an image a confined scanner opens after its first, and for a scanner that has a number there and may act as any file's owner (`CAP_FOWNER`).
- The kernel compares by the numbers of the image's mount: whose image a mount that maps users shows as Debar's own is the word of whoever may make such a mount.

## An Image On Overlay Whose Lower Layers The Operator Vouches For Is Mapped In Place

- With `image.map-overlay-in-place` on, an image on overlay is mapped in place, not copied.
- Its owner must still be the user Debar runs as or root, and an image anyone may write is still refused.
- On any other filesystem the setting changes nothing.
- With it off, an image on overlay is copied first.

## An Image In A Shared Folder Written Only By The Updater Is Mapped In Place From A Network Filesystem

- With `image.shared-folder-written-only-by-updater` on, an image on NFS, CephFS or Lustre is mapped in place, not copied.
- Its owner need not be the user Debar runs as, but must own the image's folder, and that folder must give no other user or group write permission; otherwise it is refused, naming the folder's owner or permissions.
- An image any user may write is still refused.
- It is then said to be mapped in place from a shared folder.
- An image mapped in place can be moved to a private copy in `image.copy-directory`, which keeps its bytes and the identity of the file it came from after that file is removed.
- On any other filesystem the setting changes nothing: a local one is mapped in place, overlay is mapped in place only when `image.map-overlay-in-place` is on and copied first otherwise, and SMB, FUSE, 9p, virtiofs or vboxsf are copied first.
- With it off, an image on a network filesystem is copied first.

## A Copied Image Is Only The Length Its Header Declares, Into A Directory With Room For It

- An image whose header declares no length, or a length other than its own, is refused before anything is made in `image.copy-directory`.
- An image is refused before anything is written, naming the room it needs and the room `image.copy-directory` has, when that filesystem has less room than the image declares.
