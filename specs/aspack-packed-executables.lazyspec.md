> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# ASPack-packed executables

What a scan finds inside a 32-bit Windows executable packed by ASPack, one of the packers the supported signature format's reference scanner unpacks.

## An ASPack-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable whose entry point holds `60 E8 03 00 00 00 E9 EB`, that has more than 0x748 bytes, and so 200 or more, from its entry point's file offset to the end of the file, wherever the entry point maps, and that holds `68 00 00 00 00 C3` 0x3B9, 0x41F or 0x42B bytes after its entry point, tried in that order to choose ASPack's version, is unpacked as ASPack-packed, after yC and before NsPack, as the reference scanner orders them.
- One with an empty section before a full one is first tried as UPX-packed, and is unpacked as ASPack-packed when UPX's decompressors give no image.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## An ASPack-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The image runs from address 0 to the highest end of a section in memory; each section with raw bytes is read into it at its address, in table order, from its raw offset rounded down to the file alignment, an offset of 0 included, for its raw size rounded up to the file alignment and cut at the end of the file.
- The block table, the length and distance table, the call marker and the original entry point are read from the image at the version's offsets from the entry point less one, each as the blocks before it have left the image.
- Blocks are decoded in place, in table order, each from a copy of its bytes followed by 0x10E zero bytes; a descriptor whose address is 0 ends the table, and after the first, a descriptor whose size is 0xFFFFFEF2 is skipped, except in the first version.
- A block's codes are canonical prefix codes that must be complete, the count of one-bit codes taken modulo 512; its code lengths are deltas from the previous lengths with run symbols, sent again whenever symbol 720 is decoded; a match repeats one of the last three distances or a new one; an extra-bit count of 32 or more is taken modulo 32.
- After the first block longer than 7 bytes, each `E8` or `E9` followed by the call marker, read from the image again at each position so a fix-up that rewrites it changes the byte later calls are compared with, below its last six bytes, has its operand replaced by the 24 bits after the marker less its offset in the block, and the scan steps past the operand.
- The unpacked image is a rebuilt executable at the file's image base, its entry point the original entry point, holding each section at its full size in memory, in table order, without the packer's last two sections when there are more than two sections, the entry point less one is the second-last section's address and the last section has no raw bytes.
- When a rebuilt executable would hold more than 96 sections or more than 1 GiB, the whole image is the unpacked object.
- A hash signature of the unpacked image's bytes detects it.

## An ASPack-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as ASPack-packed whose image is empty, a section's raw bytes run past its image, a descriptor has size 0, names a block outside the image or lies outside it, any block fails to decode, a match reaches outside its block's output or past its size, or a match needs a byte of the length and distance table past the image, gives no unpacked object, even when earlier blocks decoded; when no packer then gives an image, `damaged-structure` is named and the scan is not wholly scanned.
- One with an empty section before a full one whose sizes the reference scanner's UPX test refuses, ending the scan before ASPack, is not unpacked and names `damaged-structure`.
- With a switch line turning ASPack unpacking off, it is not unpacked, `aspack-packed-image` is named as not scanned and the scan is not wholly scanned.

## An ASPack-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- One whose image is larger than the file-size limit, or larger than what remains of the scan-size limit, is not unpacked, names `file-size` or `scan-size`, and no later packer is tried.
- One whose image is larger than 1 GiB is not unpacked and no later packer is tried; unless a packer before it gave an image, `damaged-structure` is named.
- One whose image, with the copy of the block being decoded, is larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Unpacking, rebuilding and every copy count against the scan work limit; a scan whose unpacking reaches it stops there and names `scan-work`.
