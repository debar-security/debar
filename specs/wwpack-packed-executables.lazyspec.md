> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# WWPack32-packed executables

What a scan finds inside a 32-bit Windows executable packed by WWPack32, one of the packers the supported signature format's reference scanner unpacks.

## A WWPack32-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable with more than one section, whose entry point is its last section's address rounded down to the section alignment and holds `53 55 8B E8 33 DB EB`, with `E8 00 00 00 00 58 2D 6D 00 00 00 50 60 33 C9 50 58 50 50` 0x68 bytes after it, wherever the entry point maps, is unpacked as WWPack32-packed, after yC and before ASPack, as the reference scanner orders them.
- One with an empty section before a full one is first tried as UPX-packed, and is unpacked as WWPack32-packed when UPX's decompressors give no image.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A WWPack32-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The image runs from address 0 to the highest end in memory of every section but the last; it starts with the file's bytes up to the lowest raw offset of any section, and each other section with raw bytes is read into it at its address, in table order, from its raw offset rounded down to the file alignment, for its raw size rounded up to the file alignment and cut at the end of the file; the last section's raw bytes are held apart.
- The block records are 17 bytes each from offset 0x2A1 of the last section's raw bytes; the walk ends at a record that does not fit there, one naming a stream of no bytes or a stream outside the image, its position computed without wrapping at 32 bits, and after a block whose record's flag byte is 0.
- Each block's stream is copied out, its place in the image set to 0xFF, and decoded into the image from that place: 32-bit little-endian words read most significant bit first, with literal bytes between them and the next word fetched as soon as one is used up; a two-byte copy at distances of 1 to 863, whose 9-bit value 0x1FF is the end mark, and a block copy at distances of 1 to 57,312 of up to 16,383 bytes, each from anywhere earlier in the image.
- The unpacked image is the whole image, patched in place: the section count one less, the entry point the dword at 0x295 of the last section's raw bytes plus that section's address and 0x299, the image size less the last section's size in memory, and, in the section table found through the optional header size the image holds after decoding, each parsed section but the last given its size in memory and address as its sizes and offsets, and the entry after them zeroed.
- A hash signature of the unpacked image's bytes detects it.

## A WWPack32-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as WWPack32-packed whose lowest section raw offset is 0 or past its image, whose image is empty, with a section's raw bytes past its image, with a block that does not decode (a word or literal byte past its stream, the word fetched after the end mark included, or a copy before the image, past it or of no bytes), whose header lies past its image, or whose last section has fewer than 0x299 raw bytes, gives no unpacked object, even when earlier blocks decoded; ASPack and NsPack are tried next, and when no packer then gives an image, `damaged-structure` is named and the scan is not wholly scanned.
- One whose last section has no raw bytes is not unpacked and no later packer is tried; unless a packer before it gave an image, `damaged-structure` is named and the scan is not wholly scanned.
- One with an empty section before a full one whose sizes the reference scanner's UPX test refuses, ending the scan before WWPack32, is not unpacked and names `damaged-structure`.
- One whose entry point has fewer than 200 bytes after it in the file is not unpacked, as the reference scanner ends its scan there before trying any packer after UPX; unless a packer before then gave an image, `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning WWPack32 unpacking off, it is not unpacked, `wwpack-packed-image` is named as not scanned and the scan is not wholly scanned.

## A WWPack32-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- One whose image is larger than the file-size limit, or larger than what remains of the scan-size limit, is not unpacked, names `file-size` or `scan-size`, and no later packer is tried.
- One whose image is larger than 1 GiB is not unpacked and no later packer is tried; `damaged-structure` is named.
- One whose image, last section's raw bytes and copy of the block being decoded together are larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Unpacking and every copy count against the scan time limit; a scan whose unpacking reaches it stops there and names `scan-time`.
