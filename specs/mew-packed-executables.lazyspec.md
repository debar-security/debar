> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# MEW-packed executables

What a scan finds inside a 32-bit Windows executable packed by MEW, one of the packers the supported signature format's reference scanner unpacks.

## A MEW-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable with a section with no bytes in the file followed by one with bytes, whose entry point holds a jump to file offset 0x154 or 0x158, is unpacked as MEW-packed from the loader bytes it finds there, whether or not it has 168 bytes after its entry point.
- It is tried first, before Upack, FSG, UPX and NsPack, as the reference scanner orders them; one MEW does not unpack is tried by them next.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A MEW-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- Unpacking works in one buffer, the empty section's room followed by the next section's room holding its bytes, and every read and write is bounded by the whole buffer, so a pass may write over input it has not read yet.
- In the plain form, each pass is decompressed in the bit format FSG uses, and the image holds one section per pass, from the previous pass's end to its own output's end rounded up to 0x1000, a section of no size included.
- In the LZMA form, after its passes, each block is decoded as LZMA with 4 literal context bits, no literal position bits and 2 position bits, its first stream byte ignored, its probability table at the place in the buffer the packer's data names, a match past the block's length cut short and an end mark leaving the buffer's bytes as they are; the image is one section, the empty section's room, holding whatever the buffer holds there, the probability table included.
- In the LZMA form's special variant, after its first block that is not empty, each E8 and E9 operand over the length the packer's data gives is turned from its stored big-endian value into the call it was, when that length is 5 or more.
- The image is the executable the reference scanner rebuilds: a fixed header and its sections from the first section's address, each section's address, size in memory and size in the file rounded up to 0x1000, after a section named `empty` when the first section starts past the end of the header's pages.
- Its entry point is the original entry point the packer's data gives less the image base.
- A hash signature of the unpacked image's bytes detects it.

## A MEW-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as MEW-packed whose loader runs past the end of the file, whose loader points outside the section after the empty one, whose sections' sizes fail a test the reference scanner makes, whose LZMA call points outside the second section, whose passes or blocks reach outside the buffer, reach back before their own output or end below an earlier pass, whose plain form needs more than 96 sections or runs past the empty section's room, gives no unpacked object; `damaged-structure` is named and the scan is not wholly scanned.
- One with fewer than 168 bytes after its entry point is then unpacked by no other packer.
- With a switch line turning MEW unpacking off, it is not unpacked, `mew-packed-image` is named as not scanned and the scan is not wholly scanned.

## A MEW-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- An executable whose empty section's room, or the next section's room or bytes, alone or the two rooms together, are larger than the file-size limit or what remains of the scan-size limit is not unpacked, names that limit and is tried by no other packer.
- One whose two sections' rooms together are larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Unpacking counts against the scan work limit, every LZMA block resetting its probability table included; a scan whose unpacking reaches it stops there and names `scan-work`.
