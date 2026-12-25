> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# NsPack-packed executables

What a scan finds inside a 32-bit Windows executable packed by NsPack, one of the packers the supported signature format's reference scanner unpacks.

## An NsPack-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable whose entry point, or the target of a jump at its entry point, holds the NsPack loader's first instructions as the reference scanner recognises them is unpacked as NsPack-packed.
- It is tried last, when Upack, FSG and UPX have given no image the reference scanner unpacks, as the reference scanner orders them; an image only Debar unpacks as UPX-packed is scanned whether or not a later packer gives an image, after every object the reference scanner scans, as content beyond the reference scanner's.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## An NsPack-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The image is the executable the reference scanner rebuilds: a fixed header and one section at the first section's address holding the whole unpacked length the packer's data declares.
- A section named `empty` comes first when the first section starts past the end of the rebuilt header's pages.
- Its entry point is the target of the jump 0x27A bytes past the loader, whatever byte stands where that jump's opcode is.
- The packer's data is found where the loader points, one zero word before it skipped.
- Its stream is decoded as LZMA with the properties byte the packer's data gives, each value the reference scanner accepts included, up to 12 literal context and literal position bits together, and its first byte is ignored.
- A stream whose end mark comes before the declared unpacked length leaves zeros in the rest of the section.
- The symbol that completes the unpacked length may read past the stream's declared end, as the reference scanner reads it; an earlier symbol that does is a stream that does not decode.
- A hash signature of the unpacked image's bytes detects it.

## An NsPack-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as NsPack-packed whose packer's data lies outside the file, whose declared unpacked length is zero or not its first section's size in memory, whose file ends before the packer's data's declared source length with its low byte set to 0xFF, whose original entry point's jump lies outside the file's sections, or whose stream does not decode, gives no unpacked object; `damaged-structure` is named and the scan is not wholly scanned.
- A stream does not decode when its properties byte is 0xE1 or more, its declared end is 13 bytes or fewer, a match reaches before the start of the image or past the unpacked length, or a short repeat comes first.
- One whose entry point has fewer than 200 bytes after it in the file is not unpacked, as the reference scanner ends its scan there before trying any packer after UPX; unless a packer before then gave an image, `damaged-structure` is named and the scan is not wholly scanned.
- One whose section with no bytes in the file is followed by one whose bytes are too few for UPX or no fewer than the two sections' room is not unpacked, as the reference scanner ends its scan before trying NsPack; `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning NsPack unpacking off, it is not unpacked, `nspack-packed-image` is named as not scanned and the scan is not wholly scanned.

## An NsPack-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- An executable whose declared unpacked length, or declared source length with its low byte set to 0xFF, is larger than the file-size limit or what remains of the scan-size limit is not unpacked and names that limit, whether UPX's checks or NsPack's own come to it first.
- One whose unpacked length, LZMA probability table and stream held together are larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Decoding counts against the scan work limit; a scan whose decoding reaches it stops there and names `scan-work`.
