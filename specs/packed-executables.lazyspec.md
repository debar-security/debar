> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Packed executables

What a scan finds inside a Windows executable packed by a packer the supported signature format's reference scanner unpacks.

## A UPX-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable is unpacked when its first section with no bytes in the file and room in memory is followed by one with both, and that second section's data decodes as an NRV2B, NRV2D or NRV2E stream.
- It is unpacked whichever of the three decoders the code at the entry point names, and when it names none.
- The packed data may start at its section's start, or where the code at the entry point loads it from, up to 4,095 bytes in.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A UPX-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- When the decoded data holds the program's own header, the image is that header behind a fixed DOS header, with its sections laid out back to back from the first section-alignment boundary after the section table; where the decoded data holds more than one header, the image is built from the one the reference scanner builds it from.
- When the decoded data holds no header, the image is the decoded data behind a fixed header, its length rounded up to 4,096 bytes.
- When the program's header lists a section outside the decoded data, the image is the decoded data, as long as both sections' room in memory together, with the table entries of the sections before that one already rewritten, as the reference scanner leaves them.
- A hash signature of the unpacked image's bytes detects it.

## A Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- Data that decodes as none of the three streams gives no unpacked object.
- When the code at the entry point names a decompressor and nothing is unpacked, because its packed data is under 26 bytes, its room in memory is no larger than its packed data, or its data decodes as none of the three streams and is not left for UPX's LZMA method below, `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.
- A 64-bit Windows executable is never unpacked.
- An executable whose packed data is under 26 bytes, or whose two sections' room in memory together is no larger than its packed data, is not unpacked.
- An executable with fewer than 168 bytes from its entry point to its end is not unpacked.
- With a switch line turning UPX unpacking off, nothing is unpacked; an executable whose entry point names a decompressor and whose sections are laid out for unpacking names `upx-packed-image` as not scanned, and the scan is not wholly scanned. An executable that is not packed names nothing, whichever of UPX unpacking, section hashes and certificates its switch line turns off.
- Known exception, a defect: an executable whose entry point holds UPX's LZMA decompressor, declaring an output no longer than the image the three streams gave or, when they gave none, its room in memory, is not unpacked, though the reference scanner unpacks it; `undecoded-compression` is named among the limits reached, and the scan is not wholly scanned.
- One whose LZMA decompressor declares a longer output is unpacked only when one of the three streams decodes, as the reference scanner does; when none decodes, `damaged-structure` is named and the scan is not wholly scanned.

## An Unpacked Image Past A Limit Is Not Unpacked And Names The Limit

- An executable whose room in memory or packed data is larger than the file-size limit or what remains of the scan-size limit is not unpacked, and names that limit.
- The size limits are checked first: an executable they refuse names the size limit and not `decoder`.
- With limit alerts asked for, that limit's alert is reported.
- Unpacking holds the executable's packed data and a working image of its room in memory plus 8,192 bytes, together never more than `memory.decoder`.
- An executable laid out as a UPX-packed one whose room in memory and packed data need more than that is not unpacked, whatever its size, whatever its entry point holds and however few bytes follow it, so long as its entry point lies in the file; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- Packed data under 26 bytes, or no smaller than the room in memory, is refused before that bound: a named decompressor there names `damaged-structure`, not `decoder`.
- An executable whose entry point lies in no byte of the file is not unpacked and names no limit, even past that bound: without the code at its entry point no decompressor can be recognised, and the reference scanner unpacks none either.
- Decoding counts against the scan time limit; a scan whose decoding reaches it stops there and names `scan-time`.
