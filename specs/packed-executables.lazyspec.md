> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Packed executables

What a scan finds inside a Windows executable packed by a packer the supported signature format's reference scanner unpacks.

## A UPX-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable is unpacked when its first section with no bytes in the file and room in memory is followed by one with both, and that second section's data decodes as an NRV2B, NRV2D or NRV2E stream or, when the code at the entry point holds UPX's LZMA decompressor, in a form the reference scanner recognises or as UPX 3.94 and later write it, as an LZMA stream.
- An LZMA stream is read with the properties that decompressor fixes or holds, into as many bytes as it declares.
- It is unpacked whichever of the three decoders the code at the entry point names, and when it names none.
- The packed data may start at its section's start, or where the code at the entry point loads it from, up to 4,095 bytes in.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A UPX-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- When the decoded data holds the program's own header, the image is that header behind a fixed DOS header, with its sections laid out back to back from the first section-alignment boundary after the section table; where the decoded data holds more than one header, the image is built from the one the reference scanner builds it from.
- When the decoded data holds no header, the image is the decoded data behind a fixed header, its length rounded up to 4,096 bytes.
- When the program's header lists a section outside the decoded data, the image is the decoded data, as long as both sections' room in memory together, with the table entries of the sections before that one already rewritten, as the reference scanner leaves them.
- An image LZMA decodes is as long as the image the three streams gave or, when they gave none, both sections' room in memory together: the image built from the decoded data as above, then the decoded data and the bytes left past it.
- The LZMA decompressor UPX 3.94 and later write unpacks to the bytes the reference scanner unpacks from the same data under the form it recognises; it is read only when the three streams give no image, so the image they give is kept, as the reference scanner keeps it.
- An LZMA stream that ends before its declared output gives the image built from what it decoded, as the reference scanner builds it; `damaged-structure` is named among the limits reached, and without a detection the scan is not wholly scanned.
- A hash signature of the unpacked image's bytes detects it.

## A Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- Data that decodes as none of the three streams, and is not decoded as an LZMA stream, gives no unpacked object.
- When the code at the entry point names a decompressor and nothing is unpacked, because its packed data is under 26 bytes, its room in memory is no larger than its packed data, or its data decodes as none of the three streams and as no LZMA stream it is read as below, `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.
- A 64-bit Windows executable without UPX's pack header is never unpacked.
- An executable whose packed data is under 26 bytes, or whose two sections' room in memory together is no larger than its packed data, is not unpacked.
- An executable with fewer than 168 bytes from its entry point to its end is not unpacked by any packer but MEW, which the reference scanner tries before it counts them.
- With a switch line turning UPX unpacking off, nothing is unpacked; an executable whose entry point names a decompressor and whose sections are laid out for unpacking names `upx-packed-image` as not scanned, and the scan is not wholly scanned. An executable that is not packed names nothing, whichever of UPX unpacking, section hashes and certificates its switch line turns off.
- An executable whose entry point holds UPX's LZMA decompressor, declaring an output no longer than the image the three streams gave or, when they gave none, its room in memory, is read as an LZMA stream, and that result replaces theirs, as the reference scanner's does: data that is no LZMA stream, or properties out of range, gives no unpacked object, `damaged-structure` is named, and the scan is not wholly scanned.
- An LZMA stream whose end marker leaves its range coder unfinished is no LZMA stream, as the reference scanner reads it.
- One whose LZMA decompressor declares a longer output is unpacked only when one of the three streams decodes, as the reference scanner does; when none decodes, `damaged-structure` is named and the scan is not wholly scanned.

## An Unpacked Image Past A Limit Is Not Unpacked And Names The Limit

- An executable whose room in memory or packed data is larger than the file-size limit or what remains of the scan-size limit is not unpacked, and names that limit.
- The size limits are checked first: an executable they refuse names the size limit and not `decoder`.
- With limit alerts asked for, that limit's alert is reported.
- Unpacking holds the executable's packed data and the 2 bytes after it, a working image of its room in memory plus 8,192 bytes and, while LZMA decodes, its probability tables and 64 KiB of decoded output in hand, together held within what remains of `memory.decoder` beside the decoder memory already held, such as an enclosing MSZIP CAB folder's history; when those do not fit, the executable is left packed and `decoder` is named.
- Before LZMA decodes over an image the three streams rebuilt, that image is copied over the working image; a copy that does not fit what remains of `memory.decoder` is not made, nothing is unpacked, and `decoder` is named.
- An executable laid out as a UPX-packed one whose room in memory and packed data need more than that is not unpacked, whatever its size, whatever its entry point holds and however few bytes follow it, so long as its entry point lies in the file; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- Packed data under 26 bytes, or no smaller than the room in memory, is refused before that bound: a named decompressor there names `damaged-structure`, not `decoder`.
- An executable whose entry point lies in no byte of the file is not unpacked and names no limit, even past that bound: without the code at its entry point no decompressor can be recognised, and the reference scanner unpacks none either.
- Decoding counts against the scan work limit; a scan whose decoding reaches it stops there and names `scan-work`.

## A UPX-Packed 64-Bit Windows Executable Is Unpacked Only As Unproved Extra Content

- A 64-bit Windows executable is UPX-packed when its first section with no bytes in the file and room in memory is followed by one with both, and UPX's pack header for a 64-bit Windows executable, its checksum right, lies in the 1,024 bytes from 64 bytes before that second section's data.
- A scan does not unpack it: `not-built` is named among the limits reached, and without a detection the scan is not wholly scanned.
- `debar comparison-report --unproved-extra-content` unpacks it as extra content, one object one level below the executable, when the packed data after the pack header decodes, by the method the pack header names, as an NRV2B, NRV2D or NRV2E stream, or as an LZMA stream with the properties its first two bytes hold.
- The unpacked image is the executable's bytes before its program header, then the program header and section table UPX stored after the decoded data, then the decoded data from the first section's address, each section placed in the file at its address in memory and as long as its room in memory rounded up to the section alignment.
- The calls, jumps and conditional jumps UPX's filter rewrote in the program's code hold their own targets again.
- Data that does not decode, a stored header that is not a 64-bit program's, a filter UPX does not write for 64-bit executables, or a section outside the decoded data gives no unpacked object, and `damaged-structure` is named.
- With a switch line turning UPX unpacking off, nothing is unpacked, `upx-packed-image` is named as not scanned, and the scan is not wholly scanned.
