> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Upack-packed executables

What a scan finds inside a 32-bit Windows executable packed by Upack, one of the packers the supported signature format's reference scanner unpacks.

## A Upack-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable is unpacked as Upack-packed in each of the forms the reference scanner recognises: three sections with a 0x148-byte optional header, the code at its entry point loading the packer's table from past its lowest section, as Upack 0.39 and two later versions write it; or, while UPX, FSG or MEW unpacking is on, two sections, the first with no bytes in the file and room in memory and the second with both, its entry point starting as Upack 0.39 or as Upack 1.1 and 1.2 write it.
- Its data is decoded as the packer's LZMA variant, and the calls the packer rewrote are restored.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A Upack-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The image is the executable the reference scanner rebuilds: a fixed header and one section holding the bytes from the start of the working image for three sections, or from the first section's address for two, as many as the packer's table says it decodes, behind a section named `empty` when the first section starts past 4,096 bytes.
- Its entry point is the one the packer's table holds, taken as an offset from the first section for three sections, as the reference scanner takes it.
- A match may copy from anywhere in the working image, before the decoded data too, as the reference scanner's decoder does.
- The entry code's jumps are read as the reference scanner reads them on x86-64: the short jump to the stub, and the stub's short jump where it gives the decoder head's address, by a signed byte, so 0x80 or more jumps backward; the stub's short jump where it gives the count's place, and the `jecxz`, by an unsigned byte.
- The sections' rooms are added as 32-bit numbers, as the reference scanner adds them, so rooms that add up past 2^32 give the working image their sum less 2^32.
- A hash signature of the unpacked image's bytes detects it.

## A Upack-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as Upack-packed whose entry code or tables fail a test the reference scanner makes, whose literal context lies outside 0 to 6 bits, whose data does not decode, or which marks fewer rewritten calls than it declares, is not unpacked as Upack-packed and is tried as UPX-packed next; if nothing unpacks it, it gives no unpacked object, `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning Upack unpacking off, the three-section forms are not unpacked, `upack-packed-image` is named as not scanned and the scan is not wholly scanned; the two-section forms are still unpacked while UPX, FSG or MEW unpacking is on, as the reference scanner unpacks them.
- With switch lines turning UPX, FSG and MEW unpacking all off, the two-section forms are not unpacked, whether Upack unpacking is on or off, as the reference scanner gates them; `upack-packed-image` is named as not scanned and the scan is not wholly scanned.
- A two-section file whose optional header is 0x148 bytes is unpacked as a two-section form only with Upack unpacking off, as the reference scanner tries it.
- An executable with a section whose room has its top bit set is not tried as any packer, as the reference scanner refuses its header.

## A Upack-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- An executable whose working image is larger than the file-size limit or what remains of the scan-size limit is not unpacked and names that limit.
- Its working image is its three sections' room in memory together for three sections, and the second section's address plus the first and second sections' room for two.
- Beside the working image it holds the file's prefix or the second section's raw data, whichever is larger: the prefix through the first section's raw data for three sections, and the prefix before the second section's raw data for two.
- The two are held within what remains of `memory.decoder` beside the decoder memory already held, such as an enclosing MSZIP CAB folder's history; one that does not fit is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Decoding counts against the scan work limit; a scan whose decoding reaches it stops there and names `scan-work`.
