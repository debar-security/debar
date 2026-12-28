> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# yC-packed executables

What a scan finds inside a 32-bit Windows executable packed by yC (yoda's Crypter), one of the packers the supported signature format's reference scanner unpacks.

## A yC-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable with more than one section, whose entry point is its last section's address, rounded down to the section alignment, plus 0x60, holds one of yC's three entry forms, whose check is computed in 32-bit arithmetic that wraps, naming a first layer longer than 0x800 bytes and shorter than 0x2000, holds yC's store and loop after its first decryptor and is long enough to hold that first layer, wherever the entry point maps, is unpacked as yC-packed.
- One with an empty section before a full one is first tried as UPX-packed, as the reference scanner orders them, and is unpacked as yC-packed when UPX's decompressors give no image.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A yC-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The first layer, then each section, is decrypted in place in one copy of the file, byte by byte through the packer's 0x30-byte decryptor window as it is in the copy at that moment, with the reference scanner's instruction table: a decrement whatever its second byte, a rotation right for any second byte but a rotation left's, a rotation by the counter that takes three bytes, and a short jump whose displacement is signed.
- Each section but the last is decrypted from its raw offset, rounded down to the file alignment, for its declared raw size or up to the end of the unpacked image, whichever comes first, unless it has no raw bytes, starts at offset 0, or its name, read from the section table by its index after the first layer, begins with `rsrc`, `.rsr`, `relo`, `.rel`, `.eda`, `.rda`, `.ida`, `.tls` or `yC`.
- The unpacked image is the first bytes of the copy, as many as the file's length less the last section's declared raw size, with the section count one less, the 8 bytes at offset 0x68 of the optional header cleared, the entry point taken from offset 0xA0F of the packer's data (a byte of it past the end of the file read as 0), and the image size less the last section's size in memory; an image of no bytes, like any object of five bytes or fewer, is not made.
- A hash signature of the unpacked image's bytes detects it.

## A yC-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as yC-packed whose decryptor holds an instruction the reference scanner does not run, takes more than 100,000,000 short jumps over one layer or section, returns to an instruction it has already run for the same byte, or lies before the start of the file, or that has a section starting past the end of its unpacked image, or a first layer that starts or ends at 4 GiB or past it, gives no unpacked object; when no packer then gives an image, `damaged-structure` is named and the scan is not wholly scanned.
- One with an empty section before a full one whose sizes the reference scanner's UPX test refuses, ending the scan before yC, is not unpacked and names `damaged-structure`.
- One whose entry point has fewer than 200 bytes after it in the file is not unpacked, as the reference scanner ends its scan there before trying any packer after UPX; unless a packer before then gave an image, `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning yC unpacking off, it is not unpacked, `yc-packed-image` is named as not scanned and the scan is not wholly scanned.

## A yC-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- Unpacking makes no check of its copy of the file against the file-size or scan-size limit: a file within them is unpacked, and its unpacked image is scanned when it fits what remains of the scan-size limit, as any object is.
- One whose file is larger than 1 GiB is not unpacked and no later packer is tried; unless a packer before it gave an image, `damaged-structure` is named.
- One whose copy of the file is larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Unpacking counts against the scan work limit; a scan whose unpacking reaches it stops there and names `scan-work`.
