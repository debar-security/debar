> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# FSG-packed executables

What a scan finds inside a 32-bit Windows executable packed by FSG, one of the packers the supported signature format's reference scanner unpacks.

## An FSG-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable with a section that has room in memory and no bytes in the file, followed by one with both, is unpacked as FSG-packed in each of the forms the reference scanner recognises: its entry point exchanging the stack with a word of the second section, as FSG 2.0 writes it; loading the packer's data from the headers, as FSG 1.33 writes it; or loading three registers, the first from the headers, as FSG 1.31 writes it.
- Each of its streams is decompressed into the first section's room, after Upack and before UPX are tried, as the reference scanner orders them.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## An FSG-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- For FSG 2.0, the image is the executable the reference scanner rebuilds: a fixed header and one section holding all of the first section's room, the decompressed bytes and the zeros after them.
- For FSG 1.33 and 1.31, it is a fixed header and one section for each stream, ordered by the address the packer's data gives it, each holding exactly that stream's decompressed bytes.
- A section named `empty` comes first when the lowest section starts past the end of the rebuilt header's pages.
- When the sections and that `empty` section are more than 96, the image is the decompressed bytes alone, back to back in the packer's order, then zeros to the first section's room, with no header.
- Its entry point is the one the packer's data holds for FSG 2.0, and the target of the jump the entry code ends with for FSG 1.33 and 1.31.
- A word in FSG 1.31's section list with a byte of 0x80 or more is read as the reference scanner reads it on x86-64, its bytes taken as signed.
- A hash signature of the unpacked image's bytes detects it.

## An FSG-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as FSG-packed whose entry code or the packer's data fail a test the reference scanner makes, or whose data does not decompress, is tried as UPX-packed next; if nothing unpacks it, it gives no unpacked object, `damaged-structure` is named and the scan is not wholly scanned.
- A match reaching before the start of its own section's decompressed bytes is data that does not decompress.
- One whose first section's room is not larger than the second section's bytes, or whose packer's data has no bytes before the second section, is not unpacked and not tried as UPX-packed; `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning FSG unpacking off, it is not unpacked as FSG-packed, `fsg-packed-image` is named as not scanned and the scan is not wholly scanned.

## An FSG-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- An executable whose first section's room, second section's bytes or packer's data is larger than the file-size limit or what remains of the scan-size limit is not unpacked, is not tried as UPX-packed, and names that limit.
- An FSG 1.31 executable is held to its sizes and these limits only once the source and destination its entry code loads pass the reference scanner's tests, which come first; one whose source or destination fails them is tried as UPX-packed next, whatever its sizes.
- One whose first section's room, with its second section's bytes in the file held beside it, is larger than what remains of `memory.decoder` beside the decoder memory already held, such as an enclosing MSZIP CAB folder's history, is not unpacked and names `decoder`, and the scan is not wholly scanned.
- Decompressing counts against the scan work limit; a scan whose decompressing reaches it stops there and names `scan-work`.
