> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Petite-packed executables

What a scan finds inside a 32-bit Windows executable packed by Petite 2.x, one of the packers the supported signature format's reference scanner unpacks.

## A Petite-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable whose entry point moves its last section's address in memory into a register (`B8` and that address with the image base added) is unpacked as Petite 2.2-packed; one whose entry point moves its second-last section's address is unpacked as Petite 2.1-packed.
- It is tried after MEW, Upack, FSG and UPX have given no image the reference scanner unpacks, and before PESpin and NsPack, as the reference scanner orders them.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A Petite-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The executable is loaded into one working image from its lowest section address to the highest end of a section's raw bytes, each section with a raw offset at its address, and every step reads and writes that image in place, bounded only by its ends.
- The packer's table is read from the working image as each entry is reached: a move shifts words within the image, and a section is decoded from its stream to its address.
- The first section after the table's start or after a move begins at the start of the executable's section that holds it.
- Petite's own code is cut from the end of a section wherever its mark is found; the original entry point is recovered from it, through the import walk for Petite 2.2, is the first section's address when that walk leaves the working image, and is 0 without the code.
- The image holds every section and empty section of the table sorted by address, each reaching the next one's address in memory, at the executable's image base with the recovered entry point and the executable's resources directory entry, a section named `empty` first when the first section starts past the end of the rebuilt header's pages.
- A hash signature of the unpacked image's bytes detects it.

## A Petite-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as Petite-packed whose table, streams, moves or matches leave the working image, whose table names no section or more than 96, whose section lies in none of the executable's sections, whose stream offset overflows, whose image would hold more than 96 sections, or whose entry point marks level-zero compression gives no unpacked object, and PESpin and NsPack are tried next; when no packer then gives an image, `damaged-structure` is named and the scan is not wholly scanned.
- So does one whose working image would hold no bytes, one with a section that has a raw offset and no raw size, and one with an empty section whose sizes end the scan at UPX's size test, and no later packer is tried.
- One whose entry point has fewer than 200 bytes after it in the file is not unpacked, as the reference scanner ends its scan there before trying any packer after UPX; unless a packer before then gave an image, `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning Petite unpacking off, it is not unpacked, `petite-packed-image` is named as not scanned and the scan is not wholly scanned.

## A Petite-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- An executable whose working image is larger than the file-size limit names `file-size`, and one whose working image is larger than what remains of the scan-size limit names `scan-size`; it is not unpacked and no later packer is tried.
- One whose working image is larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked, names `decoder`, and the scan is not wholly scanned.
- The table's moves and the import walk count against the scan work limit; a scan whose unpacking reaches it stops there and names `scan-work`.
