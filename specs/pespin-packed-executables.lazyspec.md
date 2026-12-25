> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# PESpin-packed executables

What a scan finds inside a 32-bit Windows executable packed by PESpin, one of the packers the supported signature format's reference scanner unpacks.

## A PESpin-Packed Windows Executable's Unpacked Image Is Scanned As One Object

- A 32-bit Windows executable with more than one section, whose entry point lies in its last section with more than 0x321B of that section's bytes in the file from the entry point on (exactly 0x321B is not enough), and holds PESpin's call and stack read 4 bytes in, is unpacked as PESpin-packed.
- It is tried after Upack, FSG and UPX have given no image the reference scanner unpacks, and before NsPack, as the reference scanner orders them; an image only Debar unpacks as UPX-packed is scanned whether or not a later packer gives an image, after every object the reference scanner scans, as content beyond the reference scanner's.
- The unpacked image is one object one level below the executable, typed from its bytes.
- A detection in the unpacked image is reported on that object.

## A PESpin-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans

- The loader's four layers are removed as the reference scanner removes them, the third keyed by a checksum of the file's bytes up to the length the loader names.
- A section the loader names for decryption or for its section program holds, in the image, its bytes as those leave them, taken in table order over the file in place, so a section overlapping another section or the loader holds that one's changes; a section with no bytes in the file named for the section program is left as it is.
- Each section the loader names as compressed is decoded as FSG decodes into its size in memory; a stream whose end mark comes early leaves zeros in the rest.
- The first section holding the resources address the loader names, among the first 32 and not compressed, keeps its bytes before that address and decodes the rest into its size in memory; when that decoding fails the section is kept as it is.
- The image holds every section but the loader's, in table order, at image base 0x400000 with entry point 0x1000, a section named `empty` first when the first section starts past the end of the rebuilt header's pages.
- A hash signature of the unpacked image's bytes detects it.

## A PESpin-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone

- An executable recognised as PESpin-packed whose loader lies past its last section's bytes, whose loader's fixed fields differ from PESpin's, whose loader names a checksum over the whole file or more, whose loader or section program holds an instruction the reference scanner does not run or does not end where the reference scanner expects, whose section named for decryption has no bytes in the file, whose compressed section has no size or does not decode, whose sections' data, counted section by section in table order, passes 1 GiB, whose sections are all empty or whose image would hold more than 96 sections gives no unpacked object, and NsPack is tried next; when no packer then gives an image, `damaged-structure` is named and the scan is not wholly scanned.
- One whose entry point has fewer than 200 bytes after it in the file is not unpacked, as the reference scanner ends its scan there before trying any packer after UPX; unless a packer before then gave an image, `damaged-structure` is named and the scan is not wholly scanned.
- With a switch line turning PESpin unpacking off, it is not unpacked, `pespin-packed-image` is named as not scanned and the scan is not wholly scanned.

## A PESpin-Packed Executable Past A Limit Is Not Unpacked And Names The Limit

- An executable whose own length is larger than what remains of the scan-size limit is not unpacked, names `scan-size`, and no later packer is tried.
- One whose file is larger than 1 GiB is not unpacked and no later packer is tried; unless a packer before it gave an image, `damaged-structure` is named.
- One whose compressed sections' sizes in memory together are larger than the file-size limit is not unpacked, names `file-size`, and NsPack is tried next.
- One whose file, the 64 KiB it reads at a time to check it, and decoded sections held together are larger than what remains of `memory.decoder` beside the decoder memory already held is not unpacked and names `decoder`, the scan is not wholly scanned, and NsPack is tried next.
- Unpacking counts against the scan work limit; a scan whose unpacking reaches it stops there and names `scan-work`.
