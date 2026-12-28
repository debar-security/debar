> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Cabinet archives

What a scan finds inside a Microsoft Cabinet (CAB) archive, and how each entry is tested, as a user of the supported signature format observes it.

## A CAB's Files Are Scanned As Objects Of Their Own

- Each listed file is an object one level below the cabinet, in the order of the cabinet's file list, holding the bytes at its offset and length within its folder.
- Files stored, or compressed with MSZIP, Quantum or LZX, are decoded, whether each has a folder of its own or many share one, and whatever order they are listed in.
- A file of length zero is not an object.
- A detection in a file is reported on the file.

## Each CAB Entry Is Tested Against Container Signatures By Its Name, Size And Position

- Every listed file is tested before it is extracted, whether or not it is then scanned.
- The name tested is the bytes of the name as stored, unchanged.
- The compressed size tested is zero, the real size is the size the entry declares, and the position counts listed files from 0.
- The container tested is the cabinet, of its own kind.

## A CAB Archive After Other Bytes Is Scanned From Its Header When Every Entry Reads

- An object that is not a cabinet and holds the cabinet signature after its first byte has a cabinet one level below it, from the signature for the length its header declares, and that cabinet's files are scanned.
- One whose header declares a length of 0 reaches to the end of that object.
- One whose header declares a length from 6 to 35, too short to hold that header, is scanned as the bytes it declares, and none of its files. One that declares 1 to 5 is not scanned. Either is named damaged, and behind the end of a document or an archive its files are still scanned as what follows that end.
- Such a cabinet holding an entry whose folder does not exist is not scanned.

## A CAB Entry Whose Folder Does Not Exist Is Passed Over

- It is neither tested nor scanned, and takes no position.
- The entries after it are tested and scanned.
- `damaged-structure` is named among the limits reached.
- A cabinet whose every entry is passed over still names `damaged-structure`.

## A CAB File Cut Short By Damage Keeps What Its Folder Gave

- A stored file whose folder's data ends early holds the whole 4,096-byte runs, counted from its own start, that the data held.
- An MSZIP block that fails to decode keeps what was decoded of it, followed by zeros to 32 KiB, and the blocks after it are still decoded.
- The block after one that failed is looked for again from inside what that block was decoded from: from the furthest of the end of its mark, the start and the end of the last code lengths read in it, and the start of the 4,096-byte run of the folder's data it failed in. Bits already taken from the data at the place the search goes back to are searched first, also where they came from the run before. So the blocks it was decoded over are decoded too, where they start in that run.
- An MSZIP block whose codes of at most 9 bits, or for distances 6, leave none unused is decoded by them, whatever longer codes it lists.
- An MSZIP file whose folder's data ends early holds what was decoded and zeros after it, up to 32 KiB of the block being decoded.
- A file at a higher offset in that folder holds only bytes the folder still had when its data ended, and is empty when it had none.
- A file listed after it at a lower offset in that folder holds the same bytes it holds when listed first.
- An LZX file holds the whole 32 KiB frames its folder decoded before the damage, and nothing of the frame being decoded.
- An LZX frame whose uncompressed data lacks only its last one or two bytes at the end of the folder's data is kept, with zeros in their place, and the file names `damaged-structure`.
- An LZX frame whose coded data lacks its last one or two bytes at the end of the folder's data is never handed on whole: whether it is decoded from the zeros in their place or lost, the file names `damaged-structure`.
- After an LZX folder fails to decode, a file at a higher offset in that folder is empty.
- An LZX folder whose last data block is first read after its last frame has begun decodes that frame as a whole 32 KiB, so the frame is lost however valid its data, and the file names `damaged-structure`; split so that the last block is read sooner, the same data decodes whole.
- A file left shorter than it declares, or empty, or decoded at or after an MSZIP block that failed to decode, names `damaged-structure` among the limits reached.

## A CAB File's LZX Folder Is Decoded Whole However Far Back Its Matches Refer

- An LZX folder is decoded holding its whole window, at most 2 MiB, whatever `memory.decoder` is; that window is held outside `memory.decoder` only while the folder decodes.
- How far a match refers back is measured in the window, from the byte it writes to the byte it copies, so an offset larger than the window that copies a recent byte refers back only that far.

## A CAB File's LZX Folders Are Kept Together Within limits.decoded-solid-archive-size

- An LZX folder is decoded as far as each of its files needs when the walk reaches that file, so a file is scanned before anything after it in its folder is decoded.
- What a folder decoded is kept, and its files are read from it, so each byte is decoded once while the folder's history is held between its files.
- An LZX folder whose history does not fit `memory.decoder` between its files is decoded again from its start, as far as it had reached, when its next file needs more.
- A folder is kept only as far as its decoded bytes, with those of the folders the scan keeps at that moment at every depth, fit within `limits.decoded-solid-archive-size`.
- Its files kept whole are scanned; a file past what was kept is not, `decoded-solid-archive-size` is named among the limits reached, and the scan is not wholly scanned.
- A file of an enclosing folder listed after a nested cabinet whose folder was refused still holds its own bytes.
- A later file of an LZX folder cut short for another reason names that reason, such as `damaged-structure` for a file reaching past the largest file end, whatever else stops the folder.

## The MSZIP Histories Of A CAB's Folders Are Held Together Within memory.decoder

- An MSZIP folder's 32 KiB history counts against `memory.decoder` while the folder is decoded, together with every other such history held at that moment, at every depth; an LZX folder's history counts only while the walk is between its files.
- A folder whose history does not fit what remains has none of its files scanned; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- A file of an enclosing folder listed after a nested cabinet whose folder was refused still holds its own bytes.
- `memory.produced-bytes` does not change which folders are decoded.

## A CAB File Over A Size Limit Is Cut To Fit

- A file larger than the file-size limit, or than what remains of the scan-size limit, is cut to fit, and those bytes are scanned.
- A file cut to the file-size limit raises no limit alert.
- Once the scan-size limit is spent, the cabinet ends after the next entry is tested.
- A file left unscanned because the scan-size limit is spent names `scan-size` among the limits reached, unless it is empty.
- The file-count limit ends the cabinet, and is reported when limit alerts are asked for.

## Calls In A CAB File's LZX Folder Are Translated Back To Relative Targets

- In an LZX folder that declares a translation size, the translation size and the four bytes after each E8 byte, the call target, are read as signed 32-bit values.
- A target from 0 and below the translation size becomes the target less the E8 byte's position in the folder.
- A negative target no further below 0 than that position, and below the translation size, becomes the target plus the translation size.
- Any other target is left as it is.
- E8 bytes in the last 10 bytes of each 32 KiB frame are left as they are, and the four bytes after each E8 byte the search reaches are not searched for another, whether or not its target was turned.
- A folder that declares no translation size is left as it decodes.

## A CAB File Compressed With Quantum Is Decoded At Every Window Size

- A Quantum folder is decoded at every window size from 2^10 to 2^21 bytes, over any number of data blocks.
- It is decoded holding its whole window, whatever `memory.decoder` is; that window counts against `memory.decoder` only while the walk is between the folder's files, and a folder whose window does not fit there is decoded again from its start, as far as it had reached, when its next file needs more.
- What a Quantum folder decoded is kept within `limits.decoded-solid-archive-size`, with what LZX folders keep: a file past what was kept is not scanned, and names `decoded-solid-archive-size`.

## A CAB File Of A Quantum Folder That Fails To Decode Keeps The Whole Windows Before The Failure

- When a Quantum folder's data ends early or cannot be decoded, a file holds the bytes up to the last window boundary, counted from the folder's start, that was decoded before the failure.
- The folder's data is read in runs of 4,096 bytes from its start, and a run that reaches a data block cut short gives nothing.
- A file at a higher offset listed after it is empty, and a file listed after it at a lower offset holds the same bytes it holds when listed first.
- In a window smaller than 32 KiB, a file ending inside a match that also crosses a window boundary after the file's end holds only the whole windows before its end, however valid the data; a file that reaches the match's end is whole.
- Each data block's frame of 32 KiB is decoded from that block alone, and only zero bytes may follow it there: a frame decoded past its block's end is decoded from bits the data lacks, and where anything else is passed over, every byte after that frame is as if decoded from such bits. So is every byte decoded past the length the block declares, and every byte after the frame of a block that declares more than 32 KiB.
- A file decoded from bits its folder's data lacks, or holding bytes copied from before its folder's start or anything after them, keeps those bytes.
- Every such file names `damaged-structure` among the limits reached, so a cabinet in which nothing is detected is not wholly scanned, never clean.

## A CAB File Of A Folder Whose Compression Cannot Be Decoded Is Tested And Not Scanned

- Its entry is tested against container signatures.
- It is not scanned, and names `damaged-structure`.
- A compression none of stored, MSZIP, Quantum or LZX, an LZX window outside 2^15 to 2^21 bytes and a Quantum window outside 2^10 to 2^21 bytes cannot be decoded.

## What Follows A CAB Is Scanned As Extra Content

- A cabinet ends where the furthest of these does: the length its header declares, its tables, and the data blocks of each of its folders, whether or not a file lies in it. What follows that end, from its first byte that is not zero, is an object one level below the cabinet, scanned after the cabinet's files as extra content (`extra-content`), so a cabinet appended to another is read. An ISO 9660 or UDF image or an HFS+ volume there begins at its own start, the zeros before its first mark included.
- A cabinet that ends the object, or that zeros alone follow, has none.
- The comparison report neither scans nor names it.

## A CAB Holding Data No File Was Read From Is Incomplete, Naming It

- A cabinet with nothing detected is `incomplete`, never `clean`, when it holds data that was read into no file handed on for scanning and nothing else names it.
- A folder that holds more than its listed files cover, or that decodes to more than its data blocks declare, names `content-found-and-not-handed-on` with the cause `not-accounted-for`.
- A folder no file lies in, compressed data left in a folder's blocks after what its files decoded from, and bytes in none of the cabinet's tables or folders name `bytes-in-use` with the same cause.
- Bytes in an MSZIP folder before a block's mark name `damaged-structure`.
- So does a cabinet that states one thing twice and not alike: where its table of files is, its own length and the end of its tables and folders, or the two lengths of a stored block, one that decodes to nothing among them. So does one shorter than its own length or its folders' blocks state.
- A cabinet whose files cover its folders whole names nothing, whatever compresses them, and neither do its reserved fields.
- Nothing here is named in the comparison report.
