> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# 7z archives

What a scan finds inside a 7z archive, and how each entry is tested, as a user of the supported signature format observes it.

## A 7z Archive's Files Are Scanned As Objects Of Their Own

- Each file of more than five bytes is an object one level below the archive, in the order of the archive's header.
- Files stored, or compressed with LZMA or LZMA2, alone or after the x86 or ARM branch filter, are decoded, whether each has a folder of its own or many share one.
- A header that is itself compressed is decoded first.
- Directories and empty files are not objects.
- A detection in a file is reported on the file.

## Each 7z Entry Is Tested Against Container Signatures By Its Name, Size And Position

- Every entry but a directory is tested, empty files included.
- The name tested is the low byte of each UTF-16 unit of the entry's name, up to the first unit whose low byte is zero, and empty when the archive holds no names.
- The compressed size tested is zero, and the real size is the size the header declares.
- The position counts every entry from 0, directories included.
- The container tested is the archive, of its own kind.

## A 7z Archive After Other Bytes Is Scanned From Its Signature

- An object that is not a 7z archive and holds the 7z signature has a 7z archive one level below it, from the signature to the object's end, and that archive's files are scanned.

## A 7z Archive Whose Header Cannot Be Read Has No Entry Tested Or Scanned

- A header whose check fails, that runs past the archive's end, or that follows a major version other than 0 makes nothing tested or scanned.
- A header naming more files with content than the streams it counts makes nothing tested or scanned.
- The check of the start header is not verified.
- A start header holding only zeros is recovered: the header is taken to run from the last header mark in the archive's final 500 bytes to its end.

## A 7z Folder That Fails To Decode Has Its First File Unscanned And The Rest Cut From What Was Decoded

- The file that starts a folder's decoding is not scanned when, by the time that file is decoded, the folder has failed to decode, has been decoded whole and fails its own check, or uses a method Debar treats as a failed decode, such as Deflate.
- A failure or a failed folder check found only after that file is scanned leaves it scanned, and names `damaged-structure`.
- Each later file of that folder is cut from what was decoded before the failure, followed by zeros, and is scanned when its own check holds or it has none.
- A PPMd folder whose stream holds bytes after what it decodes fails to decode, and keeps all it decoded.
- An LZMA folder whose declared size ends inside a match, the match running on past it, fails to decode, and keeps all it decoded.
- A PPMd folder whose model needs more than 1 GiB fails to decode.
- A BCJ2 folder whose call or jump stream fails to decode holds only zeros, but for the bytes handed on before the failure is found.
- A BCJ2 folder whose main stream fails to decode holds zeros up to where its main stream ends the folder, then what its main stream decoded, but for the bytes handed on before the failure is found.
- A file whose own check fails is not scanned, and the files after it still are.
- Each file left unscanned names `damaged-structure` among the limits reached, and the scan is not wholly scanned.

## An Encrypted 7z File Is Not Scanned, And It And Every Later Entry Are Tested As Encrypted

- No file of an encrypted folder is scanned, the later files of a solid one included.
- Files of folders that are not encrypted are still scanned.
- An archive whose header is encrypted has no entry tested or scanned.

## A 7z File Over A Size Limit Is Skipped Without Its Entry Test

- A file whose declared size is over the file-size limit, or over what remains of the scan-size limit, is neither tested nor scanned, and the files after it still are.
- The file-count limit ends the archive.
- The limit is reported when limit alerts are asked for.

## Every File Of A Solid 7z Folder Is Scanned In Work That Grows Linearly With The Folder

- Every file of a solid folder holding 1,000 files of 99 KiB each is scanned, at the default settings and with `memory.produced-bytes` at 64 KiB.
- Neither scan reaches a limit.

## A 7z Folder Whose LZMA Stream Leaves Its Range Coder Unfinished After Its End Marker Fails To Decode

- An LZMA stream whose end marker comes before its folder's declared size, with its range coder ending at zero, has every file within what it decoded scanned.
- The same stream with its range coder not ending at zero after the marker fails to decode: its first file is not scanned when the decoding that completes that file, at most 64 KiB past its end, reaches the marker, and is scanned with `damaged-structure` named when only later decoding reaches it; each later file is scanned when its own check holds.

## A 7z Archive Read Past Its Damage Names Damaged Structure

- With no size record, each folder holding files gives its whole size to one file, in header order, and the files after the last folder's are empty: folders of 10 and 20 bytes holding 2 and 1 files give files of 10, 20 and 0 bytes, and only the first is scanned.
- A folder whose stream ends before its declared size has its files cut from what was decoded followed by zeros, and scanned.
- A compressed header whose stream ends before its declared size is read with zeros after it, and its files are tested and scanned.
- Either names `damaged-structure` among the limits reached, and the scan is not wholly scanned.

## A 7z Folder Declaring More Than 1 GiB Has None Of Its Files Scanned

- Each of its files is still tested against container signatures.
- Files of the archive's other folders are scanned.
- `decoded-folder-size` is named among the limits reached, and the scan is not wholly scanned.
- An encrypted folder declaring more than 1 GiB has its files tested as not encrypted.
- With `limits.objects` at its default of 10,000 and no file counted before the folder is reached, such a folder holding 20,000 files has its last file tested against container signatures, and `decoded-folder-size` is the only limit reached.

## A 7z Folder Compressed With PPMd Or Split Into Four Streams By BCJ2 Has Its Files Scanned

- A folder is within the default limits when it declares 1 GiB or less, its files, counted with the archive's files before them, fit `limits.objects`, their declared sizes fit the file-size and scan-size limits, and the history its content refers back to and its PPMd models fit `memory.decoder`.
- Every file of an intact, unencrypted folder within the default limits and compressed with PPMd is scanned at the default settings.
- The default `memory.decoder` holds a model of 256 MiB beside the archive's header: the largest model 7-Zip declares at its levels 1 to 9.
- Every file of an intact, unencrypted folder within the default limits and split by BCJ2 is scanned at the default settings, whether its streams are stored or compressed with LZMA, LZMA2 or PPMd.
- An intact, unencrypted header compressed with PPMd, whose model and decoded size fit `memory.decoder`, is read: its files within the file-size limit are tested, and those of unencrypted folders within the default limits are scanned.
- A header compressed with PPMd whose model needs more than `memory.decoder`, and no more than 1 GiB, has no entry tested or scanned, and names `decoder` among the limits reached.
- An intact archive whose header and folders are all within the default limits reaches no limit.

## A 7z Folder Compressed With LZMA Or LZMA2 Is Decoded Whole However Far Back Its Matches Refer

- A folder compressed with LZMA or LZMA2, alone or after an x86 or ARM branch filter, reads its history back from its decoded content as the scan keeps it, so `memory.decoder` does not bound its files.
- While the other limits, such as `limits.decoded-solid-archive-size`, permit the folder to be decoded, its files are decoded and scanned alike at any value of `memory.produced-bytes`, 0B among them, with no limit reached.
- Bytes after its last file that refer back further than `memory.decoder` name `decoder` among the limits reached, and its files are still scanned; within `memory.decoder` they reach no limit.

## A 7z File Is Scanned Before Its Folder Is Decoded Far Past It

- A folder is decoded as far as each of its files needs when the walk reaches that file, and at most 64 KiB further, before that file is scanned.
- A later file of the folder too large to decode within `limits.scan-work` leaves an earlier file's detection reported, and `scan-work` is named among the limits reached.
- A BCJ2 folder whose conversion fails within its first 64 KiB, with a stream too large to decode within `limits.scan-work`, leaves the detection of a file before the failure reported, and `scan-work` is named among the limits reached.
- A BCJ2 folder whose streams together declare more than 64 KiB hands on its first 64 KiB as if each of its streams decodes whole, and finds a stream that fails to decode only after it; a folder whose streams together declare at most 64 KiB, and whose conversion fails within its first 64 KiB, decodes its streams whole before any of its bytes are handed on.
- What a folder decoded is kept and its files are read from it, so a later file of a folder compressed with LZMA or LZMA2, alone or after an x86 or ARM branch filter, whose matches refer back more than `memory.decoder` into an earlier file is decoded and scanned whole, with no limit reached, at any value of `memory.produced-bytes`, while the other limits, such as `limits.decoded-solid-archive-size`, permit the folder to be decoded.

## A 7z Folder Whose LZMA Tables Do Not Fit memory.decoder Is Not Scanned, Naming decoder

- An LZMA-compressed 7z folder holds its LZMA probability tables within `memory.decoder`, beside every other decoder's history, for as long as its files are scanned.
- A folder whose tables do not fit what is left of `memory.decoder` is not decoded: its files are not scanned, `decoder` is named among the limits reached, and the scan ends on that limit, never as complete.
- With `memory.decoder` holding the tables, the same folder's files are scanned.

## A 7z Archive Holds Its Parsed Header Within memory.decoder While Its Files Are Scanned

- A 7z archive holds within `memory.decoder` the header it reads and decodes, and four times what its parsed header is accounted to hold, for as long as its files are scanned.
- An archive whose header fits what is left of `memory.decoder` but whose parsed header does not fit beside it has none of its files scanned, `decoder` is named among the limits reached, and the scan ends on that limit, never as complete.
- With `memory.decoder` holding both, the same archive's files are scanned.

## A 7z Archive Holding Bytes No File Was Read From Is Incomplete, Naming Them

- An archive with nothing detected is `incomplete`, never `clean`, when its packed data or what a folder decodes to holds bytes that no file handed on for scanning was read from and nothing else names.
- Packed data that no packed stream of the header holds, that lies before the first folder's, or that follows what a folder decodes names `bytes-in-use` with the cause `not-accounted-for`.
- The part of a decoded folder that no listed file holds, a folder that declares bytes and holds no file, and a packed stream that a header lists and no folder of it has name `content-found-and-not-handed-on` with the same cause.
- A folder that declares no bytes, whether or not a file is listed for it, and a packed header name `content-found-and-not-handed-on` with the same cause when one of BCJ2's streams still holds content where the decoding ends.
- A folder that declares no bytes, holds no file, and is encrypted or of a method Debar does not decode names nothing while its packed data is no longer than its methods write for empty input, and names `content-found-and-not-handed-on` with the same cause when it is longer. A folder that holds no file and whose list of methods and streams does not join up names `content-found-and-not-handed-on` too.
- What a header holds beside its lists of folders and files names `content-found-and-not-handed-on` with the same cause: a property the format does not define, a comment, a section, a property or a value given twice or beyond what the header counts, more method properties than the method takes, a size between a method and its branch filter other than the folder's, and bytes after the header's end. Names, times, attributes, positions, checks and padding of one repeated byte name nothing.
- An archive that gives no header and holds more bytes, or whose packed data reaches past its header, names `damaged-structure`.
- Padding of one repeated byte, an LZMA end marker after the declared size, a declared size of zero included, and the record RomVault writes before the header name nothing.
- An intact archive whose files are all scanned names nothing, whatever its folders and methods.
- The comparison report does not change.
