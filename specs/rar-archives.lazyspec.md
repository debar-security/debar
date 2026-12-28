> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# RAR archives

What a scan finds inside a RAR archive (RAR 1.3 and 1.4, RAR 1.5 to 4.x and RAR 5), and how each entry is tested, as a user of the supported signature format observes it.

## A RAR's Stored Files Are Scanned As Objects Of Their Own

- Each file stored without compression is an object one level below the archive, in the order of the archive's headers.
- The object holds the file's first bytes, as many as the smaller of its packed and its declared size, or as the archive still has.
- Directories and links are not objects.
- A file whose object would hold five bytes or fewer is not an object and names nothing; it is still tested against container signatures.
- A file whose data fails its checksum is scanned all the same, unless it is extra content (`extra-content`).
- A detection in a file is reported on the file.
- A stored file the depth limit refuses ends the archive: no entry after it is tested or scanned.

## Each RAR Entry Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position

- Every file header after the archive's main header is tested, directories, links and files that are not scanned included.
- A file header before the archive's main header is neither tested nor scanned, and `damaged-structure` is named among the limits reached.
- In a RAR 1.5 to 4.x name, `\` becomes `/`; in a RAR 5 name, `\` becomes `_` when the archive was made on Windows and stays otherwise.
- A RAR 5 name with a file version other than zero ends in `;` and that version.
- A name ends before its first character outside ASCII, except a RAR 1.5 to 4.x name stored without Unicode, which keeps its bytes.
- A name holding U+FFFE before its first zero does not end there: U+FFFE is dropped, U+E080 to U+E0FF become the bytes 0x80 to 0xFF, and every other character outside ASCII becomes `_`, so `a`, U+FFFE, `b` is tested as `ab`.
- A name is cut to 1,023 bytes, after it is converted.
- The compressed size tested is the packed size of this volume's part, and the real size is the declared size, 9223372034707292159 when the size is unknown.
- The encrypted flag is the entry's, and the position counts every file header from 1, directories included.
- The container tested is the archive, of kind RAR.

## A RAR's Comment Is Scanned Before Its Entries

- A stored comment is an object one level below the archive, holding its text up to its first zero byte, converted as the next bullet says and then cut to 65,535 bytes, followed by one zero byte.
- The text of a RAR 5 comment, and of one a RAR 3 to 4.x service header marks as UTF-16, ends before its first character outside ASCII, as a name does, unless it holds U+FFFE anywhere before its first zero byte: then U+FFFE is dropped, U+E080 to U+E0FF become the bytes 0x80 to 0xFF, and every other character outside ASCII becomes `_`.
- Any other comment keeps its bytes as they are; one that holds a byte above 0x7F and no zero byte loses its last byte.
- The comment is the one in a RAR 1.5 to 2.x main header, or else the first one before the archive's first file header.
- Before a first file whose own header holds a comment and has a checksum that covers it only up to there, the comment is not that object: the comparison report leaves it out and names `damaged-structure`, and a scan scans it whole as extra content and names nothing.
- A RAR 5 comment whose header lists a BLAKE2sp hash is checked against that, and not against a CRC-32.
- It is the same object whatever `memory.produced-bytes` holds.
- A comment of four characters or fewer is not an object.
- A comment the depth or scan-size limit refuses ends the archive: no entry after it is tested or scanned.
- A comment whose data fails its CRC-32 or RAR 1.4 checksum, or one in an archive whose headers up to and including its first file header fail theirs or are refused as broken, is scanned as extra content (`extra-content`) only by `debar comparison-report --unproved-extra-content`, and `damaged-structure` is named among the limits reached either way.
- A comment whose data fails its BLAKE2sp hash is scanned by a scan as extra content, and by the comparison report only with `--unproved-extra-content`; `damaged-structure` is named either way.
- A RAR 1.5 to 4.x comment in a service header whose method byte is outside 0x30 to 0x35 is scanned only by `debar comparison-report --unproved-extra-content`, and `damaged-structure` is named either way.
- A RAR 5 header there that the end of the file cuts short, one whose size field ends within the first 7 bytes and whose size runs past the end of the file included, or any header whose fields run out, names the damage and leaves the comment an object; a RAR 5 header whose size field does not end within the 7 bytes read is broken, and so is a RAR 1.5 to 4.x header cut within its first 7 bytes, whose header size is 0.

## A RAR 5 Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own

- A file compressed by RAR 5's method, whatever its method number, is decoded and is an object one level below the archive, in the order of the archive's headers.
- The delta, x86 call, x86 call-and-jump and ARM filters are undone; the block of any other filter type is left out of the object, and `damaged-structure` is named.
- A file that ends before a filter's block is whole, or holds a block longer than its window, holds only the bytes before that block, and `damaged-structure` is named.
- A filter whose block starts at or past the end of the file that declares it leaves that file whole, its bytes plain, with nothing named, and is not applied to the next solid file.
- The object holds no more unfiltered bytes than the declared size; a filtered block crossing the declared size is kept whole.
- A file whose decoded object would hold five bytes or fewer, as cut to its declared size, is not an object and names nothing.
- Decoding stops at the first scheduled release after which the object passes its declared size; packed data left unread there names `damaged-structure`. A release forced by the limit on waiting filters does not stop it.
- A solid file is decoded from the state the last decoded file left; a file not decoded, such as one a size limit refuses, leaves that state unchanged.
- Bytes a file decoded and did not release, held back for an incomplete filter block or decoded before a block header or tables failed, open the next solid file's object, plain, before its own bytes and counted within its declared size.
- When that next solid file grows the window and those bytes run across a multiple of the smaller window, its object opens instead with zeros, then the last smaller window's worth of bytes decoded before it, then its own bytes, and `damaged-structure` is named.
- A file whose decoded bytes `spill.space` refuses is not an object and `spill-space` is named; the files after it are tested and scanned.
- A file that is not solid keeps the window bytes the files decoded before it left, so a match reaching before its own start reads them, unless it needs a larger window, which starts zeroed.
- A file whose packed data ends inside a block is scanned as far as it decodes, and `damaged-structure` is named.
- Decoded output reaches the object in releases, each at the first symbol boundary at or after its border less 4,100 bytes; a stream's first border is the smaller of its window and 4 MiB, and each release sets the next border at the smaller of that amount past where decoding had reached and a whole window past the first byte it left unreleased.
- A stream that the archive's first decoded file starts as a solid file has its first border at its window.
- After a solid file grows the window, the border moves later by the larger window less the smaller one when a multiple of the smaller window lies after where the window grew and at or before the border, and stays otherwise: after a release that left nothing unreleased, the next comes a whole larger window later when the smaller window is at most 4 MiB, and 4 MiB later when it is larger.
- A filter read while 8,192 wait forces a release before it is added, wherever decoding has reached.
- A release due where a block that is not the last ends comes only after the next block header and tables are read.
- A file whose next block header or tables cannot be read loses what it decoded since its last release, so one that fails before its first release is not an object, and `damaged-structure` is named.
- A file whose last block ends before its packed data, whose block's tables or symbols run past the block's declared end, or which declares a filter block longer than 4 MiB is decoded as its stream reads, and `damaged-structure` is named.
- A file whose window, at least 256 KiB and at most 1 GiB, does not fit what remains of `memory.decoder` is tested and not scanned, the `memory.decoder` limit is named, and the solid files after it are not scanned, up to the next compressed file that is not solid; a stored file between them is scanned and does not end that run.
- A compressed archive comment is decoded and scanned as a stored one is.
- A compressed comment whose decoding meets damage has the text it decoded scanned, and `damaged-structure` is named; when its checksum fails it is scanned only as a stored one whose checksum fails is.
- A compressed comment's checksum is taken over the bytes its decoder writes, cut to its declared size, those it decodes from zero bits past the end of its packed data included.
- A compressed comment whose window does not fit what remains of `memory.decoder` is not scanned, the `memory.decoder` limit is named, and the entries after it are scanned.
- A compressed comment of a method above 5 is refused, though a file of method 6 or 7 is decoded: it is scanned only by `debar comparison-report --unproved-extra-content`, whatever its check, `damaged-structure` is named, and the entries after it are scanned.
- Only a compressed comment's text is held against the file-size and scan-size limits, not its decoded size: under limits its text fits, the comment and the entries after it are scanned.
- An archive whose comment header carries the directory flag, data or a continuation into a later volume, algorithm version 0 and a method of 5 or below, and whose headers up to and including its first file header are whole, has no entry tested or scanned, and `damaged-structure` is named; with a method above 5 the comment is refused, `damaged-structure` is named, and the entries after it are scanned.

## A RAR 2.9 To 4.x Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own

- A RAR 1.5 to 4.x file whose version is 29 and whose method is not stored is decoded and is an object one level below the archive, in the order of the archive's headers.
- The x86 call, x86 call-and-jump, Itanium, delta, picture and audio filters are undone; the block of any other filter program is left out of the object, and `damaged-structure` is named.
- The object holds no more plain bytes than the declared size; a filtered block is kept whole.
- A file is decoded to its end, past its declared size, until it comes within 260 bytes of a full window, and a solid file after it continues from there.
- A solid file is decoded from the state the last decoded file left; a file not decoded, such as one a size limit refuses, leaves that state unchanged.
- Bytes held back for a filter block a file does not complete open the next solid file's object, counted within its declared size, and `damaged-structure` is named.
- A file that is not solid keeps the window bytes the files decoded before it left, unless it needs a larger window, which starts zeroed.
- A file whose tables fail at its start is not an object; tables failing later, a filter record that cannot be read and a filter beyond the 8,193 waiting end the file with what it decoded; either names `damaged-structure`.
- A file whose object holds fewer bytes than its declared size names `damaged-structure`.
- PPMd blocks are decoded with their escapes: the escape byte itself, matches, runs, filter records, a return to LZ tables and the end of the file.
- The PPMd model carries from file to file, solid or not; a block that continues no model, or that starts one of order 1, ends its file, and a PPMd error ends the file with what it decoded, names `damaged-structure`, and leaves a fresh model of order 2 in 1 MiB for the next block to continue.
- A PPMd model holds the memory its block declares, 1 MiB to 256 MiB, within `memory.decoder`; one that does not fit ends its file with what it decoded and names the `memory.decoder` limit, as does each later file whose block continues that model, and the solid files after it are not scanned, up to the next compressed file that is not solid; a stored file between them is scanned and does not end that run.
- A file whose window, at least 256 KiB and at most 4 MiB, does not fit what remains of `memory.decoder` is tested and not scanned, the `memory.decoder` limit is named, and the solid files after it are not scanned, up to the next compressed file that is not solid; a stored file between them is scanned and does not end that run.
- A compressed archive comment is decoded and scanned as a stored one is; a RAR 1.5 to 2.x comment in the main header holds only the bytes of the decoder's last write.

## A RAR 1.5 To 2.x Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own

- A RAR 1.5 to 4.x file whose version is 13 to 15, 20 or 26 and whose method is not stored is decoded and is an object one level below the archive, in the order of the archive's headers.
- Audio blocks of one to four channels are undone, and a file moves between LZ and audio blocks as its stream says.
- The object holds every byte decoded, past the declared size too.
- A file of version 20 or 26 is solid when its own header says so; one of version 13 to 15 when the archive's main header is marked solid and a file before it was decoded or stored, whatever its own header says.
- Solid files of versions 13 to 29 continue one window.
- A file of version 20 or 26 whose first table header fails is not an object, and `damaged-structure` is named.
- A file whose window, at least 256 KiB and at most 4 MiB, does not fit what remains of `memory.decoder` is tested and not scanned, and the `memory.decoder` limit is named.
- A compressed archive comment of version 15, 20 or 26 is decoded and scanned as a stored one is.

## A RAR 1.3 Or 1.4 Archive's Files And Comment Are Scanned As The Reference Reads Them

- In an object that starts with `Rar!`, a RAR 1.4 archive is read only at offset 7, or at a later offset when `RSFX` is at offset 28.
- Each file header is tested against container signatures with its name to its first NUL, `\` read as `/`, its sizes, its encryption and its position.
- A stored file, and a compressed file whose version byte is 2, decoded as RAR 1.5 in a 256 KiB window, is an object one level below the archive, whether or not its checksum holds.
- A compressed file is solid when the main header is marked solid and a file before it was decoded or stored.
- The archive comment, stored or packed with RAR 1.3's comment key, is scanned before the files as its text up to its first NUL, and a NUL.
- A file header smaller than 21 bytes, or cut before its size, ends the walk; a main header smaller than 7 bytes is read with no flags, its files from its eighth byte on; either names `damaged-structure`.

## A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content

- These are a RAR 5 file or compressed comment of algorithm version 1, RAR 7's; a RAR 1.5 to 4.x file of version 0 to 12, 16 to 19, 21 to 25, 27, 28 or 30 to 40; and an old-style comment of version 0 to 14, 16 to 19, 21 to 25, 27, 28 or 30 to 40.
- Such a file is tested against container signatures as the reference tests it; a scan does not scan it and names `not-built`, as it does such a comment.
- `debar comparison-report --unproved-extra-content` scans it as extra content; one whose size or CRC-32 differ from its header's also names `damaged-structure`.
- One whose whole dictionary does not fit what remains of `memory.decoder` is not scanned, and the `memory.decoder` limit is named.
- One decoded past what the file-size limit allows is not scanned, and names `not-built` with that limit.
- Decoding it never changes the objects of the files the reference decodes, whatever `memory.decoder` holds; a solid one that continues a stream the reference decoded is not decoded, and names `not-built`.

## A RAR File Of A Method No Extractor Decodes Is Tested And Reported As Not Wholly Scanned

- A file compressed by a RAR 5 algorithm version above 1, by a RAR 1.5 to 4.x version above 40, or in a RAR 1.4 archive with a version byte other than 2, is tested against container signatures and not scanned; such a compressed comment is not scanned.
- `undecoded-compression` is named among the limits reached, and the scan is not wholly scanned.
- A compressed comment whose header the reference refuses also names `damaged-structure`.
- The files after it are scanned.
- An archive holding such a file, with nothing detected, is `clean` when its hash is listed as a false positive.

## An Encrypted RAR File Is Tested And Not Scanned

- An encrypted file is tested with the encrypted flag and is not an object, and the files after it are scanned.
- In an archive marked as a volume, the files after an encrypted file that continues into a later volume are extra content, so `limits.extra-content-objects=0` leaves them unscanned.
- An archive whose headers are encrypted has no entry tested or scanned.
- `encrypted` is named among the limits reached, and the scan is not wholly scanned.
- An encrypted file a size limit refuses names `encrypted` as well as that limit.
- A RAR 5 file whose encryption record has a version other than 0 is read as if it had no encryption record: it is tested with the encrypted flag clear, a stored one's bytes are scanned as they are, a compressed one is decoded, and the record names no `encrypted`; limits such as `decoder` still apply to it.

## A RAR Split Across Volumes Is Read As The One Volume Scanned

- No other file is opened to find another volume.
- A file continued from an earlier volume or into a later one is tested and not scanned, and the files after it are scanned, but for the next bullets.
- `missing-volume` is named among the limits reached, and the scan is not wholly scanned, for every such entry but a link, which holds nothing that is scanned.
- Such an entry that a size limit refuses names `missing-volume` as well as that limit.
- In an archive marked as a volume, a directory, an encrypted file or a file a size limit refuses that continues into a later volume is the last entry the reference scanner tests; the entries after it are not tested against container signatures.
- After such a directory or encrypted file, the files that follow are extra content (`extra-content`); after such a file a size limit refuses, they are scanned only by `debar comparison-report --unproved-extra-content`.
- A file of such extra content is scanned only when its size and CRC-32 equal those its header lists; any other names `damaged-structure`, or `not-built` when its header lists no CRC-32 or no size, and is scanned only by `debar comparison-report --unproved-extra-content`.
- Past such an entry, the walk ends at the first header whose checksum fails, whose fields run out or whose data runs past the archive's end, or at that entry when its own header is so damaged; `damaged-structure` is named.
- Any other file that continues into a later volume, a link included, is tested and not scanned, and the entries after it are tested and scanned.
- An encrypted file among the extra-content files after such a directory or encrypted file raises no alert; it is left out of the extra content, naming `encrypted`.

## A RAR Ends At A Header It Cannot Read

- The entries before that header are still scanned.
- A header whose checksum fails is read all the same, and the damage is named.
- A RAR 1.5 to 4.x main header declaring 7 to 12 bytes is read all the same, its missing fields taken as 0, and the damage is named; one declaring fewer than 7 bytes is not read, the walk ends there, and the damage is named.
- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.
- It is named together with `scan-work` when the scan work limit is also reached.
- A file whose data the archive cuts short is scanned as far as it goes, and the damage is named.
- A header whose data runs past the archive's end names the damage, whatever the header holds.
- A packed or declared size with its top bit set is tested against container signatures as it is stored, is scanned as 0, and the damage is named.
- An archive that ends after its marker, before its main header, names the damage, whether at the end of the file or at an end block.

## A RAR File A Size Limit Refuses Is Skipped And The Files After It Are Scanned

- A file whose declared size exceeds the file-size limit, or what is left of the scan-size limit, is tested and not scanned.
- A file of unknown size is refused by either limit.
- The limit is reported when limit alerts are asked for.

## A RAR File Decoded Past What A Size Limit Allows Ends The Walk

- A compressed file of RAR 1.4, 1.5 to 2.x, 2.9 to 4.x or RAR 5 whose decoded bytes are more than the file-size limit, or what is left of the scan-size limit, allows is tested and not scanned, the limit is named, and the files after it are not tested.
- Every byte decoded counts, past the declared size too: a filtered block crossing it, and RAR 1.4 to 2.x decoding to the first step at or past it.
- The files after it are scanned as extra content only by `debar comparison-report --unproved-extra-content`, and only when the refused file's header holds.

## A RAR Ends At The File-Count Limit

- The entry tested when the limit is reached is the last one tested.
- The limit is reported when limit alerts are asked for.

## All Of A RAR Comment Is Scanned As Extra Content

- A comment that holds more than the text the reference scanner reads of it, up to a zero byte, its 65,535th byte, a character outside ASCII or the last byte that scanner drops, is also scanned whole, as it is stored once decoded; zero bytes at its end are not more.
- A comment a RAR 3 to 4.x service header marks as UTF-16 is so scanned whole, and as UTF-8 text too, a unit that is no character becoming U+FFFD.
- So are scanned whole: a comment after a file header, a second one, one in a later main header, and a comment block inside a RAR 1.5 to 2.x file's own header.
- Each is extra content (`extra-content`) one level below the archive, scanned after the files the walk has handed on before it, and an archive whose comments and files are all scanned names nothing.
- A comment of these that is encrypted, fails a checksum other than a BLAKE2sp hash or cannot be decoded is not scanned, and is named as extra content; one that fails its BLAKE2sp hash is scanned and names `damaged-structure`.
- The header checksum of a RAR 1.5 to 2.x file whose header holds a comment covers the header before the comment.
- The comparison report neither scans nor names a comment as extra content.

## A RAR's Alternate Data Streams And Other Service Data Are Named And Not Scanned

- An NTFS alternate data stream stored in a RAR archive is not scanned, and `alternate-data-stream` is named among the limits reached.
- Other service data holding bytes, such as access-control lists, owners and extended attributes, is not scanned, and `service-data` is named.
- The archive comment, a quick-open record and a recovery record are not service data; a RAR 1.5 to 2.x comment block of its own is, and in the comparison report so is every other comment, such as one after a file header or one in a main header after the first; a comment that cannot be read names `damaged-structure` instead.
- A block of a kind the format does not define, holding data, is service data too.
- The scan is not wholly scanned, and the entries after them are scanned.

## A RAR Is Read From Its Marker

- An archive that starts with `Rar!` but not with a marker is read from the first marker found from its seventh byte on that starts at or before offset 2,097,136.
- A marker found only past that offset, yet wholly within the first 2 MiB, opens an archive that is extra content (`extra-content`): its entries are not tested against container signatures, and its stored files are scanned as extra content.
- A file of such extra content is scanned only when its size and CRC-32 equal those its header lists; any other names `damaged-structure`, or `not-built` when its header lists no CRC-32 or no size, and is scanned only by `debar comparison-report --unproved-extra-content`.
- An archive of a RAR format later than RAR 5 is not read; `undecoded-compression` is named among the limits reached, and the scan is not wholly scanned.

## A RAR Archive Inside Another File Is Scanned From Its Marker

- An object that is not a RAR archive, whose own bytes are searched for the types found inside them, and that holds a RAR 1.5 to 4.x or RAR 5 marker has a RAR archive one level below it, from the marker to the object's end, and that archive's files are scanned.
- ZIP, gzip, tar, old CPIO, Office Open XML, Hangul, TNEF and partition objects are not searched so.
- One of them that was not itself found at an offset in another object's bytes, and that a RAR 1.5 to 4.x or RAR 5 archive ends, its marker, main header and every header up to its end block whole and its end block the object's last bytes, has that archive one level below it, from its marker to the object's end, scanned as extra content (`extra-content`) in every scan; nothing is named for it.
- When that object is a partition object, it names `not-built` instead, and the archive is scanned only by `debar comparison-report --unproved-extra-content`.
- No other RAR marker in one of them is acted on or named, and none counts against a limit, so a RAR 1.5 to 4.x archive appended to one without an end block, or with one longer than its 20 bytes of defined fields, is not found (`docs/not-scanned/`).
- A RAR 1.5 to 4.x or RAR 5 archive lying whole in the bytes one scanned file of the object carries unchanged, such as a stored file of a 7z, CAB, ZIP or tar, is neither acted on nor named in the object, and counts against no limit, when that file's own scan finds it there: the file is opened as that archive, a type found in the file's bytes, whichever it is, finds the archive where it starts, or the archive ends it and it is one of the objects above.
- Where the archive's end cannot be read, that file holds its whole marker and a type found in its bytes finds the archive where it starts.
- Which bytes each such file carries is held within `memory.produced-bytes`; a file whose record does not fit leaves every archive in it to be found and named as above.
- Any other RAR 1.5 to 4.x or RAR 5 archive in the object, such as one across two files, one starting in a file of five bytes or fewer, or one inside a file whose own scan does not find it where it lies, is found and named as above.
- A RAR 5 archive is found so whether or not the databases name its marker, and finding it leaves the object's own type and every other type found in it as they would be without it.
- A RAR 5 archive found so is extra content (`extra-content`) when its end block ends the object and every header up to it is whole.
- A file of such extra content is scanned only when its size and CRC-32 equal those its header lists; any other names `damaged-structure`, or `not-built` when its header lists no CRC-32 or no size, and is scanned only by `debar comparison-report --unproved-extra-content`.
- One that other bytes follow names `not-built`, and one whose end block or headers cannot be read whole names `damaged-structure`; either is scanned, up to the end of its end block, only by `debar comparison-report --unproved-extra-content`.
- A marker found so that opens nothing names nothing in a scan: neither a main header nor one that says the headers are encrypted stands directly behind it, not even one with its kind or its size damaged, no header of a file or of service data stands anywhere behind it, whatever its checksum, and no whole header that says the headers are encrypted. Programs that know RAR archives keep such markers among their own data. A self-extractor with one byte of its first header damaged is named all the same, and so is one with its main header lost and a file's header left.
- An object that is not a RAR archive and holds `RSFX` at offset 28, as a RAR 1.4 self-extractor does, has a RAR 1.4 archive one level below it, from the first `RE~^` after that mark to the object's end.
- Such a RAR 1.4 archive is extra content no comparison has proved: a scan does not scan it and names `not-built`, and `debar comparison-report --unproved-extra-content` scans it.

## A RAR Archive Holding Data No File Was Read From Is Incomplete, Naming It

- An archive with nothing detected is `incomplete`, never `clean`, when the data of one of its blocks was read into no file or comment handed on for scanning and nothing else names it.
- Data on a directory, on a block that is no file, past what a file decodes, or past the size a stored file declares names `bytes-in-use` with the cause `not-accounted-for`, and so does a comment inside a file's own header that is not a comment block, or is RAR 1.4's.
- A link's data names it too, unless it is stored and reads as a path: at most 4,095 bytes, no name in it longer than 255, and no control character.
- A quick-open record names it unless every header it copies is held by the archive, byte for byte, where the copy says it lies; a recovery record names it unless it is laid out as one.
- A file or comment that decodes to more than the size it declares names `content-found-and-not-handed-on` with the same cause.
- A file whose decoded bytes are fewer than it declares, or fail the CRC-32, the BLAKE2sp hash or the RAR 1.4 checksum its header lists, names `damaged-structure`, and is scanned as decoded.
- In an archive marked as a volume it names `missing-volume` instead when it continues a solid stream no file before it there began.
- An empty file, and what follows the archive's end block, name nothing. What stands there in a format Debar knows is scanned or named (`specs/content-behind-an-end.lazyspec.md`).
- An intact archive whose files are all scanned names nothing, whatever its version and method, and so does a volume all of whose files lie in it whole.
- Nothing here is named in the comparison report.
