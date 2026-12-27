> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# OLE2 documents

What a scan finds inside an OLE2 compound file (a legacy Word, Excel or PowerPoint document, or a `vbaProject.bin`), as a user of the supported signature format observes it.

## An OLE2 Document's Streams Are Scanned As Objects Of Their Own

- Each stream of more than five bytes is an object one level below the document, whatever storage holds it, typed from its bytes.
- Its bytes are the stream's sectors, or mini-stream sectors, cut to its declared size.
- A detection in a stream is reported on the stream, and an OLE2 stream holding an OLE2 document is opened in turn.

## A Compressed OLE2 Stream Is Scanned As Its Inflated Bytes

- A stream whose bytes 4 and 5 are `78 9c` is not an object itself: the zlib data from byte 4 is inflated and the result is the object.
- A stream that inflates to nothing yields no object.

## A Word, PowerPoint Or Macro Document Scans A Stream Once More For Each Storage Holding It

- In a document holding a `WordDocument`, `PowerPoint Document`, `_VBA_PROJECT` or OLE1 native stream, or a workbook with a macro sheet, a stream inside `k` nested storages is scanned `k + 1` times.
- In any other document each stream is scanned once.

## A Loop In An OLE2 Directory Ends The Walk

- The directory is walked entry, child, right sibling, left sibling.
- Reaching an entry a second time ends the walk; streams not yet reached are left out of a comparison report, and scanned in native mode as extra content (`extra-content`).

## A Damaged OLE2 Stream Yields The Bytes Its Chain Still Holds

- A chain that leaves the file, loops, or ends early gives the stream the whole sectors read until then.
- A last sector cut short by the end of the file is filled with zero bytes up to the declared size.

## OLE2 Storages Nested Beyond The Recursion Limit End The Walk

- A storage deeper than the recursion limit ends the walk of the whole document, and the limit is reported when limit alerts are asked for.

## An OLE2 Document With An Invalid Header Is Matched On Its Own Bytes Only

- A sector shift outside 6 to 28, or a mini-sector shift of 0 or above the sector shift, leaves every stream unscanned.

## An OLE2 Document's VBA Project Is Matched As Its Project Text

- In a document whose streams are scanned once per storage holding them, each `dir` stream's project is written out as text: a `REM` banner, a `REM` line for each project and module record, and each module's source.
- A module's source is its compressed container decompressed, converted from the project's codepage to UTF-8, with letters outside strings lower-cased, runs of spaces and tabs made one space and lines continued with ` _` joined.
- The text is matched as a script; its detections are reported on the document, and it is not an object of its own.
- A project inside `k` nested storages is matched `k + 1` times.

## A Condition On What Holds A Match Finds The OLE2 Document Around Its Macro Text

- A logical signature that matches in a VBA project's text or in a workbook's record listing is tested as in an object the document holds: `Container:CL_TYPE_MSOLE2` holds there, and a `Container` naming what holds the document does not.
- `Intermediates` counts the document as the nearest kind, and what holds the document before it.

## A VBA Project's Text Is Converted From The Code Page It Names

- The names in a project and its modules' sources are converted to UTF-8 from the code page the project names, as the reference scanner converts them: each Windows, DOS, EBCDIC, ISO 8859, KOI8 and Macintosh Roman code page it converts, and Japanese, Chinese and Korean ones, those that switch between character sets as the text goes on (ISO 2022) included, UTF-7, UTF-8, UTF-16 and UTF-32.
- A source its code page cannot convert is written as `<Error decoding module data>`, and a name as `<error decoding string>`.
- Where a source or name is not converted, or an ASCII byte in one is given another character, native mode also matches the project's text with every ASCII byte as it is written, as extra content (`extra-content`).
- A project in a code page Debar does not decode, a number that names no code page included, is named `vba-project-code-page`, and a file in which nothing is detected is `incomplete`. One that names code page 0, no code page, is named only when a name or a source of it holds a byte above 127.

## A VBA Project That Is Not Read Whole Names What Is Missing

- A project names `damaged-structure`, and a file in which nothing is detected is `incomplete`, whenever a module's source may be left unread: when it holds fewer modules than it declares, a record of a number the format does not give, or anything but its closing record and zero bytes after it at its end; when a stream of a module's name gives no source, for any reason but `limits.vba-module-size`, or does not decompress, whatever other stream of that name does; when its last chunk is longer than what the stream holds of it; and when a source copies text from before its own beginning.
- What the rest of the project holds is matched as it is, and a comparison report does not change.

## A VBA Project Is Matched Whatever Its Module Sources Decompress To Within The Module Size Limit

- One module stream is decompressed into at most 1 GiB for one module. The size is fixed, since it decides what a signature sees, and no setting changes it.
- The file-size limit and what remains of the scan-size limit apply to the project text as written, after conversion and normalisation. Past either, the text is not matched and that limit is the one reported.

## A VBA Module Stream Decompressing Past The Module Size Limit Gives No Source

- A module stream whose decompressed source passes the module size limit gives its module no source, unless that source ends on a 4,096-byte window; then the windows within the limit are kept.
- A module cut by the module size limit names `vba-module-size` among the limits reached, with no setting, and raises no limit alert.
- A source whose conversion to UTF-8 needs more than the module size limit is written as `<Error decoding module data>`. The conversion needs one byte more than the source in US-ASCII and UTF-8; in any other codepage twice the source plus one, or four times the source plus one when the converted text is more than twice the source.

## Decompressing A VBA Project Counts Against The Scan Work Limit

- Every position a module or `dir` stream is decompressed through counts against the scan work limit each time it is checked or written into the project text, whether or not its bytes are written out.
- Each record of a `dir` stream counts against it each time it is read, whatever it holds.
- A project's names and its modules' sources count against it too as they are converted from their code page and normalised, by the byte and for each name or stretch of text, before each is done.
- A stream many modules name is checked once, wherever in it each module's source begins, but for the bytes read before the sources run together.
- A decompression counts however it ends: at the stream's end, at damage, past a bound on what it writes out, or left part way.
- A project whose decompression passes the scan work limit stops the scan as that limit does.
- A `dir` stream is bounded by the bytes it is decompressed into, never by the positions it passes through.

## A VBA Project's Decompression Counts For Less Than The Reference Scanner's Time

- What one read of a project counts against the scan work limit is less than the reference scanner's measured time to decompress that project once, however many times its text is read again, when its module streams write out every position they pass through.
- Such a project, read by the reference scanner within its scan work limit, is matched within the same limit, however many triggered expressions read its text again.

## An Excel Workbook's Macro Sheet Is Matched As Its Record Listing

- In a document whose `Workbook` or `Book` stream names an Excel 4 macro sheet or holds a drawing group, each `Workbook` stream is written out as a listing: a header line, then one line per record giving its type, length and name, with the cell, formula, name, sheet or string it holds.
- What is matched is the header line and the record lines up to their last whole 4,096 bytes.
- The listing is matched as a script; its detections are reported on the document, and it is not an object of its own.
- A `Workbook` stream holding, before its last sheet has ended, a record longer than 8,228 bytes, a record cut short, or a drawing group whose records add up to zero bytes or to more than 1 GiB gives no listing and no pictures, and names `damaged-structure` among the limits reached.
- A `Book` stream is never listed.

## Bytes Behind The Last Sheet Of A Workbook Keep Neither Its Listing Nor Its Pictures Back

- Excel leaves bytes that are no records behind the last sheet of a workbook it embeds in another document. The reference scanner takes them for records, and gives up the listing and the pictures at the first that cannot be one.
- In native mode such a `Workbook` stream is listed up to there, and its listing and its drawing group's pictures are scanned as extra content (`extra-content`). `damaged-structure` is not named, unless the reference scanner reads the stream from another place in the document than the format says.
- The last sheet has ended where the workbook's own part and every sheet begun in it have each met their end record, behind the furthest place a sheet's record says a sheet begins at.

## The Pictures In An Excel Workbook's Drawing Group Are Scanned As Objects Of Their Own

- Each EMF, WMF, PICT, JPEG, PNG, DIB or TIFF picture in the drawing group of a listed `Workbook` stream is an object one level below the document, typed from its bytes.
- A picture's bytes start after its record's header and fixed fields and run for the record's stated length counted from there, as far as the drawing group's bytes go.
- They are scanned in the order they stand in, until a limit ends the scan of the document's parts.

## Every Stream Of An Excel Workbook Is Scanned In Native Mode, Whatever Else It Holds

- Where the reference scanner leaves a workbook's streams unscanned, native mode scans each stream of more than five bytes as an object one level below the workbook, once, whatever storages hold it.
- One of those streams whose bytes 4 and 5 are `78 9c` is scanned as its inflated bytes too, unless it inflates to nothing.
- One that does not inflate whole names `damaged-structure`, and everything it inflates to before the damage is scanned.
- Those streams are extra content (`extra-content`): one the extra-content limits leave out names its limit, and the scan is not wholly scanned.
- Finding them, and holding them until they are scanned, takes nothing of `memory.container-reading` or `limits.scan-work` from the rest of the file.
- A comparison report neither scans nor names them, as the reference scanner does neither; `debar comparison-report --unproved-extra-content` scans them.

## Every Stream Of A Document With 4,096-Byte Sectors Is Scanned In Native Mode

- In native mode each stream of such a document, an installer or a media project file for example, is an object one level below it, holding every byte its directory entry declares.
- A stream the reference scanner does not reach, or reads only in part, is scanned as extra content (`extra-content`), beside what the reference reads of it.
- A comparison report holds what the reference scanner reaches; `debar comparison-report --unproved-extra-content` adds the rest.

## A Stream Or Directory Entry That Cannot Be Followed Takes No Other Stream With It And Is Named

- Native mode reads every entry of an OLE2 directory, whichever entries link to it, and scans each stream the links do not lead to as extra content (`extra-content`).
- A stream whose name cannot be read is scanned; an entry marked unused is no stream, and is not named.
- `damaged-structure` is named among the limits reached for a stream that holds fewer bytes than it declares, for an entry of an unknown kind or a second root that declares bytes, for a link past the directory's last entry, and for a directory cut short; what such a stream still holds is scanned.
- What an entry holds depends on that entry alone: a sector several streams share is read for each of them, in whatever order the directory lists them, and streams only native mode reads that share one name `damaged-structure`.
- Shared sectors are read again for at most the document's length and `memory.extra-content` bytes together; a stream that would pass that is left out and names `extra-content`. A stream that shares no sector is always read.
- A comparison report names none of it, as the reference scanner does not.

## Work On An OLE2 Directory Grows With The File, Whatever The Directory Says

- A document twice as large takes at most two and a half times the work, however its directory's entries share streams, link to one another or repeat.

## The Storages A PowerPoint Document Holds Compressed Are Scanned As Objects Of Their Own

- Each compressed storage in a `PowerPoint Document` stream, such as an embedded workbook or a VBA project, is inflated and scanned as an object one level below the document, whatever instance its record gives.
- Where the reference scanner reads none of a document's storages, or loses its place after a damaged one, native mode scans them as extra content (`extra-content`), as it does a storage held uncompressed; a comparison report leaves those out.
- Native mode scans every storage the presentation's own list of its records leads to, whatever lies before it or holds it, beside those the records lead to one after another. A presentation whose list cannot be followed names `damaged-structure`; one in the format before PowerPoint 97, which has no such list, does not.
- A storage that is cut short, does not inflate, or does not inflate to the length it declares names `damaged-structure` in native mode, and what it did inflate to is scanned.
- A storage larger than the file-size limit, or than what remains of the scan-size limit, is not scanned and names that limit.

## No Compressed OLE2 Stream Goes Unscanned In Native Mode

- Where the reference scanner scans a stream whose bytes 4 and 5 are `78 9c` only as it is stored, native mode scans what it inflates to as well, as extra content (`extra-content`), once, whatever storages hold it.
- Where the reference scanner scans only what such a stream inflates to, native mode scans it as it is stored as well, as extra content, so bytes after its compressed data are scanned. The raw deflate streams of an HWP 5 document are not marked so, and only what follows their compressed data is scanned as it is stored (`specs/hangul-documents.lazyspec.md`, "No Stream Of An HWP 5 Document Goes Unscanned In Native Mode").
- A comparison report holds what the reference scanner scans; `debar comparison-report --unproved-extra-content` adds the rest.

## An Office Document Protected With The Default Password Is Scanned Decrypted

- A document's encrypted package is decrypted where the document's encryption information states AES with 128-bit keys and SHA-1 and is opened by the password Office uses when nobody chose one (`VelvetSweatshop`): the bytes behind its first eight, in whole blocks of 16, cut to the length those eight state. What it gives is scanned as an object one level below the document, so the parts of a workbook held encrypted are scanned too.
- That is so also where the document is read for its macros or its workbook listing.
- What is decrypted is scanned beside the document; it never takes the name `encrypted-document` away ("A Protected Document Is Named Whether Or Not It Is Decrypted").

## A Document's Encryption Information Is Also Read Where The Reference Scanner Reads It

- Information that begins four sector sizes from the document's start is read there, whatever stream holds it, as the reference scanner reads it. Where the default password opens it, every stream of at least the size the header calls short is decrypted, whatever its name, unless the document is read for its macros or its workbook listing; its shorter streams are scanned as they are stored.
- Information there that the default password does not open changes nothing: the document is scanned as if there were none.
- What is decrypted this way is scanned; neither it nor information there names the document.

## Every Package The Directory Names Is Tried With The Default Password

- A document's own reading takes as encryption information, and as an encrypted package, what every entry of its directory names whose name begins with `EncryptionInfo` or `EncryptedPackage`, in any letter case: whatever length the entry states for its name, whatever its type, also where it is marked unused, whatever storage holds it, and whether anything links to it or not. Where the header calls other streams short than the format does, both places are read.
- Every such package is decrypted with every key such information gives, and what each gives is scanned. A package both readings decrypt to the same bytes is decrypted and scanned once, and the key of one salt is derived once in a document.
- This search only adds what is decrypted to what is scanned. What it finds by a name the two are not known by, or in an entry marked unused, does not name the document `encrypted-document`.
- The verifier is read where the information states that its header ends, and is tried only with the 16 bytes of salt the format fixes.
- The information in at most eight places is tried in one document. What more of it would open is scanned as it is stored.

## Nothing Is Lost In Native Mode Where A Stream That Was Not Encrypted Is Decrypted

- In a document the default password opens, native mode scans every stream it decrypts, the encrypted package among them, as it is stored as well, as extra content (`extra-content`), and what a compressed one inflates to, also where a stream is short by the format's own measure and not by the header's. A detection in either reading counts, and the work of both is charged.
- Where an encrypted package holds more than the length it states, native mode scans it both cut to that length and with all it decrypts to.
- Where the last bytes of a stream end the reference scanner's walk, native mode scans that stream and those behind it as extra content.

## A Protected Document Is Named Whether Or Not It Is Decrypted

- A document whose directory names an `EncryptionInfo` or an `EncryptedPackage`, in any letter case, names `encrypted-document`, so with nothing detected it is `incomplete`: under another password, another algorithm or a longer key, and also where the default password opens it and its package was scanned decrypted. An ordinary workbook saved under the default password is therefore `incomplete`, never `clean`.
- What was decrypted is no measure of what a document holds: its parts can be named and placed in ways another program reads otherwise.

## What Native Mode Alone Reaches In An OLE2 Document Is Decoded As What The Reference Scanner Reaches

- A VBA project, a macro sheet's listing, a drawing group's pictures, a PowerPoint document's storages, a packaged file and a compressed stream are read from the streams only native mode reaches as from any other, and each is scanned as extra content (`extra-content`), as an object one level below the document.
- Native mode reads a VBA project whatever streams the document holds beside it, and whatever else links to its entries: the entries joined to one another as siblings are one storage's, a module not among them is looked for by its name in the whole document, and each stream of that name gives its text, also beside a stream the reference scanner reads for the module.
- The projects one storage holds are matched as one text, holding each module stream once however many modules or projects name it. A stream already in another storage's text is not written again, and `damaged-structure` is named.
- A project with a module whose stream is nowhere in the document, or whose streams do not decompress, names `damaged-structure`.
- A password-protected document is named as `encrypted-document` whichever entry says that it is.
- A comparison report holds none of it; `debar comparison-report --unproved-extra-content` adds it.

## A Short OLE2 Stream Is Read From The Mini Stream Whatever The Header Says

- In native mode a stream of fewer than 4,096 bytes is read from the mini stream and a longer one from the document's sectors, as the format fixes, also where the header gives another size, unless the document has no mini stream; a comparison report follows the header, as the reference scanner does.

## A File Packaged In An OLE2 Document Is Scanned As An Object Of Its Own

- The file an OLE1 native stream packages, such as a PDF inserted into a slide, is an object one level below the document, typed from its bytes, once, whatever storages hold the stream.
- The stream is still scanned as it is stored.
- A package that declares more bytes than its stream holds, for itself or for its file, gives only whole 8,192-byte blocks of them, and names `damaged-structure` among the limits reached, whatever type it states.
- A package that ends before its file starts gives no file, and names `damaged-structure`.
- An OLE1 native stream that is no package, such as an equation's or a picture's, names nothing.
