# What Debar does not scan

Debar matches every signature against every object it can read: the file itself, and what it unpacks or decodes from it. Where it cannot unpack or decode a kind of content, a signature written against that content cannot match it. This page lists every such kind, what Debar does with it instead, and why.

A file left partly unscanned is never meant to read as clean: native mode reports a file with nothing detected and content left unscanned as not wholly scanned, naming why (`PRODUCT.md`, "Everything not scanned is reported with its cause"). Where an entry below says that does not happen yet, it is open work under the issue that entry names. Compatibility mode reports nothing found for such a file, as the scanner it stands in for does.

A change that drops, defers or adds support for a format updates this page in the same pull request, as `docs/beyond-the-reference.md` requires for its cases.

Each kind is one `##` section with the same fields, in this order:

- **What**: the format, compression method or part of a format.
- **What Debar does instead**: how the content is matched, and what the verdict says about it.
- **Why**: in Debar's own terms, either "not built yet", with the issue or roadmap piece that builds it, or "not planned", with the reason.
- **Status**: "Not yet", with its issue, or "Not planned", with the date it was decided.

Sections are in two groups: what is not planned, then what is not built yet.

# Not planned

## Signature-program hook points inside a PDF

- **What**: The points in the reading of a PDF at which a signature program attached to PDFs would run.
- **What Debar does instead**: The PDF is scanned as any other: its objects, streams, scripts and text are matched. The two programs the supported databases attach to these points end without effect at every point measured, so leaving them out loses no detection, and nothing is recorded for them (`architecture-overview/signature-programs.md`, "The PDF hook points are not built", proposed in [#194](https://github.com/debar-security/debar/pull/194)).
- **Why**: The only programs that exist for these points do nothing. A program that did something would be a difference a signature could observe, and no supported database holds one.
- **Status**: Not planned. Decided 2026-12-08.

## PDFs encrypted with a password

- **What**: The strings and streams of an encrypted PDF that does not open with an empty user password: one with a user password, one under a security handler other than the standard one, one whose `/Encrypt` reference or `/ID` cannot be read, or one whose last 2 KiB do not hold a `startxref` before its last `%%EOF`. Also, in a PDF that does open with an empty password, a stream with no filter and an object other than a stream or a script, which stay as stored.
- **What Debar does instead**: The PDF is matched as its own bytes and as the structure Debar reads from it; its encrypted strings and streams are read as stored. A PDF that names an `/Encrypt` dictionary in its last 2 KiB or in any bytes of it Debar reads, and does not open with an empty password, is recognised as encrypted. With nothing detected, it is reported not wholly scanned, naming `encrypted-document` with the cause `encrypted` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). A PDF that opens with an empty password is decrypted (`specs/pdf-documents.lazyspec.md`, "An Encrypted PDF That Opens With An Empty Password Is Scanned Decrypted").
- **Why**: There is no password to try, and signatures were written against the content of these PDFs as stored: their scanner opens only the empty password, and leaves unfiltered streams and other objects as stored even when it decrypts (Constitution §2).
- **Status**: Not planned. Decided 2026-12-22.

## PDF streams filtered only by LZWDecode or RunLengthDecode

- **What**: A PDF stream whose filters are only `LZWDecode` or `RunLengthDecode`, unless its object is also marked as an embedded file, page contents, a script, an open action or a launch action. Those are child objects holding the stream decoded by its filters, or its stored bytes when the first filter fails to decode, as with malformed `RunLengthDecode` data.
- **What Debar does instead**: The stream is not an object of its own and is not decoded; its stored bytes stay part of the PDF, which is matched as its own bytes. No record is made: no signature observes such a stream as an object (`specs/pdf-documents.lazyspec.md`, "A PDF's Streams Are Scanned As Their Decoded Bytes").
- **Why**: Signatures were written against objects that do not include these streams, and Debar produces the same objects (Constitution §2). Adding them would change what a signature can match, which needs a person's decision.
- **Status**: Not planned. In force as a requirement since 2026-11-28.

## PDF image streams that are not JPEG

- **What**: A PDF image stream with neither the `DCTDecode` filter (JPEG) nor the `JBIG2Decode` filter. An image stream with either is a child object holding the stream decoded by the filters before the image filter, `ASCIIHexDecode` for example, and its stored bytes when none precedes it.
- **What Debar does instead**: The stream is not an object of its own; its stored bytes stay part of the PDF, which is matched as its own bytes. No record is made: no signature observes such a stream as an object (`specs/pdf-documents.lazyspec.md`, "A PDF's Streams Are Scanned As Their Decoded Bytes").
- **Why**: As above: Debar produces the objects signatures were written against, and these are not among them (Constitution §2). Adding them needs a person's decision.
- **Status**: Not planned. In force as a requirement since 2026-11-28.

## Pictures and other RTF destinations outside object data

- **What**: The content of an RTF document's destinations other than `\objdata` that can carry a file: pictures in `\pict`, `\bin` runs, `\datastore`, `\result`, form-field data in `\datafield`, embedded fonts in `\fontemb` and `\fontfile`, `\themedata`, `\colorschememapping`, `\objalias` and `\objsect`, and the hex after an `\objdata` word that does not start object data. An OLE2 file or other content hidden in one of them is not extracted.
- **What Debar does instead**: The destination's hex stays part of the RTF document, which is matched as its own bytes. Only the objects in `\objdata` are objects of their own. A document holding such a destination names `rtf-content-outside-object-data`, so with nothing detected it is reported not wholly scanned; one holding only object data is not (`specs/rtf-documents.lazyspec.md`, "An RTF Document's Embedded Objects Are Scanned As Objects Of Their Own"; `specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). Fonts, fields and `\objclass` are the document's own text, matched as its bytes.
- **Why**: Debar produces the objects signatures were written against, and these are not among them (Constitution §2). Adding them needs a person's decision.
- **Status**: Not planned. In force as a requirement since 2026-12-08.

## RAR alternate data streams and other service data

- **What**: The data of a RAR archive's service headers: NTFS alternate data streams, and access-control lists, owners, extended attributes and other service data holding bytes. A RAR 1.5 to 2.x comment block that stands on its own is service data too. Every other comment is scanned, and quick-open and recovery records hold no content of their own.
- **What Debar does instead**: The data is not scanned, as the reference scanner does not scan it on the builds Debar is compatible with. The scan names `alternate-data-stream` or `service-data` among the limits reached, so it is not wholly scanned, and the entries after it are scanned (`specs/rar-archives.lazyspec.md`, "A RAR's Alternate Data Streams And Other Service Data Are Named And Not Scanned").
- **Why**: No signature observes this data as an object (Constitution §2), but a stream can carry a payload, so it is named, never passed over silently. Scanning it would be content beyond the reference, which needs a person's decision.
- **Status**: Not planned. The owner kept the reference scanner's behaviour and had it named on 2026-12-08.

## RAR 5 files whose window does not fit memory.decoder

- **What**: A RAR 5 compressed file whose window, its declared dictionary held to at least 256 KiB and at most 1 GiB, is larger than what remains of `memory.decoder` (64 MiB by default), and the solid files after it up to the next compressed file that is not solid. A stored file between them is scanned, and does not end that run: a stored file never reaches the decoder, so it cannot restore the state the solid files after it depend on. A compressed archive comment whose window, its declared size held to at least 256 KiB, does not fit is not scanned either; the entries after it are.
- **What Debar does instead**: The file is tested against container signatures and not scanned, the comment is not scanned, and the scan names the `memory.decoder` limit and is not wholly scanned (`specs/rar-archives.lazyspec.md`, "A RAR 5 Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own").
- **Why**: A window is held whole, so that every back-reference reads what the scanner whose signatures Debar supports reads; one larger than the setting allows would exceed the memory a scan is promised, so it fails loudly instead. The default fits the default dictionaries of the RAR 5 writers (4 MiB, and 32 MiB in the later ones). An archive made with a larger dictionary needs `memory.decoder` raised to at least its window, its declared dictionary held to at least 256 KiB and at most 1 GiB; then it is decoded. A solid file whose window is larger than the one held holds both while the window grows, so its archive needs the two together: 12 MiB to grow from 4 MiB to 8 MiB. No setting admits growing from 512 MiB to 1 GiB, which needs 1.5 GiB, above the setting's 1 GiB ceiling, so such a solid file and the solid files after it are not scanned and `decoder` is named. A smaller window declared between them does not shrink the one held, so solid files declaring 8 MiB, then 4 MiB, then 16 MiB need 24 MiB. A RAR archive inside a RAR file is decoded while the outer archive's window is still held, so the two windows share `memory.decoder`.
- **Status**: Not planned. The owner kept the 64 MiB default on 2026-12-10; a setting decides it.

## RAR 2.9 to 4.x PPMd models that do not fit memory.decoder

- **What**: A RAR 2.9 to 4.x file whose PPMd block starts a model larger than what remains of `memory.decoder` (64 MiB by default) beside the decoder's window and filter memory; each later file whose PPMd block continues that model, solid or not; and the solid files after either, up to the next compressed file that is not solid. A stored file between them is scanned, and does not end that run. A block declares its model as 1 MiB to 256 MiB.
- **What Debar does instead**: The file is scanned as far as it decoded before that block, and the scan names the `memory.decoder` limit and is not wholly scanned (`specs/rar-archives.lazyspec.md`, "A RAR 2.9 To 4.x Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own"). The next block that starts a model afresh is decoded again.
- **Why**: A model is held whole, in the memory its block declares, so that every symbol decodes as the scanner whose signatures Debar supports decodes it; one larger than the setting allows would exceed the memory a scan is promised, so it fails loudly instead. An archive whose model is larger than the default allows needs `memory.decoder` raised to at least the model plus the window and filter memory, at most about 4.3 MiB more; then it is decoded. A solid file whose window is larger than the one held holds both windows while the window grows, beside the model, so its archive needs all three together: a 64 MiB model whose solid window grows from 2 MiB to 4 MiB needs about 70.3 MiB with the filter memory.
- **Status**: Not planned. Decided 2026-12-15, under the owner's 2026-12-10 decision to keep the 64 MiB default; a setting decides it.

## Content past damage Debar cannot read through

- **What**: The rest of an object whose structure is damaged where Debar reads it: a 7z header that fails its check, a gzip, bzip2 or xz stream cut short or failing its check, Deflate data past where zlib refuses it, a PDF's Flate stream that runs out inside a block of its data, a tar header lacking its magic, an OLE2 header Debar refuses, a damaged compressed Flash stream, a ZIP archive cut short, a ZIP member that does not decode, whose sizes nothing gives, or whose local header gives fewer compressed bytes than the central directory, a ZIP archive with a record listed twice or overlapping another, an OLE2 compressed stream that does not inflate whole, a damaged VBA `dir` stream, a VBA module with no stream or whose source does not decompress, a Mach-O universal binary's damaged slice table, a certificate list damaged where a certificate should start, and a loop in an OLE2 directory.
- **What Debar does instead**: What was read before the damage is scanned as each format's specification states, and the object's own bytes are matched. A 7z signature found inside another file whose start header fails its check is not an archive, unless its next header lies within the file and is too large to read, which names `decoder`; zero bytes after a gzip file's last whole member are padding; neither is damage. Damage some modules handle on their own is not named yet ([#95](https://github.com/debar-security/debar/issues/95)). For reported damage, the scan names `damaged-structure` among the limits reached, so with nothing detected the file is reported not wholly scanned (`specs/scan-results.lazyspec.md`, "A File Whose Structure Is Damaged Where Debar Reads It Is Incomplete, Naming Damaged Structure").
- **Why**: Past the damage there is no structure to follow, and guessing one would hand signatures objects the scanner whose signatures Debar supports never builds (Constitution §2).
- **Status**: Not planned. Decided 2026-12-13.

## PNG pictures whose decoder needs more than memory.picture-or-script leaves

- **What**: A PNG picture whose decoder's own allocations, such as an inflated colour profile or text chunks, would exceed what `memory.picture-or-script` leaves after Debar's own working rows. The decoder is given half of what remains, never more than the reference's 512 MiB bound; this is reached only near a profile or text chunks of 1 GiB or more under the 2 GiB default.
- **What Debar does instead**: The picture is not decoded and gets no hash, though the reference scanner might hash it. The file is not wholly scanned: a `not-scanned` finding with `limit` `picture` and `setting` `memory.picture-or-script` (`specs/picture-fingerprints.lazyspec.md`, "A Picture Larger Than memory.picture-or-script Allows Is Not Decoded, And The Setting Is Named"). Raising `memory.picture-or-script` decodes it.
- **Why**: Not planned: every decoder allocation is held to the memory the setting promises, and a picture refused by it is named, never silently left unhashed.
- **Status**: Not planned. The owner accepted it on 2026-12-11; a setting decides it.

## Content the databases switch off

- **What**: The kinds of file, views of a page or a text, packed executables, PDF streams and pictures whose switch a line of a `.cfg` database file turns off. [`signature-databases.md`](signature-databases.md) lists each switch.
- **What Debar does instead**: Such a file is matched as its own bytes and nothing in it is opened. It is named in a `not-scanned` finding with `cause` `database-switch` and the switch in `switch`, so with nothing detected it is reported not wholly scanned (`specs/database-switches.lazyspec.md`, "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause"). The compile prints one line for each such switch. No line of the publisher's own file applies at Debar's functionality level.
- **Why**: Not planned: the databases ask for it, and a scan gives the detections their signatures were written to give (Constitution §1).
- **Status**: Not planned. The owner decided on 2026-12-23 that switches are followed and always named.

## Pictures left unhashed by matching.picture-hashes

- **What**: Every PNG or GIF picture a loaded signature could test, when `matching.picture-hashes` is off.
- **What Debar does instead**: No picture is decoded. The pictures left are named, at any depth, in a `not-scanned` finding with `what` `fact`, `fact` `picture-fingerprint`, `cause` `setting` and `setting` `matching.picture-hashes`, so its file is not wholly scanned (`specs/picture-fingerprints.lazyspec.md`, "matching.picture-hashes Off Decodes No Picture And Names The Pictures Left").
- **Why**: Not planned: the setting exists to switch the decoders off, and what it leaves unchecked is reported.
- **Status**: Not planned. The owner kept each picture named on 2026-12-11; a setting decides it.

## Compressed RAR files

- **What**: Files and comments compressed by a RAR 1.5 to 4.x version above 40, by a RAR 5 algorithm version above 1, or in a RAR 1.4 archive whose version byte is not 2 (RAR 1.3's own method). Every other RAR method is decoded: RAR 5's, solid or not, with its filters; RAR 2.9 to 4.x's LZ and PPMd blocks with its standard filters; RAR 1.5 and 2.x's, its audio blocks included; RAR 1.4 archives' version-13 files and comments; and, beyond the reference, RAR 7's and RAR 1.5 to 4.x versions 0 to 40 (below, "RAR content beyond the reference no comparison proves yet").
- **What Debar does instead**: Every file header is still tested against container signatures, and stored files, the compressed files of those methods and comments are scanned. A file, or the archive comment, compressed by one of these methods is not scanned, and the scan names `undecoded-compression` among the limits reached, with `damaged-structure` too for a comment whose header the reference refuses, and is not wholly scanned (`specs/rar-archives.lazyspec.md`, "A RAR File Of A Method No Extractor Decodes Is Tested And Reported As Not Wholly Scanned"). An archive of a RAR format later than RAR 5 is not read, and names the same limit.
- **Why**: No published method or extractor exists to decode them to. The scanner whose signatures Debar supports refuses them, and so does 7-Zip, the comparison harness's independent extractor; no RAR release writes them, and RAR 1.3's own method is not described anywhere public. They are never silent: each names `undecoded-compression`. The methods Debar decodes were built in steps: the header walk ([#286](https://github.com/debar-security/debar/issues/286)), RAR 5 ([#374](https://github.com/debar-security/debar/issues/374)), RAR 2.9 to 4.x's LZ method ([#536](https://github.com/debar-security/debar/issues/536)) and PPMd blocks ([#540](https://github.com/debar-security/debar/issues/540)), RAR 1.5 and 2.x ([#544](https://github.com/debar-security/debar/issues/544)), RAR 1.3 and 1.4 archives ([#546](https://github.com/debar-security/debar/issues/546)), and the methods only Debar decodes ([#548](https://github.com/debar-security/debar/issues/548)).
- **Status**: Not planned, decided 2026-12-16 ([#550](https://github.com/debar-security/debar/issues/550)); reopened if a method or an extractor for one of them appears.

## RAR archives that do not end an archive not searched for embedded types

- **What**: A RAR 1.5 to 4.x or RAR 5 archive inside a ZIP, gzip, tar, old CPIO, Office Open XML, Hangul, TNEF or partition object, outside the files that object holds, that other bytes of the object follow, whose end block or headers cannot be read whole, or, for RAR 1.5 to 4.x, which has no end block or one longer than the 20 bytes its defined fields take; and any such archive inside such an object that was itself found at an offset in another object's bytes.
- **What Debar does instead**: The object and the files it holds are scanned; the archive is not scanned and not named, and its marker counts against no limit. A whole RAR 1.5 to 4.x or RAR 5 archive whose end block ends such an object, such as one appended after a ZIP's last record, is scanned in every scan (`docs/beyond-the-reference.md`, "A RAR archive ending a ZIP, tar or similar object is scanned"), except one ending a partition object, which is named `not-built` and scanned only by `debar comparison-report --unproved-extra-content` (below, "RAR content beyond the reference no comparison proves yet"; `specs/rar-archives.lazyspec.md`, "A RAR Archive Inside Another File Is Scanned From Its Marker"). The reference scanner does not search these objects' bytes for the types inside them, and never finds a RAR 5 archive, so no detection it makes is lost.
- **Why**: Not planned. These objects' own bytes hold the files they contain, so an archive that does not end the object may be one of those files, already scanned as an object of its own; naming each would report every tar or ZIP holding a RAR file as not wholly scanned. A RAR 1.5 to 4.x end block is optional, and without one nothing shows that the archive ends the object rather than lying inside one of its files. An object found at an offset is searched for RAR archives as part of the object it was found in.
- **Status**: Not planned. Decided 2026-12-16 ([#367](https://github.com/debar-security/debar/issues/367)).

## Scripts of a web page too large to normalise within memory.picture-or-script

- **What**: The normalised form of a script in a web page that needs more memory than `memory.picture-or-script` to make. Normalising takes up to about six times the size of the script and of what it unpacks, or fifteen where they are nearly all declarations, so at the default of 2 GiB no script in a page that `limits.file-size` admits at its default needs that much; a lower setting, or a larger `limits.file-size`, can leave one out.
- **What Debar does instead**: The page is matched through its other views, its other scripts among them, and the script as it is written is matched in the page without comments. With nothing detected, the file is reported not wholly scanned, with a `not-scanned` finding of `limit` `script` and `setting` `memory.picture-or-script` (`specs/setting-bounds.lazyspec.md`, "memory.picture-or-script Bounds The Memory Held To Normalise A Web Page's Script").
- **Why**: A script's tokens and names are held, packed, until it ends, since what a script decodes or unpacks changes what is written before it. Without a bound, a hostile page would take more memory than a scan is promised.
- **Status**: Not scanned past the setting; a setting decides it.

## Text a web page's scripts unpack to past the scan work limit

- **What**: What the scripts of a web page unpack to, from where unpacking them has used what `limits.scan-work` leaves for it. Only pages whose unpacking, with their `data:` files, does not fit the limit lose anything:
  - Text unpacked after that point is not matched.
  - The script unpacking stopped in, and each script after it, is written as it stands, so what follows lies at other offsets than it would unpacked. A signature tied to an offset in the page's scripts, or to their hash, can miss there.
  - Where the page's `data:` files take all of the limit but what its scripts need, the files not yet scanned are left out, and so is what the scripts would have unpacked to after that.
  - What is kept back to match the scripts is an estimate, taken from how fast the page itself was matched. It can be up to about nine times too low. Scripts that take far longer to match can use it up, and what is left of them is then not matched. It can also be about five times too high, for text that is dear to match, and unpacking then stops with much of the limit unused: about 6 MB of such scripts, unpacked through four layers, can lose what a quarter of the limit would have unpacked and matched. A script that may hold something to unpack is counted at the most its names and numbers can take once renamed and rewritten, which is about three times what one-letter names take, and more where a page declares long names. A very large page can also use up the limit while it is read a second time to unpack its scripts.
- **What Debar does instead**: The page without comments, the page without tags and the files in the page's `data:` URIs are matched first, whatever its scripts do, and then its scripts, unpacked as far as the limit allows. Whenever a page's scripts need more unpacking than its first pass gives them, a page that fits the limit included, the `data:` files come before the scripts instead of after them, so a scan that stops at its first detection may report another of the page's detections. The file is reported not wholly scanned, naming `scan-work` (`specs/web-pages.lazyspec.md`, "Scripts That Take Longer Than The Scan Work Limit Hide Nothing Else").
- **Why**: A short script can unpack to work without end. Raising `limits.scan-work` unpacks more.
- **Status**: Not scanned past the setting; a setting decides it.

## Web pages whose normalising stops at a style's end

- **What**: The rest of a web page whose normalising stops at a `</style>` acted on fewer than 8 bytes into one of the 8,191-byte pieces the page is normalised in: its views end there, and no image in its style is matched. Otherwise each image in a page's style is matched as an object of its own unless the scan's limits refuse it, which names the limit, or data that does not decode comes before it (below) (`specs/web-pages.lazyspec.md`, "An Image In A Web Page's Style Is Matched As An Object Of Its Own").
- **What Debar does instead**: As the supported format does, it matches the page's views up to that point and no image in the style. With nothing detected, the page is reported not wholly scanned, naming `web-page-cut-short-at-a-style-end` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: The supported format stops there too, so no signature sees what follows; the finding says it went unmatched.
- **Status**: Not planned. Decided 2026-12-17.

## Views of a web page after one its databases trust

- **What**: The views of a web page, and the files in its `data:` URIs, that come after a view whose hash the databases list as a false positive, in a page whose own hash is not listed.
- **What Debar does instead**: Matching of the page ends at the trusted view, as the scanner whose signatures Debar supports ends it. With nothing detected, the file is reported not wholly scanned, naming `web-page-views-after-a-trusted-view` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). A page whose own hash is listed, or that lies in a file whose hash is, is trusted whole and names nothing.
- **Why**: Not planned. A detection in a later view would be one that scanner does not make, and no comparison has proved such detections (Constitution §1).
- **Status**: Not planned. Decided 2026-12-22.

## Images in a web page's style after data that does not decode

- **What**: The images in a web page's style that come after `url(data:…;base64,…)` data that is not padded base64 free of whitespace.
- **What Debar does instead**: As the supported format does, it ends the search of the style there and matches no later image. With nothing detected and a `data:` after the data that does not decode, the page is reported not wholly scanned, naming `web-page-style-after-undecodable-data` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: The supported format ends its search there too, so no signature sees those images; the finding says they went unmatched.
- **Status**: Not planned. Decided 2026-12-17.

## Executables embedded in files other than executables and OLE2 files

- **What**: A Windows executable lying in the bytes of a ZIP or any other kind of file that is neither an executable nor an OLE2 file, outside the files that object holds, and one inside an executable that was itself found at an offset in another file.
- **What Debar does instead**: The holding object is scanned and the executable's bytes are matched as part of it; the executable is not an object of its own, is not named and counts against no limit. A ZIP's members are still each scanned as objects of their own, and an executable inside one is found there. An executable found after the start of an executable or an OLE2 file is an object of its own (`specs/nested-objects.lazyspec.md`, "A Windows Executable Found Inside Another File Is Scanned As An Object Of Its Own").
- **Why**: Not planned. The reference scanner does not search these objects' bytes for executables either, so no signature observes such an executable as an object and no detection it makes is lost; searching them would add detections beyond the reference.
- **Status**: Not planned. Decided 2026-12-17.

## Links the check of a message's links passes over

- **What**: The links in mail that Debar does not check against the lists of monitored and allowed addresses (`.pdb`, `.gdb` and `.wdb` files): those in an attachment, in a page or document outside mail, and in a text part larger than the scanner the lists were written for checks. Also three options of that scanner: `PhishingScanURLs`, which turns its check off, and `AlertPhishingSSLMismatch` and `AlertPhishingCloak`, which report two disguises whatever domain the link shows.
- **What Debar does instead**: The message and its parts are matched against every other signature, and the result does not say that such links were not checked. The check is always on when the databases monitor an address, and makes the same reports as that scanner does with those options at their defaults (`specs/links-in-mail.lazyspec.md`).
- **Why**: The lists are written and tested against what their scanner checks. A wider check would report ordinary mail, and no comparison has proved such reports (Constitution §1).
- **Status**: Not planned. Decided 2026-12-23.

# Not yet

## OLE1 native data of other classes in RTF

- **What**: The native data of an OLE1 object embedded in an RTF document whose class is not `Package` and whose native data does not start as a compound file, such as an equation.
- **What Debar does instead**: The native data is read as a package, as the scanner whose signatures Debar supports reads it, so any file found that way is scanned. The rest of the native data is not read as its own class, and the scan names `not-built`, so a scan with nothing detected is reported not wholly scanned (`specs/rtf-documents.lazyspec.md`, "An RTF Document's Embedded Objects Are Scanned As Objects Of Their Own").
- **Why**: Not built yet. [#317](https://github.com/debar-security/debar/issues/317) builds it.
- **Status**: Not yet. [#317](https://github.com/debar-security/debar/issues/317).

## RAR comments the reference scanner drops

- **What**: A RAR archive comment whose data fails its CRC-32 or RAR 1.4 checksum, one in an archive whose headers up to and including its first file header fail theirs, and one its own header refuses, such as a RAR 5 comment of a method above 5: a RAR 5 comment is decoded only for methods up to 5, though a file of method 6 or 7 is decoded.
- **What Debar does instead**: The comment is not scanned, as the reference scanner does not scan it, whatever the settings, and the scan names `damaged-structure` among the limits reached, so it is not wholly scanned (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan"). Only a comparison report asked for it with `--unproved-extra-content` scans it.
- **Why**: No independent extractor shows such a comment to be in the file, so no comparison can prove a detection in it beyond the reference's (Constitution §1).
- **Status**: Not scanned until such a proof exists.

## RAR content beyond the reference no comparison proves yet

- **What**: A RAR 5 archive inside another file, other than one lying whole in a file of it whose own scan finds it there, that other bytes follow, such as a self-extractor with data appended after its archive, or whose end block or headers cannot be read whole; a RAR 1.5 to 4.x or RAR 5 archive, its marker, main header and every header up to its end block whole, whose end block ends a partition object not itself found at an offset in another, since Debar does not read partitions yet; and, in an archive marked as a volume, the entries after a file that continues into the next volume and that a size limit refuses; in an archive of any version, the files after a compressed file whose decoded bytes are more than `limits.file-size`, or what is left of `limits.scan-size`, allows, though its declared size fits; in RAR content Debar scans beyond the reference (`docs/beyond-the-reference.md`), a file whose size or CRC-32 differ from those its header lists, or whose header lists no CRC-32 or no size; and files and comments of a method only Debar decodes, decoded as 7-Zip decodes them: RAR 7's, RAR 1.5 to 4.x files of versions 0 to 12, 16 to 19, 21 to 25, 27, 28 and 30 to 40, and old-style comments of those versions and of versions 13 and 14.
- **What Debar does instead**: They are not scanned, whatever the settings, as the reference scanner does not scan them either. The scan names `not-built` for an archive that other bytes follow or that ends a partition object or a file whose header lists no CRC-32 or no size, `damaged-structure` for an archive whose end or headers cannot be read whole or a file whose size or CRC-32 differ, `missing-volume` with the size limit for the entries after a refused split file, the size limit for the files after one decoded past it (`specs/rar-archives.lazyspec.md`, "A RAR File Decoded Past What A Size Limit Allows Ends The Walk"), and `not-built` for a file or comment of a method only Debar decodes, with the size limit when it decodes past it and with the `memory.decoder` limit when its whole dictionary does not fit, so it is not wholly scanned (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan"; `specs/rar-archives.lazyspec.md`, "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content"). A solid file of such a method that continues a stream the reference decoded is not decoded at all, and names `not-built`, since decoding it would need the reference's decoder state, which Debar never changes for content beyond the reference. Only a comparison report asked for it with `--unproved-extra-content` scans them; it scans such an archive from its marker to the end of its end block.
- **Why**: Not built yet. A detection beyond the reference's must be one a comparison proves, and the comparison harness's independent extractor does not yet prove these forms: the comparison harness's issue 52.
- **Status**: Not yet. the comparison harness's issue 52.

## What follows a RAR archive's end block

- **What**: Bytes after the end block of a RAR archive, a second whole archive among them.
- **What Debar does instead**: They are matched as part of the file's own bytes, and nothing in them is opened or named (`specs/rar-archives.lazyspec.md`, "A RAR Archive Holding Data No File Was Read From Is Incomplete, Naming It").
- **Why**: The archive ends at its end block. RAR's own programs and 7-Zip open the first archive only, so a file there reaches no one who opens the archive.
- **Status**: Not planned.

## What damaged Deflate64, bzip2 and Implode ZIP members held

- **What**: What a ZIP member compressed with Deflate64, bzip2 or Implode decodes to before the point where its data is damaged. Of a deflated member it is scanned (`docs/beyond-the-reference.md`, "What a damaged ZIP member decodes to before its damage is scanned").
- **What Debar does instead**: It is not scanned, whatever the settings, as the reference scanner does not scan it either. The scan names `damaged-structure`, so with nothing detected the file is not wholly scanned. `debar comparison-report --unproved-extra-content` scans it (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan").
- **Why**: Not built yet. A detection beyond the reference's must be one a comparison proves, and the comparison harness has no independent extractor for these yet.
- **Status**: Not yet. The comparison harness's issue 108.

## RAR files continued in another volume

- **What**: A file in a RAR archive marked as a volume that continues into the next volume, or that continues from an earlier one.
- **What Debar does instead**: Its header is tested against container signatures, its content is not scanned, and the scan names `missing-volume` among the limits reached, so it is not wholly scanned (`specs/rar-archives.lazyspec.md`, "A RAR Split Across Volumes Is Read As The One Volume Scanned"). The entries after it are scanned, as extra content where the reference scanner stops (`docs/beyond-the-reference.md`, "RAR entries after one that continues into a missing volume are scanned"), except after a file a size limit refuses ("RAR content beyond the reference no comparison proves yet").
- **Why**: A scan sees one file; the other volumes are not in it.
- **Status**: Not scanned; a scan of one file cannot hold the other volumes.

## RAR file headers before the main header

- **What**: A file header, comment or service data that comes before a RAR archive's main header.
- **What Debar does instead**: It is neither tested nor scanned, as the reference scanner neither tests nor scans it, and the scan names `damaged-structure` among the limits reached, so it is not wholly scanned (`specs/rar-archives.lazyspec.md`, "Each RAR Entry Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position").
- **Why**: Not built yet. Such content could be scanned as extra content, after everything the reference finds; no issue yet.
- **Status**: Not yet.

## RAR 1.4 self-extracting archives

- **What**: A RAR 1.4 archive inside an executable marked `RSFX` at offset 28, the form a RAR 1.4 self-extractor takes.
- **What Debar does instead**: The executable is matched as its own bytes, and its archive is found, from the first `RE~^` after that mark to the executable's end, though the reference scanner does not find it. A scan does not scan the archive, names `not-built` among the limits reached and is not wholly scanned; `debar comparison-report --unproved-extra-content` scans it as extra content (`specs/rar-archives.lazyspec.md`, "A RAR Archive Inside Another File Is Scanned From Its Marker"; `specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan"). A RAR 1.4 archive inside a file typed RAR, behind `Rar!`, is walked and scanned as the reference walks it (`specs/rar-archives.lazyspec.md`, "A RAR 1.3 Or 1.4 Archive's Files And Comment Are Scanned As The Reference Reads Them").
- **Why**: A detection beyond the reference's must be one a comparison proves, and no extractor independent of Debar opens a RAR 1.4 archive: 7-Zip, the comparison harness's, does not.
- **Status**: Not yet; scanned once an independent extractor that opens RAR 1.4 lets the comparison harness prove it.

## LHA files Debar cannot decode

- **What**: Files of an LHA or LZH archive compressed by a method no public description covers (any but `-lh0-` to `-lh7-`, `-lhx-`, `-lzs-`, `-lz4-`, `-lz5-` and `-pm0-` to `-pm2-`), and files whose data does not decode or does not give the size and CRC-16 their header lists. Some `-pm2-` files of real archives are among these: what the public description of the method decodes them to fails their CRC-16.
- **What Debar does instead**: Each file is tested against container signatures and the archive's other files are scanned, those behind a damaged header among them. A file that decodes to its listed size is scanned whatever its CRC-16, when the scanner whose signatures Debar supports scans it. The archive is reported not wholly scanned, naming `undecoded-compression` or `damaged-structure` (`specs/lha-archives.lazyspec.md`). A file name of more than 65,535 bytes, which only a level 3 header can hold, is cut there for container signatures, and the archive names `damaged-structure`.
- **Why**: No packer in use is known to write another method.
- **Status**: Never silent.

## Other data behind an LHA archive

- **What**: Data of another kind that follows an LHA archive's last file, such as uuencoded text or a gzip file.
- **What Debar does instead**: It is matched as the bytes of the file that holds it. Nothing is unpacked from it and nothing names it, so a file with nothing detected can be `clean`. A further LHA archive, and what is left of a damaged LHA header, are found there (`specs/lha-archives.lazyspec.md`).
- **Why**: What stands behind an archive's last file belongs to no format Debar has recognised there, as with the other archives it opens.
- **Status**: No.

## LHA headers damaged in several places behind an end mark

- **What**: A file of an LHA archive that stands behind another archive's end mark, when its header is damaged by more than one byte changed, inserted or deleted, or two bytes side by side changed, so that its method mark is lost, and no readable header follows it. A header of level 2 or 3 that states a wrong length for itself counts as damaged once already.
- **What Debar does instead**: The bytes are matched as part of the archive, and the file is not unpacked. Nothing names them.
- **Why**: Too little is left of such a header to tell it from the bytes ordinary archives have behind their end mark.
- **Status**: No.

## LHA archives the file types do not recognise

- **What**: An archive whose first file is compressed by `-pm1-` or `-pm2-`, an LHA archive that stands behind other bytes, such as an LHA self-extractor, one whose first header's method mark is damaged, and one with the mark of another format in its first 1,024 bytes that the file types put before LHA's, such as a stored ZIP file's.
- **What Debar does instead**: The file is matched as its own bytes and nothing is unpacked from it as an LHA, as in the scanner whose signatures Debar supports: its file-type database does not recognise any of them. A ZIP file found inside is still opened. A file that starts with an LHA header and that Debar takes for plain binary data or a compiled AutoIt script, as it does the first of these and one with a stored ZIP file, is reported not wholly scanned when nothing is detected, naming `lha-archive` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). Nothing names the others.
- **Why**: A file only Debar recognises needs a kind of its own, as RAR 4 archives found by Debar alone have.
- **Status**: Not yet. Roadmap piece 6.

## ARJ files Debar cannot decode

- **What**: Encrypted ("garbled") files of an ARJ archive, files compressed by a method other than 0 to 4, files that go on in another volume, and files whose content does not decode or does not match the size and check their header lists. Also what an ARJ behind a program holds past the place where the reference scanner ends it.
- **What Debar does instead**: Each file the reference scanner reads is tested against container signatures, the archive's other files are scanned, and what decodes of a damaged file is scanned as far as the scanner whose signatures Debar supports hands it on. The archive is reported not wholly scanned, naming `encrypted`, `undecoded-compression`, `missing-volume` or `damaged-structure`, or `arj-archive` with the cause `damage` for an archive behind a program (`specs/arj-archives.lazyspec.md`).
- **Why**: An encrypted file needs a password. No ARJ release is known to write another method. A volume holds only its own part of a file.
- **Status**: Never silent. Encrypted files: with password support for the other archives.

## ARJ archives no type signature recognises

- **What**: An archive whose first two bytes are damaged, and an archive behind a program whose main header lacks one of the bytes the type signature asks for: its mark, its type and its security version. Of an ARJ that is recognised but whose own main header is damaged, and behind the end mark of any that is recognised, only what has no header left whose check holds: the main header and every file header are damaged. For an archive of one file two changed bytes are enough, one in each header; one changed byte is not.
- **What Debar does instead**: The file is matched as its own bytes; the archive is neither opened nor named, as in the scanner whose signatures Debar supports. Any other archive or file behind a recognised one is opened or named, however far behind and whatever was opened between them, unless it lies within the size another embedded file, such as a cabinet, declares for itself: no scan of the outer file looks there.
- **Why**: Debar finds archives by the type signatures, and what stands in the rest of the file by a header whose check holds.
- **Status**: Not yet.

## Other archive and compressed-file formats

- **What**: ALZ, EGG, XAR, CHM, BinHex and SIS files.
- **What Debar does instead**: The file is matched as its own bytes; nothing is unpacked from it. With nothing detected, the file is reported not wholly scanned, naming the format, such as `xar-archive` or `chm-file` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). So is an EGG self-extractor found inside another file.
- **Why**: Not built yet. Roadmap piece 6 lists "the other archives".
- **Status**: Not yet. Roadmap piece 6.

## Files packed by COMPRESS.EXE in its two rarer formats

- **What**: Files of the format QuickBASIC's installer used, which start with `SZ` and a space, and files of the later KWAJ format, which start with `KWAJ`.
- **What Debar does instead**: The file is matched as its own bytes; nothing is unpacked from it, and it is not named, because no signature database gives such a file a type of its own. The common format, `SZDD`, is unpacked (`specs/szdd-files.lazyspec.md`).
- **Why**: Not built.
- **Status**: Not yet. No roadmap piece plans it.

## Disk images and file systems

- **What**: ISO 9660 and UDF images, HFS, HFS+, APFS, exFAT, NTFS, FAT, ext2, ext3, ext4, XFS, Btrfs and SquashFS volumes, and partition tables (MBR, GPT and APM), in a disk image or inside a DMG. Also every other file system, such as EROFS, F2FS, JFFS2, UBIFS, JFS, NILFS2, romfs and UFS, a FAT volume without a boot signature, such as one for an Atari, and LUKS and LVM volumes.
- **What Debar does instead**: The image is matched as its own bytes; no file in it is read. With nothing detected, a file of a kind named first is reported not wholly scanned, naming it, such as `iso-9660-image`, `apfs-volume` or `mbr-partition-table`, wherever in the file its mark lies. Debar does not recognise the other file systems: a file that is one such volume, with no partition table around it, is reported nothing found, and nothing says it was not opened (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.

## Apple disk images that are encrypted, sparse, not whole or not known as one

- **What**: Encrypted DMG images, sparse images and sparse bundles, one segment of a DMG in several, a DMG whose trailer is cut off, damaged at its mark, followed by other bytes or at the front of the file, and a DMG whose first bytes are those of another format.
- **What Debar does instead**: A segment is opened as far as it goes, naming `missing-volume`, or `damaged-structure` where its trailer states a property list that does not lie in the file, and is `incomplete` with nothing detected (`specs/apple-disk-images.lazyspec.md`, "A DMG Holding Content Debar Cannot Read Is Incomplete, Naming It"). An encrypted image and a sparse one are matched as their own bytes and named `dmg-image`, with the cause `encrypted` or `not-built`. The others, and the bands of a sparse bundle, are not recognised as disk images: they are matched as their own bytes, a DMG that starts as another format is opened as that format, and nothing says the image was not opened. The checksum tables of a DMG are matched as part of it, and nothing says when one is damaged.
- **Why**: The scanner the signatures were written for knows a DMG only by the last 512 bytes of the file, and only where its first bytes are of no other format.
- **Status**: Not yet. The images that start as another format: [#927](https://github.com/debar-security/debar/issues/927).

## Objects found in a file after ten others

- **What**: An archive, executable or disk image inside a file, found by its mark after ten marks were found before it. Every mark counts, also one with no valid object behind it: a UDF image alone holds several UDF marks, so an archive after ten of them is past the count. ZIP archives, and executables inside an executable, are counted up to the scan's limit of files instead of ten.
- **What Debar does instead**: The object's bytes are matched as part of the file, but it is not opened. The result names `object-found-past-the-recorded-count`, so a file with nothing detected is `incomplete`, never `clean`.
- **Why**: The scanner the signatures were written for opens the first ten and says nothing of the rest. Opening more would find more than it does, which a comparison must prove first (Constitution §1).
- **Status**: No. It is named in the result.

## Installers

- **What**: NSIS, InstallShield and Inno Setup installers and the files they carry, whether the installer is a file of its own or a program with its files after it or within its sections.
- **What Debar does instead**: The installer is matched as its own bytes; what it carries is not unpacked. With nothing detected, the file is reported not wholly scanned, naming the installer, such as `nsis-installer` or `inno-setup-installer` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.

## What a compiled AutoIt script holds that Debar cannot read

- **What**: A member packed in a way other than `EA05` and `EA06`; scripts compiled before `EA05`, which carry another mark; what follows an `EA05` or `EA06` mark or an archive's last member and does not start as a member does, a last member whose first four bytes and another part of whose header are damaged, or whose first four are off by more than a byte, among it; a member with a kind of 300 characters or more that the members before it do not lead to; an archive whose mark does not end within the first 1,024 bytes of a file that is neither a program nor a script itself; an archive in a file that Debar takes for another kind; an archive in a program that the search for files inside it passes over; the marker member's own checksum.
- **What Debar does instead**: A member of another packing names `undecoded-compression`, and damage to a member names `damaged-structure` (`specs/autoit-scripts.lazyspec.md`). A member that starts where the members before it do not lead names `damaged-structure` too, and so does a file, no program, that is taken for a script by its mark and has no member behind it. Bytes ahead of the mark in such a file name `bytes-in-use`. The rest is matched as the bytes of the file that holds it, and nothing says a script was not opened, so a file with nothing detected can be `clean`. A `>>>AUTOIT NO CMDEXECUTE<<<` member is scanned as it is stored, and one that does not match its checksum is not named.
- **Why**: The scanner the signatures were written for knows only `EA05` and `EA06`. A mark alone does not show that a script follows it, bytes after the last member may be anything a program ends with, and the marker member's checksum has not been checked against files AutoIt itself wrote.
- **Status**: Not yet for older scripts. An archive passed over inside a program is #901. The rest waits for real files.

## Web pages in the text of a compiled AutoIt script

- **What**: The views of a web page, its scripts and the files in its `data:` links, when the page stands in a member of a compiled AutoIt script and starts past the member's first 1,024 bytes.
- **What Debar does instead**: The member is matched as text, whole and in the text's own view, and nothing says that a page's views were not made (`specs/autoit-scripts.lazyspec.md`, "Text Taken From A Compiled AutoIt Script Stays Text Whatever A Full Scan Finds In It").
- **Why**: Signatures for text inside AutoIt scripts depend on it. The scanner they were written for leaves these pages out because scripts that only write a page were taken for one, so reading them as pages could make a false detection.
- **Status**: No.

## Password-protected ZIP, 7z, RAR and OLE2 content

- **What**: Content that needs a password: encrypted ZIP members, encrypted 7z folders and headers, encrypted RAR files and headers, and the encrypted parts of an OLE2 document.
- **What Debar does instead**: Nothing is decrypted.
  - A stored ZIP member flagged as encrypted is matched as the bytes the archive stores for it.
  - A compressed ZIP member flagged as encrypted, a deflated one for example, is decoded as if it were not encrypted. When that decoding fails, the member produces no object and nothing of it is matched on its own.
  - An archive with an encrypted header has no entry tested or scanned. In an archive with a readable header, no file of an encrypted folder is scanned, and the files of its other folders are.
  - A protected OLE2 document's streams are matched as stored.
  - An encrypted RAR file is tested and not scanned, and an archive with encrypted headers has no entry tested or scanned; either names `encrypted` among the limits reached, so the scan is not wholly scanned. A RAR 5 file whose encryption record has a version other than 0 is read as if it had no encryption record, as the reference scanner reads it: tested as not encrypted, its stored bytes scanned or its compressed data decoded; the record names no `encrypted`, and the limits any other file meets, such as `decoder`, still apply (`specs/rar-archives.lazyspec.md`, "An Encrypted RAR File Is Tested And Not Scanned").
  - For the ZIP, 7z and OLE2 content above, with nothing detected, the file is reported not wholly scanned, naming `encrypted-archive-member` or `encrypted-document` with the cause `encrypted` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Debar tries no password: reading a password database is listed as not built (`architecture-overview/ARCHITECTURE.md`, "What is not scanned").
- **Status**: Not yet. Reported; decrypting is not built.

## 7z folders compressed by a method Debar does not read

- **What**: A 7z folder that is not encrypted (see "Password-protected ZIP, 7z, RAR and OLE2 content") and is not one of these: a single copy, LZMA, LZMA2 or PPMd coder; one of them followed by the x86 or ARM branch filter; or BCJ2 with its main, call and jump streams each copy, LZMA, LZMA2 or PPMd. That leaves out other methods such as Deflate, and other filters such as Delta and the PowerPC, IA-64, SPARC, ARM Thumb and ARM64 branch filters, alone or after LZMA2.
- **What Debar does instead**: The file that starts the folder's decoding is not scanned. Each later file of that folder is cut from what was decoded before the failure, followed by zeros, and is scanned when its own check holds or it has none. The scan names `damaged-structure` among the limits reached, and with nothing detected is reported not wholly scanned (`specs/seven-zip-archives.lazyspec.md`).
- **Why**: Not built yet. [#263](https://github.com/debar-security/debar/issues/263) is where it is decided which of them to build.
- **Status**: Not yet. [#263](https://github.com/debar-security/debar/issues/263).

## Xz blocks with a filter Debar does not read

- **What**: An xz block whose filters are not Delta or the x86, PowerPC, IA-64, ARM, ARM-Thumb and SPARC branch filters followed by LZMA2 as the last filter. That leaves out any other filter, such as the ARM64 and RISC-V branch filters, a chain whose last filter is not LZMA2, and properties a filter does not accept.
- **What Debar does instead**: The block is damage at its header, and the stream stops there. What earlier blocks decoded is scanned only when the block before it ended in the same 262,144 bytes of the file. The scan names `damaged-structure` among the limits reached, and with nothing detected is reported not wholly scanned (`specs/compressed-files.lazyspec.md`).
- **Why**: Not built yet.
- **Status**: Not yet.

## PDF streams filtered by /Crypt

- **What**: In an encrypted PDF that opens with an empty password, a stream whose filters start with `/Crypt`: one whose `/DecodeParms` names a crypt filter, and an object stream filtered by `/Crypt`.
- **What Debar does instead**: The stream is scanned as stored, and the objects of such an object stream are not found. No record is made.
- **Why**: Not built yet (#756).
- **Status**: Not yet, #756.

## Excel 4 macro sheets in Excel 5 and 95 workbooks

- **What**: The listing of an Excel 4 (XLM) macro sheet in an OLE2 `Book` stream, the stream Excel 5 and 95 write. The sheets of a `Workbook` stream, which later versions write, are listed (`specs/ole2-documents.lazyspec.md`, "An Excel Workbook's Macro Sheet Is Matched As Its Record Listing").
- **What Debar does instead**: The `Book` stream is matched as an object of its own; no macro listing is made. With nothing detected, the file is reported not wholly scanned, naming `excel-4-macro-sheet`, also when a `Workbook` stream sits beside the `Book` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Excel 5 and 95 store formulas, names and strings in a different layout from the one the listing decodes.
- **Status**: Not yet. Roadmap piece 6.

## Other document formats

- **What**: Word and Excel 2003 XML documents, XDP packages, HWPML documents, and OneNote files.
- **What Debar does instead**: The file is matched as its own bytes, and read as whatever container Debar already reads it as; the format's own parts are not extracted. With nothing detected, the file is reported not wholly scanned, naming the format, such as `word-2003-xml-document`, `hwp-xml-document` for an HWPML document, or `onenote-document` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6 (format modules) is in progress and has no issue for these yet.
- **Status**: Not yet. Roadmap piece 6.

## Uuencoded files, encoded scripts and CryptFF files

- **What**: A uuencoded file, in base64 too, a script encoded by the Windows Script Encoder, and a CryptFF file. Encoded data counts wherever in a text it starts. Forms of these and of the other kinds on this page that Debar does not recognise yet are listed in [#904](https://github.com/debar-security/debar/issues/904).
- **What Debar does instead**: The file is matched as its own bytes; what it encodes is not decoded. With nothing detected, the file is reported not wholly scanned, naming `uuencoded-file`, `encoded-script` or `cryptff-file` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6 (format modules).
- **Status**: Not yet. Roadmap piece 6.

## UTF-16 web pages

- **What**: Web pages encoded as UTF-16.
- **What Debar does instead**: The page is matched as its own bytes; Debar does not decode it to text, so no view is made from what the page says. With nothing detected, the file is reported not wholly scanned, naming `utf-16-web-page` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6 lists it.
- **Status**: Not yet. Roadmap piece 6.

## ZIP members whose sizes are ZIP64 fields

- **What**: A ZIP member whose local header gives its sizes in a ZIP64 extra field, or whose central directory does and gives it more bytes than its local header.
- **What Debar does instead**: The archive is matched as its own bytes and the other members are scanned. A member whose local header gives its sizes in the field is not scanned. One whose local header gives a size of its own, smaller than the field's, is scanned to that size and no further. With nothing detected, the file is reported not wholly scanned, naming `zip64-member-sizes` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. No piece or issue builds it.
- **Status**: Not yet. No issue.

## VBA projects whose modules have no Unicode names

- **What**: The project text of a VBA project whose `dir` stream leaves out the optional Unicode name of a module.
- **What Debar does instead**: Each stream of the project is matched as an object of its own, with the module sources still compressed; the project's text is not written out, as the scanner whose signatures Debar supports does not write it either. With nothing detected, the file is reported not wholly scanned, naming `vba-project-without-unicode-module-names` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. A detection in that text would be one that scanner does not make, so it needs a comparison's proof first (Constitution §1).
- **Status**: Not yet. No issue.

## VBA projects in a code page Debar does not decode

- **What**: The project text of a VBA project whose code page is none Debar decodes: a number that names no code page or a Macintosh code page other than Roman. A project that names code page 0 is among them only when it holds a byte above 127.
- **What Debar does instead**: The project is written out and matched with its bytes as they are stored, so its ASCII is matched and the rest is not decoded. With nothing detected, the file is reported not wholly scanned, naming `vba-project-code-page` (`specs/ole2-documents.lazyspec.md`, "A VBA Project's Text Is Converted From The Code Page It Names").
- **Why**: Signatures are written against decoded text, and the scanner whose signatures Debar supports decodes none of these either.
- **Status**: Not yet. No issue.

## What the end records of a ZIP archive tell of differently

- **What**: A member that only one of several statements in a ZIP archive tells of, where the archive's end records do not agree on one directory, or a member its directory lists that is not where it says or not as it says.
- **What Debar does instead**: Every member found by its own header is scanned, and the scan names `damaged-structure`, so with nothing detected the file is not wholly scanned. `debar comparison-report --unproved-extra-content` scans what can be read by the other statement (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan"). An old spreadsheet cuts a long embedded archive into records. Where the header of one falls inside the archive's own directory, the scan names `damaged-structure` too, though every member was scanned.
- **Why**: Programs that open such an archive differ in what they extract, so no comparison proves what it holds.
- **Status**: Not planned.

## What lies behind the end of a ZIP archive

- **What**: Bytes behind a ZIP archive's end record and its comment, such as a 7z, tar or gzip file joined to it.
- **What Debar does instead**: The archive is matched as its own bytes, those included, and a ZIP member found there is scanned, as is a RAR archive that ends the file (`docs/beyond-the-reference.md`, "A RAR archive ending a ZIP, tar or similar object is scanned"). Another format found there is not opened, and nothing names it, so an otherwise complete scan with nothing detected reports nothing found.
- **Why**: Not built yet. Programs that read the ZIP do not read what is behind it.
- **Status**: Not yet.

## A volume holding only the middle of a member of a split ZIP archive

- **What**: A file that is one volume of a split ZIP archive and holds only a stretch from inside one member's data: no header starts in it and no directory ends it.
- **What Debar does instead**: The file is matched as its own bytes. Nothing in it says it is part of an archive, so nothing is named, and an otherwise complete scan with nothing detected reports nothing found. The first volume, any volume a member starts in and the last one are named `damaged-structure` (`specs/zip-archives.lazyspec.md`, "An Archive Found Inside Another File And Not Opened Is Named").
- **Why**: Compressed or encrypted bytes with no header around them cannot be told from any other data.
- **Status**: Not planned. Join the volumes and scan the whole archive.

## ZIP members compressed by a method Debar does not read

- **What**: ZIP members compressed by a method other than stored, Deflate, Deflate64, bzip2 or Implode, such as LZMA, PPMd, Shrink and Reduce.
- **What Debar does instead**: The archive is matched as its own bytes and the other members are scanned; the content of such a member is not. With nothing detected, the file is reported not wholly scanned, naming `zip-member-compression-method` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. No piece or issue builds these methods.
- **Status**: Not yet. No issue.

## 64-bit Windows executables packed by UPX

- **What**: A 64-bit Windows executable packed by UPX, recognised by the pack header UPX writes, with its checksum right, beside its packed data.
- **What Debar does instead**: The executable is matched as its packed bytes, and a scan names `not-built` among the limits reached (`extra-not-scanned` in `debar scan`), so a file with nothing detected is not wholly scanned. Only `debar comparison-report --unproved-extra-content` unpacks it, as extra content: the program as UPX loads it in memory, its code's calls and jumps restored, behind the program's own header with each section placed at its address (`specs/packed-executables.lazyspec.md`, "A UPX-Packed 64-Bit Windows Executable Is Unpacked Only As Unproved Extra Content"). Where its data, call filter or stored header is not what UPX writes, that report unpacks nothing and also names `damaged-structure`. Its import table and relocations hold what UPX left there, since UPX rebuilds them only when the program runs. The reference scanner unpacks no 64-bit executable.
- **Why**: A detection beyond the reference's must be one a comparison proves (Constitution §1), and the comparison harness does not prove this kind yet. UPX's own `upx -d` is an extractor independent of Debar that restores the same program.
- **Status**: Not yet; scanned once the comparison harness proves it: the comparison harness's issue 94.

## 64-bit Windows executables packed by a packer other than UPX, or with UPX's pack header changed

- **What**: A 64-bit Windows executable packed by a packer other than UPX, or packed by UPX with its pack header removed or altered, as some programs do to stop `upx -d`.
- **What Debar does instead**: The executable is matched as its packed bytes; what it unpacks to is never looked at. Debar recognises no such packer, so nothing says so, and an otherwise complete scan with nothing detected reports nothing found. The reference scanner unpacks no 64-bit executable either, so its verdict is the same.
- **Why**: Not built. Unpacking one adds detections beyond the reference, which a comparison must prove, and `upx -d` does not restore a program whose pack header is changed.
- **Status**: Not yet. [#703](https://github.com/debar-security/debar/issues/703).

## Signature programs

- **What**: Signature programs that are not yet runnable: the one that compares icons, `3986188.cbc`, and any attached to a point other than the two of a Windows executable. The other 79 run in the scan and report what they detect.
- **What Debar does instead**: The programs are compiled into the image and their triggers match, but a program not yet runnable does not run, so a detection it would make is missing. When such a program's trigger matches, the scan records the program as not scanned, cause `not-built`, so a file with nothing detected is not wholly scanned in native mode, naming the program (`signature-program 3986188.cbc` in text, `"what": "signature-program", "program": "3986188.cbc"` in JSON). A file the databases trust by a false-positive hash stays `clean`, since trust covers the whole file, programs left unrun included. A hook program left unrun is recorded when its trigger matches on an object whose scan reaches its hook: an object typed as, or given, a kind the hook is for, outside a raw-only scan (the Mach-O hook is for universal Mach-O binaries too). A trigger that matches in a view of the object, such as its normalised text, counts as matching on the object. That file is not wholly scanned and names the program. A hook program whose trigger matches on another kind of object is not recorded, so an otherwise complete scan with nothing detected reports the file nothing found. A hook program with no trigger is recorded the same way at every object whose scan reaches its hook, once its own bytes are matched, unless the compiler proved it inert: no path through it, with the answers Debar gives a program that the reference gives in every mode folded in, reaches a detection name, new content, a flag change or a stop. A raw-only scan reaches no hook. An inert program is never recorded, triggered or not. In the pinned databases the only triggerless programs are the two PDF hook programs, `3986206.cbc` and `3986212.cbc`; both are proven inert, and the compiler's account lists them as inert, so no pinned file is affected. With `matching.programs` off, no program runs, and each program that would have run or been recorded as not built is recorded the same way with cause `setting`, naming the setting (`signature-program 3986187.cbc by matching.programs` in text, `"cause": "setting", "setting": "matching.programs"` in JSON); a program from a database file outside its publisher's signed containers, while `matching.unsigned-programs` is off, is recorded so naming `matching.unsigned-programs`. Compatibility mode reports nothing found for these files, as the scanner it stands in for does.
- **Why**: Not built yet. Roadmap piece 7.
- **Status**: Not yet. Roadmap piece 7, [#292](https://github.com/debar-security/debar/issues/292).
