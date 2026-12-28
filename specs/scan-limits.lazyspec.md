> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scan limits

What a scan leaves unscanned because of a size, and what it reports for it.

## A File Of Five Bytes Or Less Is Never Scanned

- It has no detection and no type, and the verdict is nothing found.
- A file of six bytes holding the same body is detected.

## A File Larger Than The File-Size Limit Is Not Scanned

- With the default limit of 100 MiB, a larger file has no detection and no type, and the reference's report gives the verdict nothing found.
- A file of exactly the limit is scanned.

## A File Up To The File-Size Limit Is Scanned To Its End

- A file of exactly 100 MiB has its regular expressions, those needing backtracking among them, matched over the whole file, up to its last byte and across every point inside it.
- Asked for every detection, it reports the set of names the reference scanner reports for the same file and databases; asked for one, it reports one of them.
- The scan completes, and the verdict is reported.

## A File Is Scanned To Its End However Many Signatures It Triggers That Cannot Report In It

- A file of 17 MiB holding the trigger of 400 logical signatures with a regular expression, each with a container condition the file does not meet, completes with its verdict and the detection at its last bytes.
- Those signatures add nothing to the work the scan work limit counts.

## A File Is Scanned To Its End However Many Regular Expressions It Triggers

- With the default limits, a file of 100 MiB holding at its last bytes a match for each of 200 logical signatures' regular expressions, each searched over the whole file, reports all 200 asked for every detection, and the scan completes.
- The scan takes less than a tenth of the default scan work limit's work.
- Scanning it holds at most 32 MiB of memory.

## An Object Deeper Than The Recursion Limit Is Not Scanned

- With a recursion limit of N, the deepest object scanned is at level N − 1, the top-level file being level 0.
- An object not scanned for it has no detection; the file holding it is still scanned.

## The Top-Level File Counts Against The File-Count Limit

- With a file-count limit of 1, no object inside the file is scanned; with 2, the first one is.

## An Object Too Large For What Remains Of The Scan-Size Limit Is Skipped, And Later Ones Are Still Scanned

- Every scanned object counts its whole length against the scan-size limit, the top-level file included.

## A File Many Times Larger Than The Scan-Size Limit Is Still Reported

- With a scan-size limit of 200,000 bytes and a file-size limit of 2,000,000 bytes, a file of 3 MiB is reported with its size and SHA-256, no detection and no type, and the reference's report gives the verdict nothing found.

## At Most One Limit Alert Is Reported, And Only When Asked For

- With limit alerts asked for, the first limit reached that the reference scanner alerts on is reported as a potentially unwanted detection named for that limit.
- A second such limit reached in the same scan reports nothing more.
- A limit the reference scanner does not alert on is reported only among the limits reached, never as a detection.
- Without limit alerts asked for, a limit reached raises no alert; it is still named among the limits reached.

## Content A Limit Cuts Or Skips Is Named Among The Limits Reached

- A ZIP member decoded past the file-size limit and cut to it names `file-size`.
- An OLE2 stream declaring more than both the file-size limit and what remains of the scan-size limit is skipped and names `file-size`.
- An OLE2 document whose own length uses up the scan-size limit has none of its streams scanned and names `scan-size`.
- A page's script cut by the decoded-script limit names `decoded-script-size`.
- A VBA project left out because it would not fit the memory Debar holds for produced bytes names `produced-bytes`.
- None of these raises a limit alert.
- A compressed OLE2 stream inflated past the file-size limit or what remains of the scan-size limit is cut; it names `scan-size` when the first 8,192-byte chunk it drops ends past what remains of the scan-size limit, and `file-size` otherwise.
- With limit alerts asked for, that cut is reported as its limit's alert.
- A file larger than the regular-expression limit, in which a regular-expression signature's trigger holds, names `regular-expression-object-size`, and raises no limit alert.
- A mail message read only up to its 262,144 blank-led lines in a row, 262,144 header bytes, 1,024 content headers, 255 content-type arguments or 1,024 kept MIME parts names `email-line-folds`, `email-header-bytes`, `email-headers`, `email-mime-arguments` or `email-mime-parts`, and without limit alerts asked for raises no alert.

## A Scan's Time Limit Gives The Same Verdict At Any Machine Speed

- The scan work limit is counted in the work a scan does, never on a clock.
- The same file, databases and settings give the same report on every run, however fast or busy the machine.

## A Scan That Would Exceed Its Time Limit Stops, Keeps What It Found, And Alerts Only When Asked

- The whole scan stops where its scan work limit is reached; nothing after that point is scanned, except two pieces of work that decide something already started: hashing a Windows program's sections, once started within the limit, runs to its end within `limits.section-hash-bytes-per-object-byte`; and the trust check of a detection found before the limit always completes, reading the object once through each level that produces it and taking the digests that check needs.
- Detections found before it stopped are reported with the scan's verdict, and `scan-work` is named among the limits reached.
- With limit alerts asked for, it is reported as a potentially unwanted detection named for the scan work limit; without, it raises no alert.
- A scan work limit of 0 switches it off.

## Every Stage That Works On Scanned Content Counts Against The Scan Work Limit

- Reading scanned content, producing decoded content, digesting it and matching it each count against the scan work limit as they are done, every time they are done.
- Content a decoder produces counts at least one unit for each 256 bytes, and content a digest takes in at least one unit for each 256 bytes, whether or not the bytes are kept or matched afterwards.
- A PDF stream's filter counts one unit for each 256 bytes it reads, even when it produces nothing.
- Normalising plain text counts every byte it reads for the work of normalising it, beside the read and the matching of what it writes, whether that byte is written or not.
- Each read of scanned content, and each block, member or chunk a decoder sets up, counts at least a fixed share of the limit however few bytes it moves, so a file of many tiny steps reaches the limit.
- A gzip file whose decoding alone needs more than the scan work limit stops where the limit is reached and names `scan-work` among the limits reached; with the limit switched off, its decoded content is scanned to its end.

## No Format's Content Costs More Than Twice What It Is Charged

- The instructions spent scanning a file, beyond a small clean file, are at most twice the work units it is charged to `limits.scan-work` beyond that file, at the 35 instructions a unit stands for.
- This holds for the inputs listed here, most of them built to repeat what costs a decoder most as often as their bytes allow.
- Web pages with a script of member names, also beside a call to decode, of calls to decode left open, or of calls that decode nothing.
- Flash files compressed with zlib: of 15-bit literal codes, of 1-bit literal codes, of text at best compression, of one stored stream, of one-byte stored blocks, of empty fixed blocks, of fixed blocks of one literal, and of empty dynamic blocks whose headers use the longest code-length codes, the shortest, or runs.
- ZIPs: of many empty Deflate members, many empty stored members or many one-byte stored members, of a Deflate member of empty dynamic blocks, and of Deflate64 members of empty fixed or empty dynamic blocks.
- gzip files of many empty members, or of a member of empty dynamic blocks.
- PDFs of a FlateDecode stream of empty dynamic blocks, of many objects with no dictionary, and of many objects with a one-byte stream after a dictionary of 40 names.
- Cabinets of MSZIP empty fixed or empty dynamic blocks, of one-byte LZX verbatim or uncompressed blocks, and of Quantum literals.
- Cabinets whose content is decoded and not kept: of the last byte of a folder of MSZIP or LZX content, of LZX matches, or of Quantum literals, short matches or long matches, of files each before the one listed ahead of it, of MSZIP blocks without a mark, and of files of two MSZIP or two LZX folders in turn.
- Cabinets of LZX literals of the shortest or longest codes, of LZX repeats of two or eight bytes, of LZX far matches of few, aligned or many offset bits, or of LZX calls that are translated, all decoded and not kept.
- Cabinets of MSZIP literals of the shortest or longest codes, of MSZIP repeats of three or eight bytes or of the longest codes, or of MSZIP near or far matches of the longest codes, all decoded and not kept.
- Cabinets of files that each hold the start of one LZX folder, each a byte longer.
- Cabinets of a file joined from thousands of files of one byte, itself a cabinet whose files are read through all of them.
- RAR archives of repeats or of matches of the longest codes in RAR 2.0, and of repeats of six bytes, literals of short codes or prefixes no code covers in RAR 3.x.
- RAR5 archives of repeats of two or six bytes, of matches of an old distance, of far matches of short or of the longest codes, or of x86 or delta filters over small blocks or single bytes.
- RAR archives of RAR 1.5 literals, and of empty blocks each with its tables in RAR 2.0 (also as four-channel audio), RAR 3.x and RAR5.
- RAR archives of literals in RAR 2.0, RAR 3.x (also of the longest codes) and RAR5, of RAR 2.0 four-channel audio, and of repeats of no match in RAR 3.x and RAR5.
- RAR 3.x archives of a block passed through eight audio, picture, delta, x86 or Itanium filters, every Itanium bundle holding branches that are translated, of filters behind one never released, and of filters of empty blocks; RAR5 archives of filters never reached, or of a solid entry with a larger window than the one before it.
- RAR 3.x archives of PPMd content that is noise, that is irregular letters past its declared size, that is the escape byte alone, that makes a context at every order or that is all of the shortest runs, and of PPMd blocks that each restart the model or make one of another size.
- A bzip2 file of one-byte blocks.
- xz files of empty blocks, or of one-byte LZMA2 chunks each resetting its model; 7z archives of one-byte LZMA2 folders, or of one-byte LZMA folders of the most literal coders.
- It is not shown for OLE2 streams, Windows programs packed by anything but LZMA, or the yC emulator.

## LZMA, PPMd And MSZIP Content Costs No More Than It Is Charged At Any Size

- For each input listed here, built from 32, 64 and 128 KiB, the instructions spent scanning it beyond a small clean file are at most twice the work units it is charged to `limits.scan-work` beyond that file, at the 35 instructions a unit stands for.
- They are at most 55 instructions a unit for text, programs and small files compressed as usual, at least 20 for the text and programs, so that no detection is lost to a charge for work that was never done, and at most 10 a unit more for an input of 128 KiB than for the same input of 64 KiB.
- xz files, checked by CRC-64, by SHA-256 or not at all: of text, of a program (also behind the x86 filter), of literals, of short repeats, of repeats and matches of two bytes at near, modelled or far distances, of every kind of symbol, of the longest repeats (also behind three delta filters), of far matches behind the x86, ARM or delta filter, and of LZMA2 chunks of a few packed bytes.
- Disk images whose xz blocks are read through, or decoded and thrown away: of text, noise, literals, repeats, near and far matches and stored bytes, a block of more than 1 MiB included.
- EGG archives of LZMA: of text, a program, noise and one letter, of text and one letter in a solid archive whose block fails its check, and of blocks of one byte.
- Flash files compressed with LZMA, and Windows programs packed by UPX or MEW with LZMA: of text or a program, noise and two letters; for MEW also of short repeats, near matches, the longest repeats, calls to translate and blocks of one byte.
- 7z archives of LZMA or LZMA2: of text, a program, noise, one letter or two; with the x86 filter or split into the four streams of BCJ2: of a program, of nothing but calls or call opcodes, of calls that outgrow the declared length, of a branch stream that breaks off, and of one letter whose branch stream breaks off at its end.
- 7z archives of PPMd: of text, a program, noise at the usual or highest order and in little or the least memory, one, five or sixty letters, a context at every order, and folders of one byte.
- Cabinets of MSZIP: of text, a program, small files and noise, of literals, repeats and matches of the shortest, longest or fixed codes, of empty fixed, stored or dynamic blocks, and of stored blocks of one byte.

## Taking Up The Objects A File Holds Never Costs More Than Twice What It Is Charged

- With the official databases, the instructions spent scanning a file of many small objects, beyond a small clean file, are at most twice the work units it is charged to `limits.scan-work` beyond that file, at the instructions a unit stands for.
- This holds for members of ZIP, tar, cpio, 7z, CAB and RAR archives, attachments and text parts of a mail message, streams of a PDF, streams of an OLE2 document, packages of an RTF document and files carried in the addresses of a web page.
- It holds for objects of plain text, wide text, random bytes, web pages, mail messages, scripts, compressed files, archives, PDFs, RTF documents, pictures, Windows programs and Linux programs, and for members with the longest names.
- It holds for a file repeating the mark of an archive, an installer, a PDF or a Windows program, whether or not a whole one follows it.

## Reading A PDF Of Many Small Objects Never Costs More Than It Is Charged

- The instructions spent scanning such a PDF, beyond a small clean file, are at most the work units it is charged to `limits.scan-work` beyond that file, at the instructions a unit stands for.
- This holds for PDFs of many objects with no dictionary, with a one-name dictionary, with a dictionary of 40 names, with a one-byte stream, and with a one-byte stream after a dictionary of 40 names.

## Finding A PDF's Scripts And References Takes Work In Proportion To The Document

- Twice as many script names, script strings or references in one object of a PDF are charged at most twice the work units to `limits.scan-work`, but for the rounding of a charge and for the text of the scripts that is written out to be scanned, which is charged by its length.
- Script text that `limits.file-size` or `limits.scan-size` would refuse is not written out beyond about the length of its object.
- The instructions spent scanning such a PDF, beyond a small clean file, are at most the work units it is charged beyond that file, at the instructions a unit stands for.
- This holds for names with a script and without one, for strings that end and strings that do not, and for names and references within a comment.

## Testing An Archive's Entries Against Container Signatures Never Costs More Than Twice What It Is Charged

- Twice as many entries add at most twice the instructions that the work units they add to `limits.scan-work` stand for.
- Reading 2,000 container signatures, once a scan, costs at most twice the instructions it is charged.
- This holds for the entries of ZIP, TAR, cpio, CAB, 7z, RAR 4 and RAR 5 archives, and of ZIPs found inside another file.
- This holds for entries with names of 4,000 bytes, for names that keep little and names that keep most of a signature's regular expression in play, for names that match a container signature and names that nearly do, and for 2,000 container signatures of an operator's own.

## Matching Counts Every Signature Candidate It Checks Against The Scan Work Limit

- Each place a signature's pattern may start that matching finds, and each byte it compares or searches while checking that place, counts against the scan work limit, however many signatures share the bytes there.
- A file of 1 MiB whose every byte starts a candidate for each of 400 signatures stops at the default scan work limit and names `scan-work`.
- With a scan work limit of 1 second, scanning a file of 16 KiB of the same kind runs between 24 and 42 instructions for each unit of that limit's work more than scanning a small clean file.

## Searching For A Signature's Regular Expression Never Costs More Than Twice What It Is Charged

- A file twice as long, or twice as many signatures with a regular expression, adds at most twice the instructions that the work units it adds to `limits.scan-work` stand for.
- This holds where the expression's trigger is met, for expressions with text every match holds and without any, for that text absent from the file, throughout it, and beside matches, for expressions reported at every match, and for expressions whose repeats are too large to be compiled ahead of the scan.
- This holds for expressions with look-around and with backreferences too, and for expressions with too many ways to match for an automaton to serve.

## An Ordinary Windows Program Of 15 MB Is Scanned To Its End Within A Fifth Of The Default Scan Work Limit

- A Windows program of 15 MB whose sections hold machine code, small integers and zero padding as ordinary programs do is scanned to its end under the default scan work limit, names no limit reached, and takes at most a fifth of that limit's work.
- Each file of the standard benchmark corpus's web page and Windows program slices is scanned to its end under the default scan work limit and takes at most a fifth of that limit's work.

## A Scan That Leaves Content Unscanned Is Never Reported As Nothing Found

- A scan that reaches the scan work limit, or another limit that leaves content unscanned such as `limits.depth`, with nothing detected reports the verdict that the file was not wholly scanned, names each limit reached, and ends limit-reached.
- A scan that fails with nothing detected reports the verdict that the file was not wholly scanned, and ends incomplete; when its failure is retryable, such as a spill short of room for its key, `debar scan` gives the file a retryable error record with no verdict instead (`scan-results`).
- Nothing found is reported only when the whole file was scanned, or when the file is five bytes or less and so is never scanned.
- The reference's report (`debar comparison-report`) gives such a scan the reference scanner's verdict, nothing found.
