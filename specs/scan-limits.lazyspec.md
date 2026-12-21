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
- Those signatures add nothing to the work the scan time limit counts.

## A File Is Scanned To Its End However Many Regular Expressions It Triggers

- With the default limits, a file of 100 MiB holding at its last bytes a match for each of 200 logical signatures' regular expressions, each searched over the whole file, reports all 200 asked for every detection, and the scan completes.
- The scan takes less than a tenth of the default scan time limit's work.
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
- A VBA project left out because it would not fit the memory Debar holds for produced bytes names `held-bytes`.
- None of these raises a limit alert.
- A compressed OLE2 stream inflated past the file-size limit or what remains of the scan-size limit is cut; it names `scan-size` when the first 8,192-byte chunk it drops ends past what remains of the scan-size limit, and `file-size` otherwise.
- With limit alerts asked for, that cut is reported as its limit's alert.
- A file larger than the regular-expression limit, in which a regular-expression signature's trigger holds, names `regular-expression-object-size`, and raises no limit alert.
- A mail message read only up to its 262,144 blank-led lines in a row, 262,144 header bytes, 1,024 content headers, 255 content-type arguments or 1,024 kept MIME parts names `email-line-folds`, `email-header-bytes`, `email-headers`, `email-mime-arguments` or `email-mime-parts`, and without limit alerts asked for raises no alert.

## A Scan's Time Limit Gives The Same Verdict At Any Machine Speed

- The scan time limit is counted in the work a scan does, never on a clock.
- The same file, databases and settings give the same report on every run, however fast or busy the machine.

## A Scan That Would Exceed Its Time Limit Stops, Keeps What It Found, And Alerts Only When Asked

- The whole scan stops where its time limit is reached; nothing after that point is scanned, except two pieces of work that decide something already started: hashing a Windows program's sections, once started within the limit, runs to its end within `limits.section-hash-bytes-per-object-byte`; and the trust check of a detection found before the limit always completes, reading the object once through each level that produces it and taking the digests that check needs.
- Detections found before it stopped are reported with the scan's verdict, and `scan-time` is named among the limits reached.
- With limit alerts asked for, it is reported as a potentially unwanted detection named for the scan time limit; without, it raises no alert.
- A scan time limit of 0 switches it off.

## Every Stage That Works On Scanned Content Counts Against The Scan Time Limit

- Reading scanned content, producing decoded content, digesting it and matching it each count against the scan time limit as they are done, every time they are done.
- Content a decoder produces counts one unit for each 256 bytes, and content a digest takes in one unit for each 256 bytes.
- A PDF stream's filter counts one unit for each 256 bytes it reads, even when it produces nothing.
- Each read of scanned content, and each block, member or chunk a decoder sets up, counts at least a fixed share of the limit however few bytes it moves, so a file of many tiny steps reaches the limit.
- A gzip file whose decoding alone needs more than the scan time limit stops where the limit is reached and names `scan-time` among the limits reached; with the limit switched off, its decoded content is scanned to its end.

## No Format's Content Costs More Than Twice What It Is Charged

- The instructions spent scanning a file, beyond a small clean file, are at most twice the work units it is charged to `limits.scan-time` beyond that file, at the 35 instructions a unit stands for.
- This holds for the inputs listed here, each built to repeat a fixed-cost event as often as its bytes allow, and for ordinary content beside them.
- Every source file that charges a fixed-cost event kind has such an input for that kind, or charges a picture's, held to the same bound by "Decoding A Picture Never Costs More Than Twice What It Is Charged".
- Flash files compressed with zlib: of 15-bit literal codes, of 1-bit literal codes, of text at best compression, of one stored stream, of one-byte stored blocks, of empty fixed blocks, of fixed blocks of one literal, and of empty dynamic blocks whose headers use the longest code-length codes, the shortest, or runs.
- ZIPs: of many empty Deflate members, many empty stored members or many one-byte stored members, of a Deflate member of empty dynamic blocks, and of Deflate64 members of empty fixed or empty dynamic blocks.
- ZIPs of a Deflate or Deflate64 member of 1-bit literal codes or of the longest matches, decoded past what remains of the scan size and discarded.
- gzip files of many empty members, or of a member of empty dynamic blocks.
- PDFs of a FlateDecode stream of empty dynamic blocks, of many objects with no dictionary, and of many objects with a one-byte stream after a dictionary of 40 names.
- Cabinets of MSZIP empty fixed or empty dynamic blocks, and of one-byte LZX verbatim or uncompressed blocks.
- RAR archives of RAR 1.5 literals, and of empty blocks each with its tables in RAR 2.0 (also as four-channel audio), RAR 3.x and RAR5.
- A bzip2 file of one-byte blocks.
- xz files of empty blocks, or of one-byte LZMA2 chunks each resetting its model; and of LZMA2 literals of random bytes, one-byte repeats, literals each after a one-byte repeat, two-byte matches at far distances, or the longest repeats.
- 7z archives of one-byte LZMA2, LZMA (of the most literal coders) or PPMd folders; of a PPMd folder of random bytes, of random bytes in the least model memory, or of one repeated byte; of a BCJ2 folder of call opcodes; of a header, plain or encoded, of many empty files, or of one file with a long name; and of one folder of many one-byte files.
- 7z archives whose first member, of LZMA2 one-byte repeats, random literals or longest repeats, of PPMd random bytes or one repeated byte, of BCJ2 call opcodes, or of x86-filtered call opcodes, is decoded past what remains of the scan size and discarded.
- A Flash file compressed with LZMA of one-byte repeats.
- It is not shown for PPMd-coded RAR 3.x content, PPMd orders other than 6, OLE2 streams, packed Windows programs or the yC emulator.

## Reading A PDF Of Many Small Objects Never Costs More Than It Is Charged

- The instructions spent scanning such a PDF, beyond a small clean file, are at most the work units it is charged to `limits.scan-time` beyond that file, at the instructions a unit stands for.
- This holds for PDFs of many objects with no dictionary, with a one-name dictionary, with a dictionary of 40 names, with a one-byte stream, and with a one-byte stream after a dictionary of 40 names.

## Matching Counts Every Signature Candidate It Checks Against The Scan Time Limit

- Each place a signature's pattern may start that matching finds, and each byte it compares or searches while checking that place, counts against the scan time limit, however many signatures share the bytes there.
- A file of 256 KiB whose every byte starts a candidate for each of 400 signatures stops at the default scan time limit and names `scan-time`.
- With a scan time limit of 1 second, scanning a file of 16 KiB of the same kind runs between 24 and 42 instructions for each unit of that limit's work more than scanning a small clean file.

## An Ordinary Windows Program Of 15 MB Is Scanned To Its End Within A Fifth Of The Default Scan Time Limit

- A Windows program of 15 MB whose sections hold machine code, small integers and zero padding as ordinary programs do is scanned to its end under the default scan time limit, names no limit reached, and takes at most a fifth of that limit's work.
- Each file of the standard benchmark corpus's web page and Windows program slices is scanned to its end under the default scan time limit and takes at most a fifth of that limit's work.

## A Scan That Leaves Content Unscanned Is Never Reported As Nothing Found

- A scan that reaches the scan time limit, or another limit that leaves content unscanned such as `limits.depth`, with nothing detected reports the verdict that the file was not wholly scanned, names each limit reached, and ends limit-reached.
- A scan that fails with nothing detected reports the verdict that the file was not wholly scanned, and ends incomplete; when its failure is retryable, such as a spill short of room for its key, `debar scan` gives the file a retryable error record with no verdict instead (`scan-results`).
- Nothing found is reported only when the whole file was scanned, or when the file is five bytes or less and so is never scanned.
- The reference's report (`debar comparison-report`) gives such a scan the reference scanner's verdict, nothing found.
