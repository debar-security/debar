> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Setting bounds

What each setting that bounds a scan's work holds it to, at any value it is given.

## limits.normalised-page-size Bounds The Web Pages That Are Normalised

- A page larger than it is not matched through its page without comments or its page without tags.
- A page of exactly it is matched through its page without comments, and through its page without tags when `limits.page-without-tags-size` also allows it.
- `unbounded`, its default, normalises a page of any size.
- A page it leaves unnormalised names the limit `normalised-page-size`, so the scan is not wholly scanned.

## limits.page-without-tags-size Bounds The Web Pages Matched Through Their Page Without Tags

- A page larger than it is not matched through its page without tags, and is matched through its page without comments when `limits.normalised-page-size` allows it.
- A page of exactly it is matched through both when `limits.normalised-page-size` allows it, and through neither when it does not.
- `unbounded` is its default.
- A page it leaves unmatched through its page without tags names the limit `page-without-tags-size`, so the scan is not wholly scanned.

## limits.normalised-text-size Bounds The Text Matched Through Its Normalised Text

- Text larger than it is matched only through its own bytes; text of exactly it is also matched through its normalised text.
- `unbounded` is its default.
- Text it leaves unmatched through its normalised text names the limit `normalised-text-size`, so the scan is not wholly scanned.

## The Size Settings Of Web Pages And Text Do Not Bound Content Only Debar Finds

- A page or text only Debar finds is matched through every normalised form it has at any value of `limits.normalised-page-size`, `limits.page-without-tags-size` and `limits.normalised-text-size`, and names none of them; `limits.extra-content-work` and `memory.extra-content` bound that work.

## limits.excess-container-records Bounds The Records Read From One Scan's Containers Beyond One For Each Of Their Bytes

- A scan may take this many, plus one for each byte of each object a format module reads; one handed more ends incomplete, naming the bound.

## limits.reads-per-scanned-byte Bounds The Bytes One Scan Reads From The File

- A scan reads at most this many times `limits.scan-size` from the file; one that would read more ends incomplete.
- A PDF's stream content read again reads the scanned file outside `limits.reads-per-scanned-byte`, each byte charged to `limits.scan-work`; each decoding of a stream builds its source at most once more for each of its filters.

## limits.section-hash-bytes-per-object-byte Bounds The Bytes Hashed For One Windows Program's Sections

- Sections are hashed while the bytes hashed stay within this many times the program's size, whatever the scan work limit, switched off included; past it the rest are not hashed, `section-hash-bytes-per-object-byte` is named among the limits reached and the scan is not complete.
- It takes no `unbounded`.
- Hashing that starts within the scan work limit runs on past it, hashing every section within this bound however far apart the sections lie; they keep their detections, and `scan-work` is named among the limits reached.
- Past the scan work limit, hashing a program that is the scanned file spends at most the work of reading the program once and taking three digests of this many times its size.
- A section over 1 GiB is not hashed, and `largest-hashed-section` is named among the limits reached.
- Hashing reads the program in one forward pass, however its sections overlap.
- Hashing a program that is the scanned file reads it outside `limits.reads-per-scanned-byte`.
- A program in a compressed member is hashed from the bytes its decoding kept, and is never decoded again for hashing.

## limits.icon-group-entries Bounds The Icon Group Entries Whose Icons Are Compared

- The icons of a Windows program's first icon group name that holds a group are compared from at most this many of its entries; an icon named only by a later entry is not compared, and `icon-group-entries` is named among the limits reached with no limit alert.
- An entry naming no icon still counts.
- Measuring an entry's icons, in every language, is charged to `limits.scan-work` before it is done; a scan that reaches the limit while measuring names `scan-work` among the limits reached and spends at most one colour's measuring past it.
- A logical signature whose named icon groups hold no icon signature has no icons measured for it and spends nothing of `limits.scan-work` on icons.
- A logical signature that triggers a signature program has its icons measured and compared as a detection's are, and its program counts as triggered only when they are alike; when records of content not scanned are not kept, it has no icons measured for it and spends nothing of `limits.scan-work` on them.
- A logical signature whose icons cannot be compared within `limits.scan-work` is not detected, and the other detections of the same pass are still reported.
- A rescan a logical signature asks for that a limit refuses names that limit, and the other detections of the same pass are still reported.
- A likeness of icons found before `limits.scan-work` is reached still counts after it; only measuring or comparing anew is refused.
- It takes no `unbounded` and no 0.

## limits.executable-imports Bounds The Functions Read From A Windows Program's Import Table

- The import table of a program that names more functions than this, over all its libraries, is not hashed, and `executable-imports` is named among the limits reached with no limit alert, so with nothing detected the program is not wholly scanned.
- A program that names exactly this many is hashed.
- A function counts though its name, too near the end of the file, is left out of the text that is hashed.
- The rest of the program is scanned as it is without the bound.
- Reading and hashing the table is charged to `limits.scan-work`; a scan that reaches that limit while reading names `scan-work`.
- It takes no `unbounded` and no 0.

## memory.produced-bytes Leaves Detections Unchanged In A Decompressed Gzip Or ZIP Member

- A gzip member and a deflated ZIP member scanned at `0B` give the same detections and verdict as at the default.
- At `0B` each is decoded once, so the scan reads no more of the file than at the default.

## memory.produced-bytes Leaves An Xz File, A 7z Member And A CAB File Decoded Once

- An xz file, a 7z member and an MSZIP CAB file, each decoding to more than 1 MiB, give the same detections and verdict at `0B` as at the default while the spill holds their content; a spill that fails gives the error record of `scan-results`.
- At `0B` each is decoded once: the scan reads no more of the file than at the default, and spends no more of its scan work limit than at the default but for the pages it opens from the spill.
- Content inside it that is produced again, such as a web page's views that do not fit, is charged to `limits.scan-work` each time it is produced, so it can spend more at `0B`.

## Each Page Opened From The Spill Counts Its Measured Cost Against The Scan Work Limit

- Each page of produced content opened from the spill, to read it or to write into it, counts 136 units against the scan work limit, on top of the read's own share; a page the store already has open counts nothing more.
- A scan that spills nothing is charged as if there were no spill.
- 136 units take at least as long as opening a page from the spill took on the x86_64 and arm64 machines measured, so a scan made wholly of reads from the spill there reaches its scan work limit within twice the limit in wall-clock time.

## memory.read-ahead Keeps Open Every Spilled Page The Touch Model Holds

- `memory.read-ahead` is the most bytes of pages opened from the spill that a scan keeps open, the least recently used given up first.
- Its default is the touch model's 1,024 pages of 4 KiB, 4 MiB; a smaller value, a value above 1 GiB, or `unbounded`, is refused, naming the size it takes.
- A gzip file holding a ZIP whose stored member is 3 MiB, its decompressed content spilled at `memory.produced-bytes` `0B`, opens each spilled page from the spill once, though the scan reads it as the ZIP and again as the member.
- At a larger value that scan gives the same detections and is charged the same work.
- A member of 6 MiB read the same way opens each spilled page three times at 4 MiB, as the search of the ZIP for its end records reads it too, the pages read least recently given up first, and once at 8 MiB.

## memory.produced-bytes At 0B Lets A Scan's Observer Start Or Wait For Another Scan That Spills

- A scan never waits for another scan to spill or to end.
- An observer of a scan whose content is spilled at `0B` may start a scan on its own thread, or wait for a scan on another thread that spills, and each of those scans completes with the detections it gives on its own when a spill key is free for it and its spill can be made and written; when it runs short instead, its fault is a shortage the caller may retry, naming what ran short: spill keys (below), file descriptors, locked memory or the disk; any other spill fault, such as a `spill.directory` that does not exist, fails it as `scan-results` states.
- A process's spill holds keys for a set number of scans at once, `threads.scans` for `debar scan`; a scan that spills while every key is taken fails at once, its fault a shortage of spill keys that the caller may retry.

## spill.space Refuses Produced Content Past Its Steps At The Same Point On Every Run

- `spill.space` holds whole steps of 16,842,752 bytes, each keeping 16 MiB of produced content past `memory.produced-bytes`.
- Produced content that would take a scan's kept bytes past `memory.produced-bytes` and those steps together is not kept: its object is not scanned, `spill-space` is named among the limits reached and the scan is not complete.
- The same file and settings refuse the same content on every run.
- Content within those steps is scanned as with `spill.space` unbounded.
- At the default, `auto`, a scan sees what it sees with `spill.space` unbounded.

## A Scan Never Keeps More Produced Bytes Than Its Limits Bound

- The produced bytes one scan keeps at once, held and spilled together, never pass its kept bound: `limits.scan-size`, plus `limits.file-size` for each of ⌊`limits.depth` ÷ 2⌋ + 1 levels, plus 1 MiB for each of `limits.depth` + 1 levels.
- The bound is unbounded when `limits.scan-size` or `limits.file-size` is.
- Over generated gzip, bzip2, xz, ZIP, 7z, CAB (MSZIP and LZX), mail and OLE2 files nested deeper than `limits.depth` allows, holding text and other data past `limits.file-size` and `limits.scan-size`, with gzip files declaring one byte, bzip2 files and OLE2 compressed streams that decode to megabytes among them, at the default limits and lowered ones, with produced bytes held or spilled, no scan keeps more and none fails with `store-bound-exceeded`.

## limits.rtf-object-data-depth Bounds The Groups Open Inside RTF Object Data

- An RTF document whose object data holds more groups open at once than this is read no further after the group past it; the embedded objects ended before it and those still open are scanned, and `rtf-object-data-depth` is named among the limits reached with no limit alert.
- It is a count from 1, 65,536 by default; `unbounded` and 0 are refused.

## limits.regular-expression-steps Bounds The Steps A Backtracking Regular Expression Takes From One Position

- A regular expression matched by backtracking that takes more steps than it from one start position finds no further match in that object; the matches it found before are kept, `regular-expression-steps` is named among the limits reached and the scan is not complete.
- A search that runs many instructions and takes few steps, such as one trying lookbehinds, stops too: from one start position it runs at most one more than the steps allowed, times one more than its program's instructions, and `regular-expression-steps` is named.
- A repeated byte that what follows it can never begin with takes no step for the shorter lengths of its run: at the default, a match behind 200,000 of them is found, no limit is named and the scan is complete.
- A search that with those steps, and the choices such repeats spare, is past this bound or `limits.regular-expression-choices` goes on for at most 32 units of scan work for each byte of the object and 16,384 more, then ends as one that reaches the bound does.
- A search that reaches this bound, `limits.regular-expression-choices` or `limits.regular-expression-stack` where a byte every match needs no longer comes ends with no match: no limit is named and the scan is complete.
- Allowed more steps, the same object is detected, no limit is named and the scan is complete when the steps allowed are enough for the search and no other limit stops it; allowed more that are still too few, the bound is named as before.
- `unbounded`, the search ends with a match, with no match, with `regular-expression-choices` or `regular-expression-stack` named, or at the scan work limit with `scan-work` named.
- It takes a whole number of at least 1, or `unbounded`.

## limits.regular-expression-choices Bounds The Choices A Backtracking Regular Expression Holds Open

- A regular expression matched by backtracking that holds more choices open than it finds no further match in that object; the matches it found before are kept, `regular-expression-choices` is named among the limits reached and the scan is not complete, unless a byte every match needs no longer comes.
- Allowed more choices, the same object is detected, no limit is named and the scan is complete when the choices allowed are enough for the search and no other limit stops it; allowed more that are still too few, the bound is named as before.
- It takes a whole number of at least 1, or `unbounded`.

## limits.regular-expression-stack Bounds The Entries A Backtracking Regular Expression Holds To Return To

- A regular expression matched by backtracking that holds more entries than it, its open choices and the captures to restore together, finds no further match in that object; the matches it found before are kept, `regular-expression-stack` is named among the limits reached and the scan is not complete, unless a byte every match needs no longer comes.
- At the default the same object is detected, no limit is named and the scan is complete.
- It takes a whole number of at least 1; `0` and `unbounded` are refused.

## memory.whole-object-bytes Leaves Detections Unchanged And Counts Reading Or Producing An Object Again Against The Scan Work Limit

- Regular expressions, those matched by backtracking among them, byte comparisons and regular expressions placed from the object's end give the same detections at `0B`, at `256KiB` and at the default, in scans that reach no limit.
- At a value below an object's size, an object larger than one 128 KiB page read whose bytes are not already in memory is not held whole while it is matched; where the default holds that object whole, the scan reads more of the file again than at the default.
- An object whose bytes are already in memory, such as a file a scan is handed in memory, is matched where it is at any value.
- A signature candidate waiting for bytes far ahead, such as a subsignature placed anywhere in a section, is detected at `0B`, at `256KiB` and at the default; while the span it waits across is no larger than the value, its bytes are held, and past it they are read again when it is verified.
- An object kept in the scan's byte store, such as a decompressed gzip or xz file, a ZIP member or a decoded PDF stream, is paged like a file at a value below its size: it gives the same detections, and its reads again are charged.
- Reading part of an object again within one search, as a backreference to bytes far before it does, and producing an object's bytes again, such as decoding them, count against `limits.scan-work`, so a smaller setting can reach the scan work limit sooner.
- A scan that reaches the scan work limit names `scan-work` among the limits reached; at no setting does it end with fewer detections without naming it.
- A plain file, or an object held once produced, whose searches read no part of it twice reaches the scan work limit with the same detections and limits named at `0B` as at the default.

## memory.second-pass-programs Bounds The Programs The Second Pass Holds And Leaves Detections Unchanged

- The second pass over an object holds at most this many of the programs the first pass armed.
- A logical signature whose subsignature is matched in the second pass is detected at `0`, `1`, the default and `unbounded`.

## memory.results Bounds What One Scan Lists And Never Turns A Detection Into Clean

- One scan holds at most this much memory for the detections it lists, the limits and the content not scanned it names, and what its signatures still ask for while an object's nested content is scanned; past it a further one is not listed, and `results` is named among the limits reached, in a `not-listed` finding.
- A detection counts for the verdict at every value, `0B` included: a file whose detections find no room is `detected`.
- What fits is listed the same, in the same order, as at `unbounded`.
- Detections of a name already listed take at most half of it, so detections of other names still find room.
- An icon comparison or a signature program a logical signature asks for past it is not run, and the result names `what-signatures-asked-for` as not scanned and `results` among the limits reached: a file only that comparison or program would detect is then `incomplete`, never `clean`.
- Without `matching.every-match`, a scan that lists another detection than the one it found no room for names `results` too.

## memory.type-finds Bounds The Type Finds Held At Offsets And Keeps Every Detection

- One object's matching holds at most this many finds of types acted on at an offset beyond those recorded within the count of found objects acted on; past it, further finds are not held, `type-finds` is named among the limits reached and the scan is not complete.
- A detection found in that object, before or after the bound is reached, is still reported.
- A file listed as a false positive that reaches the bound is trusted, like one that reaches any other limit leaving content unread.
- Finds recorded within that count never count against it while `limits.objects` is bounded, which then bounds how many of them are held; with `limits.objects` unbounded, at most this many of them are held, counted apart from those past the count, and the first beyond it names `type-finds`.
- At every bound, `0` included, the last find of each kind is held, even past the count.
- The objects open at once, each found in the one before, keep together at most this many finds past the count, beside the first of each kind, while what they hold is scanned; past it `type-finds` is named among the limits reached.
- The type an object is recognised as is the same whatever this bound holds.
- Allowed more, the same file names no limit and the scan is complete.
- It takes a whole number, or `unbounded`.

## memory.waiting-candidates Bounds The Candidates Kept Waiting For Bytes Far Ahead

- When more candidates than it wait for bytes far ahead, counting the later candidates of the same signatures held behind them, every one of them is given up and not detected through; `waiting-candidates` is named among the limits reached and the scan is not complete.
- A logical signature whose subsignature lost a candidate given up is not evaluated, so one that holds when that subsignature is absent is not detected; a logical signature that lost nothing is.
- At the default, an object whose signatures place more candidates than it waiting at once names it.
- A signature whose anchor is followed by a gap of 10,000 bytes waits for bytes far ahead too: at `0` it is given up and the bound named, while a short anchored signature at `0` is detected and the scan complete.
- The bound stays named when the object then takes a second pass.
- Allowed more, the same signature is detected, no limit is named and the scan is complete.
- It takes a whole number, or `unbounded`.

## memory.matching-state Is Never Passed By An Image Understating What Its Kinds Need

- Each object kind an image describes declares the matching state its signatures need, and that declaration is what `memory.matching-state` is checked against.
- An image whose kinds declare less, in any one count, than their signatures hold needs less matching state by that declaration than by the truth.
- Scanning an object of such a kind fails as a malformed image before any of its signatures is matched: nothing is detected and the scan is not complete.
- The same image as compiled scans that object complete and detects its signatures.
- A pattern group that declares, with its kinds, fewer programs at one position, fewer parts armed by their predecessor, or fewer of those at one position than it holds fails as a malformed image once a scanned position passes what it declares: nothing is detected.

## memory.produced-bytes Leaves Detections Unchanged In A PDF's Object Streams

- Scripts in a PDF object stream give the same detections and verdict at any value of `memory.produced-bytes`, holding the whole stream, only each object, or nothing, and name no limit, unless the scan work limit is reached.
- An object stream is decoded once and kept in the scan's byte store, its bytes past `memory.produced-bytes` sealed in the spill, however many objects and indirect lengths it holds, and none of its objects is left out.
- At any value the scan reads no more of the file than holding the whole stream, and spends no more of its scan work limit but for the pages it opens from the spill.
- Finding and reading its objects is charged to `limits.scan-work`; a scan that reaches the limit doing so names it.

## memory.decoder Bounds The History An Xz Block With More Than One Filter Is Decoded With

- A block with more than one filter before LZMA2 keeps the history its content needs, up to the smaller of its declared dictionary and this setting, so a dictionary declared larger than this over less content than this decodes whole.
- Content that refers back further than this is decoded only up to that reference; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- Inside content whose decoding already holds part of this setting, such as an MSZIP CAB folder's history, the block is decoded within what remains.
- It is independent of `memory.produced-bytes`.
- It takes no `unbounded`, and a value over 1 GiB is refused.

## memory.decoder Bounds The 7z Header Read And The Memory A PPMd Or BCJ2 Folder Is Decoded With

- A BCJ2 folder whose main stream refers back further than this is decoded only up to that reference; files that end beyond it are not scanned, `decoder` is named among the limits reached, and the scan is not wholly scanned.
- An archive whose header, stored or decoded, is larger than this has no entry tested or scanned; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- A PPMd folder declaring 1 GiB or less whose model needs more memory than this, and no more than 1 GiB, has none of its files scanned; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- A BCJ2 folder declaring 1 GiB or less whose PPMd models each need no more than 1 GiB, and together need more memory than this, has none of its files scanned; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- A BCJ2 folder whose conversion writes over more of its own main stream than this is decoded only up to that point; `decoder` is named among the limits reached, and the scan is not wholly scanned.
- Inside content whose decoding already holds part of this setting, such as an MSZIP CAB folder's history, a PPMd or BCJ2 folder is decoded within what remains.
- A BCJ2 folder whose conversion fails and whose main stream then refers back further than this is decoded only up to that reference, and its first file is not scanned; `damaged-structure` and `decoder` are both named among the limits reached.

## memory.decoder Bounds The Input A Retried PDF Filter Holds To Read Again

- A PDF stream filter whose first attempt fails holds the input that attempt read, to read it again from its second line, within what remains of this beside the decoder memory already held.
- Input that does not fit is let go and the filters before it are decoded again from the stream's start, that work charged to `limits.scan-work`; nothing is left out and no limit is named.
- At any value of this, a retried filter costs the same work at every value of `memory.produced-bytes`.

## limits.decoded-solid-archive-size Bounds The Decoded Solid Blocks A Scan Keeps Together

- A 7z folder is decoded to its end, and kept in the content the scan keeps to the end of the last of its files that can be scanned.
- A folder whose declared bytes to the end of that file, with those of the folders the scan keeps at that moment at every depth, would be more than this is not decoded; its files are not scanned, `decoded-solid-archive-size` is named among the limits reached, and the scan is not wholly scanned.
- Its default is 2 GiB, whatever `limits.scan-size` is; it takes `unbounded`.

## memory.picture-or-script Bounds The Memory Held To Normalise A Web Page's Script

- A script that needs more memory than `memory.picture-or-script` to be normalised, what decoding or unpacking it takes included, is left out of the page's scripts; the page's other views and its other scripts are still matched.
- Scripts of one page held at the same time share it.
- `script` is then named among the limits reached and the scan is not wholly scanned.
- One scan never holds memory for a picture and for a script at once, nor for either while an object is matched, so its peak counts the larger of what matching one object holds with the whole of `memory.decoder`, and `memory.picture-or-script` with at most 64 MiB of `memory.decoder`.
- What the decoders around a script or a picture hold past 64 MiB is taken from what it may hold: inside a 7z archive whose PPMd model takes 256 MiB, about 192 MiB less than `memory.picture-or-script`, and one that needs more is left out and named as without the archive. Neither ever gets less than what matching one object may hold, or `memory.picture-or-script` where that is less.
- Its default is 576 MiB.

## memory.container-reading Bounds The Memory Held To Read Content Decoded Again Instead Of Kept

- Content decoded again each time it is read instead of being kept, such as an OLE2 stream, holds the most its reading can keep, the decoder state feeding it and what one pull of that decoder hands over at once included, within `memory.container-reading`, together with every such content it lies in, from when it is made until it is let go, or until its scan ends when it is handed to the scan.
- Content whose reading does not fit is not scanned, `container-reading` is named among the limits reached and the scan is not wholly scanned; the object holding it is still scanned.
- `memory.produced-bytes` does not change what fits, 0B among its values.

## memory.container-reading Holds What A Container Keeps To Find Its Parts

- An OLE2 document's walk, a bit for each directory entry it can reach, is held within `memory.container-reading`.
- An OLE2 document whose walk does not fit scans only the streams its walk reached before it stopped, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- A ZIP archive's list of members, and its list of the members its directory names that were not read, are held within `memory.container-reading` until its members are extracted.
- A ZIP archive whose list does not fit lists the members that fit, and its later members are not scanned; `container-reading` is named among the limits reached and the scan is not wholly scanned.
- A mail message's plan of its parts is held within `memory.container-reading` until its parts are scanned.
- A multipart mail message whose plan does not fit scans the parts that fit, and `container-reading` is named among the limits reached; the parts that do not fit are scanned as extra content.
- The pages of a PDF kept to be read again, as many of 16 KiB as a quarter of the room left holds, from 1 to 16, its table of the objects it finds, and its list of object streams, are held within `memory.container-reading` for as long as the document is scanned.
- A PDF for which not even one such page fits is not looked into for its objects; `container-reading` is named among the limits reached and the scan is not wholly scanned.
- A PDF whose table or list does not fit scans the objects found before it stopped fitting, and its later objects are not scanned; `container-reading` is named among the limits reached and the scan is not wholly scanned.
- The inflater a PDF keeps for its next stream is held within `memory.container-reading` where a quarter of the room left holds it; where it does not, each stream is read with one of its own, and nothing is left out or named.
- The block a BinHex file's forks are decoded in is held within `memory.container-reading`; where it does not fit, the forks are read again without it, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- An RTF document's record of each group opened inside object data, and of each piece an object's bytes are kept in, is held within `memory.container-reading` while an inner object is scanned.
- An RTF document whose records do not fit scans the objects read before they stopped fitting, and `container-reading` is named among the limits reached.
- A web page's list of the files its data URIs hold, a part of the page at a time, and the arguments of a script's tag are held within `memory.container-reading`.
- A web page whose list does not fit scans the files that fit, one whose script's tag does not fit is matched with the arguments that fit, and either way `container-reading` is named among the limits reached and the page's own bytes are still matched.
- A CAB archive's catalogue of its folders and files is held within `memory.container-reading` for as long as its files are scanned.
- A CAB archive whose catalogue does not fit scans the files that fit, and its later files are not scanned; `container-reading` is named among the limits reached and the scan is not wholly scanned.
- What the reader of an XML document keeps, the text ahead, the names of the elements open and of a tag's attributes and the list of the contents in them, is held within `memory.container-reading`; the contents past where it does not fit are not scanned, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- What the reader of a XAR archive's table keeps is held within `memory.container-reading`; where it does not fit the members are not listed, the archive's bytes are scanned as they lie, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- The nodes read of an HFS+ volume are held within `memory.container-reading`; where one does not fit, the volume's files are read within `memory.extra-content` alone, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- What decodes a file an HFS+ volume holds packed, 1 MiB for LZFSE, is held within `memory.container-reading`; a file whose decoder does not fit is not scanned, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- What decodes the files a Nullsoft installer packs together, the block a bzip2 stream is in included, is held within `memory.container-reading` while they are scanned; the files behind where it does not fit are not scanned, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- The list of the files of an ISO 9660 or UDF image is held within `memory.container-reading`; where it does not fit, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- The directory a UDF image is read in, the block that tells of its free space, its partition maps and its sparing tables are held within `memory.container-reading`; what they lead to is not scanned where they do not fit, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- The members an archive inside another file lists and no search of that file opened are held within `memory.container-reading` until they are scanned; those that do not fit are not scanned, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- Where the strings of a Windows program's version information start is held within `memory.container-reading` while the program is matched; the strings past those that fit match no signature placed at them, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- What is remembered of the resources a Windows program lists, so that each is examined once while its icons or its installer's data are looked for, and the icons measured until they are compared, are held within `memory.container-reading`; where they do not fit, the icons measured by then are compared, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- The text of a mail message whose links are checked, and the list of them, are held within `memory.container-reading` while they are; where they do not fit the links past those that fit are not checked and the text is still matched, `container-reading` is named among the limits reached and the scan is not wholly scanned.
- What a CAB, 7z, RAR or help file's decoder holds between the parts it hands on, beside the history and the tables `memory.decoder` counts, is held within `memory.container-reading` until the decoder is let go.
- A folder or file whose decoder does not fit is not decoded, and the archive's other files are still scanned; `container-reading` is named among the limits reached and the scan is not wholly scanned.
- 7z archives compressed with LZMA2 behind an x86 filter, each holding the next and nested 16 deep, as deep as the default `limits.depth` scans, are all decoded at the default `memory.container-reading`, and the innermost file's signature is detected.
- `memory.produced-bytes` does not change what fits, 0B among its values.

## image.largest-copied Bounds The Image Copied Before It Is Mapped

- An image larger than this is refused before anything is made in `image.copy-directory`, naming its size and this setting's.
- At `auto`, its default, it is the larger of 4 GiB and `update.image-size`.
- It takes no `unbounded`, and a value over 1 TiB is refused.
