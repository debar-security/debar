> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scan results

What `debar scan --image IMAGE PATH...` writes for each file it scans, and how it ends.

## debar scan Writes One Result Per File As That File Finishes

- Each regular file named, and each regular file under a directory named, gets one result.
- A result is written, and reaches whoever reads the output, as soon as its file is scanned, while later files are still being scanned.
- With `output.format` `json-lines`, or `auto` when standard output is not a terminal, each result is one line holding one JSON object.
- With `output.format` `text`, each result is one line starting with the file's path and ending with the image, the settings digest and the confinement in force.

## A Result Names The File, Its Verdict, Its Detections, Its Findings, The Image And The Settings

- `path` is the file's path as it was reached.
- `verdict` is `clean`, `detected` or `incomplete`.
- `detections` lists each detection's `name`.
- `findings` lists each part not scanned as `not-scanned`: a part a limit left names the `limit` reached and, where one bounds it, the `setting`; content Debar does not open names `what` it is and its `cause`. Where detections or findings of the file found no room in the result, `not-listed` names the `limit` and the `setting`, and the verdict stands.
- The `limit` is the name of the setting that bounds it without its scope, such as `scan-work` for `limits.scan-work`; but `memory.picture-or-script` bounds two, `picture` and `script`, and `spill.space` is named `spill-space`. The comparison report keeps names of its own, so a comparison reads the same whatever Debar's settings are called.
- `image` is the digest the compiler wrote into the image's header, over that header and the digest of each section: it names the image as compiled, and is the same for the same image and different for a different one.
- `settings` is a digest of the effective settings that can change a result: `walk.depth` changes it, and output and thread settings leave it unchanged.

## A File Is Clean, Detected Or Incomplete, And Detected Wins

- A file with a detection is `detected`, and its result still names each part not scanned.
- A file with no detection and a part not scanned is `incomplete`, never `clean`.
- A file larger than `limits.file-size` is `incomplete`, naming `limits.file-size`, whatever its size; a file of 5 bytes or fewer within it is `clean`.
- A file whose regular-expression signatures are not matched because it is larger than `limits.regular-expression-object-size` is `incomplete`, naming that setting.
- A web page or text not matched through one of its views because it is larger than `limits.normalised-page-size`, `limits.page-without-tags-size` or `limits.normalised-text-size` is `incomplete`, naming that setting.
- A file whose hash is listed as a false positive is `clean`.

## A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content

- A file with no detection that holds content Debar recognises but does not unpack or decode is `incomplete`, never `clean`, whether that content is the file itself or found inside it.
- Its result names that content in a `not-scanned` finding, with `what` naming the kind of content and `cause` saying why: `not-built` for content Debar does not open yet, `encrypted` for content that needs a password, `damage` for a picture too damaged to decode, `unsupported` for a picture of a size or variant whose hash the signatures' scanner does not make, `limit` for an object found inside the file past the count of found objects acted on, `not-accounted-for` for content no format module handed on or named, and `database-switch` for content a switch line of the databases leaves out, the switch then named in `switch`.
- An OLE2 document in which bytes its own allocation tables say are in use were neither scanned in a part, nor named, nor read as its structure is `incomplete`, naming `bytes-in-use` with the cause `not-accounted-for`, whatever its module says or leaves unsaid. What those tables say is free, what lies after a stream's end in its last sector, and padding of one repeated byte name nothing.
- This holds for a sparse or encrypted DMG image, an HFS, HFS+, APFS, exFAT, NTFS, FAT, ext2, ext3, ext4, XFS, Btrfs or SquashFS volume that is the whole file, and a GPT, Apple or MBR partition table; an Inno Setup installer, an InstallShield installer not read whole, a program that carries its files after itself or within its sections included; an ARJ self-extractor found inside an executable, whose main header holds and whose first file header cannot be read; a OneNote section kept on a disk; an RTF document holding a picture or data outside its object data; a web page whose normalising stops at a `</style>`, or whose style holds a `data:` after data that is not decoded; a uuencoded file, an encoded script or a CryptFF file; an encrypted ZIP member, stored or compressed, or one whose local header is masked; a ZIP member whose size, in its local header or larger in the central directory, is the one that stands for a ZIP64 field; a VBA project whose modules have no Unicode names, whose text is not written out; a VBA project in a code page Debar does not decode; an encrypted 7z folder, or a 7z archive whose header is encrypted; an encrypted OLE2 document, wherever its marks of encryption lie among its streams; a PDF that names an `/Encrypt` dictionary in its last 2 KiB or in any page of it Debar reads, in whatever order the pages are read, and does not open with an empty password; a ZIP member compressed by a method Debar does not read; a BinHex file in a mail message's text, an encrypted part of a mail message, an S/MIME message and one fragment of a `message/partial`; and an Excel 4 macro sheet in an OLE2 `Book` stream, the stream of an Excel 5 or 95 workbook, whether or not a `Workbook` stream sits beside it.
- A disk image is named wherever its format puts its mark: an HFS+ volume's 1,024 bytes into the file. A volume's mark without the values the volume's header must hold beside it, such as its block size or boot signature, leaves no finding. An encrypted DMG image is named with the cause `encrypted`.
- A volume and an MBR, GPT or Apple partition table are named as well when the file starts as any other format, whether Debar opens that format or not, is a program, picture, document or text, or has a mark near its start that leads to a compiled AutoIt script. So is an ISO 9660 or UDF image behind such a start when Debar does not open it there. So are a SIS file of Symbian 9 and later, a OneNote notebook's table of contents, a sparse or encrypted disk image and an LHA archive when they carry an AutoIt script's mark. What the start or the mark leads to is opened all the same.
- An MBR partition table that lists no partition names no file that starts as a format of its own, such as a memory tester whose first sector has room for a table. The fourth partition a Linux kernel's own header seems to list, where that header states the kernel's length, its root and its video mode and at most 64 KiB lie behind the kernel, is one only when a volume, a disc image, a partition table or a boot signature is where it would start.
- A kind is named in each form the programs that write it use: a SIS file of Symbian 9 and later, a OneNote notebook's table of contents, an LHA archive whose first file has a method of PMarc's and whose first header is damaged, a sparse disk image, a SquashFS volume with a mark a maker of routers gave it, a Word or Excel 2003 XML document or an HWPML document in UTF-8 or UTF-16, with any prefix and any declaration XML allows, also before bytes that are no text, and uuencoded data written in base64.
- A file that starts with uuencoding's `begin` line is named when its lines hold uuencoded data in a form sharutils' `uudecode` or `uudeview` decodes: they may be of any length, cut or followed by other text, in base64, in xxencoding's alphabet, or with `&`, `<` and `>` written as HTML writes them; blank or other lines may come before the data; and the `begin` line may have a mode of any length or none, or no name. Left unrecognised are fewer than four lines without both a mode and an `end` line, data that only a mail header describes or comes before, lines a mail program turned into links, and a file that starts with `begin-base64` or `begin-encoded` and holds a NUL byte.
- Uuencoded data, BinHex data and an encoded script are named wherever in a text they start, whatever lines come before them, in UTF-8 or UTF-16, and uuencoded data also where each of its lines is quoted or indented. Text that only starts like one of them, such as an SQL script starting with `begin`, and an example of uuencoding shorter than a full line within a text leave no finding.
- Content left for one cause is named once: encrypted content that does not decode names its encryption and no damage.
- An executable carrying a RAR 1.5 to 4.x self-extractor is opened, and is `incomplete`, never `clean`, when its archive cannot be read whole.
- A file that also has a detection is `detected` and still names that content, both when every detection is asked for and when the scan stops at its first, for content it met before that detection.
- A limit that stops the scan of the file's other content leaves that content named beside the limit.
- A file whose hash is listed as a false positive is `clean` though it holds such content.
- An object found inside a file that cannot be acted on in that file, such as an AutoIt script inside a PDF, leaves no finding, however many are found.
- A found-type mark without its format's structure leaves no finding: an ARJ self-extractor's mark without a valid ARJ main header, or an MBR mark without a valid partition table, leaves the file clean, in random data and in an archive of many members alike.
- What stands in a file between, before or behind the objects found inside it and opened is looked through once, from the first mark of a format to the file's end, however far that is: something of that format standing there, sound where its own check says so, is named like content of that format that cannot be read. ARJ is looked for in this way. What an opened object covers by the size it states is that object's own.
- Checking a mark's structure never costs more than a small multiple of the file's size, and is not done when the comparison report is written. A mark past the count of found objects acted on, beyond the last object taken, is named as `object-found-past-the-recorded-count` without its structure being checked, but for an ARJ's: it is named only where something of that format stands.
- An uncompressed Flash file, an unencrypted PDF, and a program with other data after it, or whose installer carries no files, with nothing detected are `clean`.
- The reference's report (`debar comparison-report`) gives each of these files nothing found.

## A File Whose Structure Is Damaged Where Debar Reads It Is Incomplete, Naming Damaged Structure

- A file with no detection holding an object whose structure is damaged where Debar reads it, whether Debar stops reading the object there or reads on past it, is `incomplete`, never `clean`, and names `damaged-structure` among the limits reached.
- Deflate data is damaged where zlib refuses it, and is decoded no further; what came before the damage is scanned.
- This holds for a 7z archive whose header fails its check, a gzip or bzip2 file cut short, a gzip file whose compressed data copies from before its start, an xz file whose block fails its check, a POSIX tar archive with a later header lacking its magic, an OLE2 document whose header is refused, and a compressed Flash file whose stream is damaged, whether the file is scanned alone or inside a ZIP.
- So does a PDF holding a `FlateDecode` stream that is refused before anything of it is decoded or after some of it is, or that runs out inside a block of its data.
- Zlib data in a PDF or an OLE2 document names nothing when all of it was decoded and nothing shows it wrong: when it lacks only its closing check, or runs out where a block ends, with at most a line end after it, as a program that flushes and never finishes writes it. Data that fails its closing check names `damaged-structure` in an OLE2 document and nothing in a PDF, where real programs write a wrong one. A PDF stream holding only white space names nothing, nor does an empty one after a blank line. A `/Filter` key given again with the same filters adds no damage.
- So does a ZIP archive cut short inside a member or its local header, or holding a member cut short, a member whose data does not decode or ends early, a member whose local header gives fewer compressed bytes than the central directory, or a member whose sizes neither its local header nor a central directory gives, and one whose members are left unscanned because a record is listed twice or overlaps another.
- So does an OLE2 document holding a compressed stream that does not inflate, fails its closing check or runs out inside a block of its data, an HWP 5 document's included, an HWP 3 document whose compressed data, paragraphs or blocks cannot be read to their end, or a VBA project whose `dir` stream, starting as a compressed container, does not decompress or holds records that cannot be read, or one of whose modules has a source that does not decompress.
- A ZIP member found in an OLE2 document's raw bytes names no damage of its own when the scan of one of its streams, trusted by its hash or not, scanned the same member, starting at the same byte, and that stream goes on elsewhere in the document after it: what is broken there is the order of the sectors. Everything else names its damage: a member in bytes no stream holds, one a stream's end cuts, one its stream's scan did not reach, such as one after the end of compressed data or of a TAR archive, or in a stream too small to be scanned, anything inside such a member, and an archive of any other kind, but a cabinet or a Windows program that begins where a stream does that was scanned by itself as the same kind and holds all of the length it states, under the conditions `specs/ole2-documents.lazyspec.md` gives for what the search passed over inside it.
- A ZIP member that decodes to exactly its declared size names nothing, though its compressed data lacks its closing mark. One larger than `limits.file-size` names that limit and no damage.
- A local header's mark in a ZIP archive's comment, or in a name or comment of its central directory, names nothing when no member can be read there.
- So does a mail message holding a multipart section whose boundary is missing or never appears, or a uuencoded block with a line that does not decode.
- So does a 7z archive found inside an executable or in text whose start header holds its check and whose header fails its check.
- A 7z signature found inside another file whose start header does not hold its check is no 7z archive, and names nothing, unless its next header lies within the file and is larger than `memory.decoder`: that names `decoder`.
- Zero bytes after a gzip file's last whole member are padding and name nothing; other bytes after that padding name `damaged-structure`.
- The same files undamaged, with nothing detected, are `clean`.
- The reference's report (`debar comparison-report`) gives each damaged file nothing found.

## A File That Cannot Be Scanned Gets An Error Record, And Is Never Clean

- A path that cannot be opened gets a record with its `path` and an `error` holding its `kind`, a `message` and whether it is `retryable`; it has no `verdict` when nothing was detected.
- A path named that is neither a regular file nor a directory, such as a FIFO, is not read and gets an error record at once, whether or not anything writes to it.
- A scan that fails after a detection gets the `verdict` `detected`, its detections and its `error` in one record, unless its error is retryable.
- The other paths are still scanned.

## A File Holding More Than The Size It Stated Gets An Error Record, And Is Never Clean

- A regular file that gives a byte past the size it stated when it was opened, as one under `/proc` that states 0 bytes does, gets an error record of kind `longer-than-stated`, not retryable, with no `verdict` when nothing was detected, and `debar scan` exits 3.
- A regular file whose read at that size fails, as that of `/proc/self/mem` does, gets an error record of kind `unreadable` instead, with no `verdict`, and `debar scan` exits 3.
- A file longer than it stated gets its record whether it is named, met inside a directory or handed to the library opened, and `debar comparison-report` writes no report of it and exits 1.
- An empty file is `clean`.

## A File Whose Produced Bytes Cannot Be Spilled Gets An Error Record, And Is Never Clean

- The decompressed content of a bzip2, gzip or xz file, a 7z, CAB or ZIP member, a mail part, normalised text or an OLE2 stream that a scan cannot hold within `memory.produced-bytes` is sealed into its spill in `spill.directory`, and the file is scanned whole unless a limit stops the scan: an xz file whose signature lies past its first MiB of content is detected at `0B`.
- When the spill cannot be made for a reason other than a full disk, the descriptor limit, the memory-lock limit or every spill key taken, as in a `spill.directory` that does not exist, that file gets an error record of kind `spill-write-failed`, not retryable, with no `verdict` when nothing was detected before it, and `debar scan` exits 3 when no file is detected and its results are written.
- When the spill's disk is full, that file gets an error record of kind `spill-disk-full`, retryable, with no `verdict` even after a detection, its detections so far listed and marked `partial`; it counts as an error, not a detection, in the exit code.
- When the spill cannot be made because the process or the system has no file descriptor left, no locked memory is left for the scan's spill key, or every spill key is taken, that file gets an error record of kind `spill-short`, retryable in the same way.
- A scan's spill key is locked in memory only while it spills, so under a memory-lock limit too small for every scan at once the files whose keys fit are still scanned whole.

## Every Result Line Matches The Published Result Line Schema

- `specs/scan-result-line.schema.json` is a JSON Schema, draft 2020-12, for one line of `debar scan`'s JSON Lines output.
- Every line `debar scan` writes matches it: scanned, error and skipped records, and a path that is not UTF-8 text.
- A line holding a field the schema does not name does not match it.

## debar scan Exits With The Worst Outcome Of Its Files

- 1 when any file is detected, whatever the others are, a record with both a detection and an error that is not retryable included, and even when the results cannot all be written.
- Otherwise 5 when the results cannot be written, such as to a pipe its reader has closed; the scan stops there.
- Otherwise 3 when any file gets an error record, otherwise 2 when any is incomplete or `walk.exclude` left the run no file to scan, otherwise 0.
- A skipped record by itself leaves the exit code as it is.
- 4, writing no result, for an option it cannot read, a setting refused, no path given, or an image it cannot use.

## A Name In A Result Cannot End It, Forge Another Or Reach A Terminal

- A line break, a line or paragraph separator, a control character or a character that reorders text, in a path, an error message, a detection's name or any other field of a result, is written escaped, in both output formats.
- In text, the path is written in double quotes, with quotes and backslashes escaped.
- A path that is not UTF-8 text is written with its bytes as `path_bytes`, in hexadecimal, beside the readable `path`.

## A Walk Follows A Link Named, And A Link Inside A Directory Only As walk.follow-file-links And walk.follow-directory-links Allow

- A symbolic link named on the command line is followed.
- A symbolic link met inside a directory is followed to a file only with `walk.follow-file-links` true, and to a directory only with `walk.follow-directory-links` true; both are false by default.
- A confined scan reads what a followed link reaches only where that lies in what it may read, such as beneath a path named; anything else gets an error record, never a verdict.
- A link not followed gets a record with its `path` and `skipped` holding the `reason` `link`.
- An entry inside a directory that is neither a regular file nor a directory, or a followed link that reaches one, is not opened, and gets a `skipped` record with the `reason` `not-a-file`.
- A skipped record has no `verdict`.

## A Walk Never Enters A Directory It Is Already Inside

- A directory with the file identity of a directory the walk is inside, reached through a followed link or a bind mount, is not entered again, and gets a `skipped` record with the `reason` `loop`.

## walk.one-filesystem Keeps A Walk On The Filesystem Of The Path Named

- With `walk.one-filesystem` true, an entry on another filesystem than the path named is neither opened nor entered, and gets a `skipped` record with the `reason` `other-filesystem`.
- With it true, the walk asks which filesystem an entry is on in a way that does not wait for the filesystem's server, where the system and the filesystem honour it, as Linux's NFS, CephFS and FUSE do: such a mount that does not answer, met inside a directory or as what a followed link names, is skipped like any other, and the rest is walked. A followed link whose path leads through such a mount still waits for it.
- `walk.one-filesystem` is false by default, and a walk then enters every filesystem it reaches.

## walk.exclude Keeps A Walk Out Of The Paths It Matches

- An entry inside a directory whose path the regular expression `walk.exclude` matches anywhere is neither opened nor entered, and gets a `skipped` record with the `reason` `excluded`.
- A path named on the command line is walked whatever `walk.exclude` matches.
- A `walk.exclude` that is not a regular expression is refused, and `debar scan` exits 4.
- An empty `walk.exclude` is refused, naming it and `none`, and `debar scan` exits 4. No other expression is refused for what it matches: what it leaves out is judged by the walk.
- `walk.exclude` is none by default, and excludes nothing.

## A Walk That walk.exclude Leaves No File To Scan Never Ends As Nothing Found

- When `walk.exclude` left an entry out and the whole run, over every path named, reached no file, `debar scan` exits 2, or 3 when a path got an error record, and says on standard error that no file was scanned, naming `walk.exclude`. It does so in every output format, and the `skipped` records stay as they are.
- An empty directory is not a file, nor is an entry skipped for another reason, such as a link: a directory of links beside one excluded entry ends so too.
- When `walk.exclude` left an entry out under one path named and the walk reached no file there, but reached one under another path, `debar scan` names that path and `walk.exclude` on standard error, and exits as the other files' results say: `debar scan /home /proc` with `^/proc(/|$)` is an ordinary scan of `/home`.
- A file named on the command line is always scanned, so it counts as one reached.
- A run in which `walk.exclude` left nothing out, such as that of an empty directory or one holding only links, ends as it does without `walk.exclude`.

## walk.entries Bounds How Many Entries A Walk Lists

- A walk lists at most `walk.entries` directory entries in all, 10,000,000 by default.
- Once it has, each directory it is inside and each path named and not yet walked gets an error record naming `walk.entries`, the walk ends, and `debar scan` exits 3.

## A Walk Judges An Entry By Its Rules In One Order, And The First That Holds Names The Result

- An entry met inside a directory is judged in this order: `walk.entries`; `walk.exclude`; a link not followed; the scan's own private directory in `spill.directory`; `walk.one-filesystem`; an entry that is neither a file nor a directory; a directory the walk is already inside; `walk.depth`.
- `walk.exclude` is matched against the entry's own path; every rule after the link's judges what a followed link reaches.
- Every entry a directory lists counts towards `walk.entries`, whether it is scanned, skipped or refused; a path named on the command line does not.

## A Walk Lists A Directory Without /proc <!-- no-test: needs a process without /proc mounted, which the test environment cannot make -->

- A directory is listed through its open descriptor, so a walk lists every directory with `/proc` absent.
- Without `/proc`, a file reached gets an error record saying it cannot be opened, never a result.

## walk.depth Bounds How Deep A Walk Goes

- A directory more than `walk.depth` levels below the path named is not walked, and gets an error record naming `walk.depth`.
- `walk.depth` takes no `unbounded`.

## debar scan Gives Each File The Same Result At Any threads.scans

- The set of results for the same paths, their settings digest included, is the same with `threads.scans` at 1, at 4 and at `auto` where `spill.space` is a size.
- With `spill.space` at `auto`, its size depends on `threads.scans` and on what is free in `spill.directory` as the process starts. The results are then the same but for the settings digest, which differs where that size does, for files whose produced content fits it.
- `threads.scans` takes `auto`, the cores this process may use, or a count from 1 to 4096; a larger count is refused.
