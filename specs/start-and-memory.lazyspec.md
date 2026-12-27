> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Start and memory

How soon Debar is ready to scan and how much memory it holds, with every pinned database compiled into its image and default settings, unless a requirement names others.

## Debar Is Ready To Scan Within 50 ms Of Starting, With Every Pinned Database In Its Image

- Ready means the image is mapped and its header checked, so the first object can be read.
- Starting, becoming ready and scanning one small file take at most 50,000,000 user-space instructions: the 50 ms budget at one instruction per nanosecond.
- Once ready, at most 512 KiB of the image is resident.
- Wall-clock medians are measured and recorded; they do not gate a change.

## Debar Holds At Most 64 MiB Of Private Memory Once Ready

- Private memory is anonymous plus privately dirtied memory, excluding the image mapping.
- It is measured once ready, before the first object is read.

## Opening A Newer Image Takes At Most 600,000 Instructions

- It is measured while a scan holds the older image, as the user-space instructions the opening thread spends from the newer image's publication to its being in use.
- It includes the checksum over the newer image's header and section directory, which is the digest each result names.
- It holds for an image mapped in place and for one copied before it is mapped; the copy is the kernel's work.

## Holding A Newer Image Beside The Older Adds At Most 256 KiB Of Private Memory

- Private memory here is bounded two ways, over the process's private writable mappings excluding the image mappings: their total size, and the private pages committed in them.
- Holding the newer image adds at most 256 KiB to each, and adds no thread.
- It is measured once the newer image has scanned, while a scan still holds the older.

## Scanning One File Holds At Most 32 MiB Of Memory

- It is measured as the peak heap while scanning a file of 100 MiB whose regular expressions are matched over the whole of it, less the peak heap when the file is too small to be scanned.
- A PDF stream whose second Flate filter retries from its second line, after 15 MiB that decode to nothing, is scanned within it too, and what follows the retry is detected.
- So is a PDF stream whose second Flate filter retries from its third byte, after 16 MiB less 64 KiB that decode to nothing.
- So is a file of 4 MiB in which a signature whose offset range runs from the file's start to its end waits to be verified, with another signature's anchor at every byte between, and the waiting signature is detected at the end.
- So is a file of 40 MiB in which a signature whose offset range runs from the file's start to its end waits to be verified, and the waiting signature is detected at the end.
- So is a Windows executable whose section of 40 MiB holds, at its end, a logical signature's subsignature placed anywhere in that section, and the logical signature is detected.
- So is a Windows executable whose section of 40 MiB repeats, throughout, a logical signature's subsignature counted anywhere in that section, and the logical signature is detected.
- So is a file of 4 MiB that repeats a signature's anchor throughout, with the rest of its body more than 10,000 bytes past the anchor; the signature is detected at the end and no limit is named.
- So is a file of 40 MiB that repeats, throughout, the mark of a type looked for at every offset; a signature at its end is detected and no limit is named.
- So is a file of 40 MiB that interleaves, throughout, the marks of three such types, one of them counted against the file count; a signature at its end is detected and no limit is named.
- So is a bzip2 file holding a tar file whose member of 22 MiB passes `memory.produced-bytes`, its spilled pages read again through a `memory.read-ahead` holding its whole 4 MiB; the member's signature at its end is detected.

## One Scan's Peak Heap Never Passes The Peak Its Settings Give

- One scan's peak memory is computed from its effective settings, as the sum `architecture-overview/ARCHITECTURE.md` gives under "Peak memory", and is unbounded while a setting it counts is.
- It is measured as the peak heap while `debar scan` scans a file, less the peak heap when a file too small to be scanned is scanned under the same settings.
- It holds at the default settings, with every setting the peak counts at the least it takes, and with them raised, each with `spill.space` stated as 1 GiB so that the peak does not follow the disk's free space.
- It holds for a bzip2 file holding a tar file whose member is 22 MiB, for that file compressed with bzip2 again, for a PDF stream whose second Flate filter retries after 15 MiB, and for a file of 4 MiB in which a signature waits for its end.
- It holds for the worst case of each state a format or matching holds: a PDF of 65,536 objects each naming 64 filters, a PDF stream behind 64 Flate filters, a PDF of 10,000 object streams through 64 filters decoded again, those object streams enciphered with AES-256, a CAB of 65,535 folders and files, a CAB of 60,001 folders holding another, 6 deep, a 7z whose folder is still decoding holding another, 6 deep, a RAR whose 8,000 filters wait holding another, 6 deep, a 7z header listing 200,000 named files, a file of 200,000 self-extracting CAB marks, a file of 1 MiB repeating an anchor 2,000 signatures share, an LHA archive of 10,000 members, a ZIP of 65,535 members, an OLE2 document of 150 storages of 150 streams of a byte each, a mail message of 10,000 parts, an mbox of 200 messages of 50 parts each, a file reaching 20,000 second-pass programs that share one anchor, and a file arming 20,000 following parts on one 2-byte anchor and then reaching it, these last two with `memory.matching-state` raised to 64 MiB to hold their image.
- It holds for an Excel workbook of 200,000 pictures of a byte each, an RTF document of 65,000 groups open inside object data, each keeping a piece of an object, a web page whose one tag names 4,000,000 arguments, a web page whose script tag does, an XML document whose one tag holds 900,000 contents in its attributes, an ISO 9660 image of 12,000 files, a Windows program of 1,467,000 strings in its version information against 40 signatures placed at such strings, and a mail message of 200 links looked up in 200 address expressions; with `memory.container-reading` at 2 MiB and every other setting the peak counts at the least it takes, each of them takes no more than those 2 MiB and the 8 MiB of the fixed state.
- It holds with `matching.every-match` on for a tar of 4,000 files detected 800,000 times together by 20,000 signatures, for one of 4,000 files detected as often by signatures of potentially unwanted content, and for files 8 deep in each other whose bytes each make 20,000 logical signatures ask for a rescan; with `memory.results` at 2 MiB, `memory.matching-state` at 8 MiB and every other setting the peak counts at the least it takes, each takes no more than those two and the 8 MiB of the fixed state.
- Matching never holds memory while a picture is decoded or a script normalised: a picture held whole that also arms 200,000 following parts, a web page whose large script does, and either in a ZIP archive whose own bytes armed them all before it, each peak at most 6 MiB above the larger of the two alone, where each alone holds at least 24 MiB.
- An object keeps at most 104 bytes for each find acted on in it while what it holds is scanned, in archives opened in each other that each open thousands.
- Finds past the count of found objects acted on are kept once per scan, not once per level: objects scanned again in each other, each holding tens of thousands of them, keep together at most the finds `memory.type-finds` allows, each in at most 120 bytes with what matching holds of it.
- The matching state the image's signatures need is held once per scan, not once per level: a ZIP stored 6 levels deep, each level holding parts of 20,000 counted signatures, peaks less than one level's matching state above the same ZIP stored once.
- A level holds at most 16 KiB beside its finds and what `memory.container-reading` and `memory.decoder` count: a stored RAR, ZIP or CAB archive nested 13 deep peaks at most 16 KiB for each level above the same archive nested 3 deep.

## One Scan's Peak Memory At The Default Settings Is At Most 841,633,296 Bytes

- It is the peak "One Scan's Peak Heap Never Passes The Peak Its Settings Give" computes from the default settings, where `spill.space` holds one scan's worst case, the amount `memory.budget` admits one scan by.
- It is within the 880,803,840 bytes `memory.budget` takes at `auto` in a function of 1 GiB.

## memory.read-ahead Adds At Most Its Pages And Their Bookkeeping To A Scan's Memory

- Beside `memory.produced-bytes`, a scan's byte store works in at most 384.5 KiB of its own and the pages `memory.read-ahead` keeps open, with at most 256 bytes of bookkeeping for each 4 KiB page.
- That is at most 4.63 MiB at the default `memory.read-ahead` of 4 MiB, and at most 1,088.4 MiB at the largest it takes, 1 GiB.
- `debar settings --describe` states this in the sizing of `memory.read-ahead` and of `memory.produced-bytes`.
- A bzip2 file holding a tar file whose 22 MiB member spills past a `memory.produced-bytes` of 8 MiB, its spilled pages filling a `memory.read-ahead` of 12 MiB, peaks at most 8.5 MiB of heap above the same scan at the default `memory.read-ahead`, and at most 40.5 MiB above a scan of a file too small to be scanned; the member's signature is detected.

## A PDF's Object Streams Are Kept In The Byte Store

- The decoded object streams a PDF holds are decoded once and kept in the scan's byte store for as long as the document is scanned, their bytes past `memory.produced-bytes` sealed in the scan's spill.
- A PDF of 40 object streams of 1 MiB, each holding its own script, scanned with `memory.produced-bytes` at 2 MiB or with no bound, has every script detected.
- At 2 MiB, beyond the 4.63 MiB the byte store works in at the default `memory.read-ahead`, that scan's own peak heap is less than 4.25 MiB above scanning a PDF of no object streams, and less than 1 MiB above scanning 4 of its object streams; with no bound it is more than 32 MiB above scanning 4 of them.

## What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held

- Produced bytes are content Debar decompresses, decodes or normalises. A scan holds at most a set number of them in memory at once (16 MiB by default).
- A decompressed gzip, bzip2 or xz file, a 7z, CAB or ZIP member, a mail part, a PDF's decoded streams, object streams, scripts and page text, a web page's views, a document's normalised text, an OLE2 stream's inflated content and a VBA project's text are produced once and kept for as long as they are scanned, their bytes past that number sealed in the scan's spill; a VBA project's module streams are decompressed twice, once to check them and once to write the text, whatever number is held.
- A file scanned holding no produced bytes and holding them without bound is seen alike by every signature, in the same order: the same objects and views handed to matching (every read matching makes of them, their depth, enclosing kinds and the kind they are matched as), the same digests tested against hash signatures, the same container entries, the same facts, the same signature matches and the same limits reached.
- Both scans report the same verdict, detections and limits, and finish alike: complete, ended on a limit reached, or stopped by the same failure.
- Both scans keep their scan work limit and limit on reading, so a scan that stops only because fewer produced bytes are held is seen differently.
- Opening a page from the spill counts against the scan work limit (`setting-bounds`), so when the scan holding none spills, and only then, it can stop on that limit sooner, seeing alike up to the stop.
- A web page's views are each produced once; the page is normalised up to three times, once for its first view and once more for each later view that does not fit beside it, and each normalising counts against the scan work limit, so a scan holding fewer produced bytes can stop on that limit sooner, seeing alike up to the stop.
- Known exception, a defect (#92): an OLE2 whose VBA `dir` stream cannot be held leaves out its VBA project text; it names the `produced-bytes` limit, and the scan holding none may end on that limit where the other completes.
- A Windows executable its signature trusts holding produced bytes without bound is trusted holding none.
