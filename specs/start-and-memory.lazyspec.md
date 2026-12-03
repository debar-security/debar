> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Start and memory

How soon Debar is ready to scan and how much memory it holds, with every pinned database compiled into its image and default settings.

## Debar Is Ready To Scan Within 50 ms Of Starting, With Every Pinned Database In Its Image

- Ready means the image is mapped and its header checked, so the first object can be read.
- Starting, becoming ready and scanning one small file take at most 50,000,000 user-space instructions: the 50 ms budget at one instruction per nanosecond.
- Once ready, at most 512 KiB of the image is resident.
- Wall-clock medians are measured and recorded; they do not gate a change.

## Debar Holds At Most 64 MiB Of Private Memory Once Ready

- Private memory is anonymous plus privately dirtied memory, excluding the image mapping.
- It is measured once ready, before the first object is read.

## Scanning One File Holds At Most 32 MiB Of Memory

- It is measured as the peak heap while scanning a file of 100 MiB whose regular expressions are matched over the whole of it, less the peak heap when the file is too small to be scanned.

## A PDF's Object Streams Are Held Among The Produced Bytes

- The decoded object streams a PDF holds count among the produced bytes held, for as long as the document is scanned, and an object stream that does not fit is decoded again from the file when its objects are found or read.
- Scanning a PDF of 40 object streams of 1 MiB with `memory.produced-bytes` at 2 MiB holds less than 4 MiB more than scanning 4 of them, each measured as that scan's own peak heap; with no bound it holds more than 32 MiB more.

## What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held

- Produced bytes are content Debar decompresses, decodes or normalises. A scan holds at most a set number of them at once (16 MiB by default) and produces the rest again each time it is read.
- A file scanned holding no produced bytes and holding them without bound is seen alike by every signature, in the same order: the same objects and views handed to matching (every read matching makes of them, their depth, enclosing kinds and the kind they are matched as), the same digests tested against hash signatures, the same container entries, the same facts, the same signature matches and the same limits reached.
- Both scans report the same verdict, detections and limits, and finish alike: complete, ended on a limit reached, or stopped by the same failure.
- Both scans keep their time limit and limit on reading, so a scan that stops only because fewer produced bytes are held is seen differently.
- Known exception, a defect (#92): an OLE2 whose VBA `dir` stream cannot be held leaves out its VBA project text; it names the held-bytes limit, and the scan holding none may end on that limit where the other completes.
- Known exception, a defect (#72): content produced again reads its source again, and those reads count against the scan's limit on reading, so a scan holding fewer produced bytes can stop on that limit, seeing alike up to the stop.
