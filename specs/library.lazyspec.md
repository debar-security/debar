> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# The library

What a program linking the `debar` crate observes: a `Scanner` over an image and the process's effective settings, the ways a file is handed in, the settings one scan may take, the results that come back, in the shape `debar scan` writes (`scan-results.lazyspec.md`), and the directory gate a program walks with.

## Paths Handed To The Library Get The Records debar scan Writes For Them

- Each file a path names, and each regular file under a directory it names, gets the record `debar scan` writes for it, image and settings digests included, but for its `confinement`, which names the confinement in force in the process that scanned it.
- A link or an entry that is not a file met inside a directory gets the skipped record `debar scan` writes for it, and nothing it points to is read.

## An Opened File Gets The Result Its Path Gets

- A file handed in opened gets the verdict, detections and findings its path gets.
- Its result names it by the name its caller gave.
- Its image and settings digests are those `debar scan` writes for the same image and settings.

## A Stream Gets The Result Its Bytes Get As A File, Held Whole Up To 16 MiB

- A stream of at most 16 MiB gets the verdict, detections and findings its bytes get as a file, named by the name its caller gave.
- Its image and settings digests are those `debar scan` writes for the same image and settings.
- A stream longer than `limits.file-size` gets the result a file of that length gets.
- A longer stream within `limits.file-size` gets an error record of kind `stream-too-large`, not retryable, with no verdict.
- Past its 16 MiB, a stream is read no further than the scan's read allowance: one that spends it before passing `limits.file-size` is `incomplete`, naming `limits.reads-per-scanned-byte`, however long it runs.

## An Opened File That Is Not A Regular File Gets An Error Record Before Any Read

- An opened FIFO, directory or socket gets an error record of kind `not-a-file` at once, whether or not anything writes to it.

## Settings Per Scan Tighten A Bound And Never Lift One Past The Process's Own

- A setting `debar settings --describe` marks as settable per request may be set for one scan; any other is refused, naming it.
- A bound set for one scan may be at most the process's own; a larger one, or `unbounded` where the process's is bounded, is refused, naming the setting and the process's value.
- A tighter bound applies to that scan alone, and changes its settings digest.
- `matching.certificate-trust` may be turned off for one scan, never on where the process's is off; that is refused, naming the setting and the process's value.
- `matching.certificate-validity-time` is the process's alone; setting it for one scan is refused, naming it.
- Settings for one scan are taken from one scanner and scan only through it, under its own image and settings.

## The Library Reports Each Detection As Made, Beside The Set Of Names

- A result's detections are each name once, in the order first made.
- Asked for them, a result also gives every detection in the order the scan made it, a name repeated each time it was made again, except that a name the entries, facts or sections of one object make again is repeated only once a new pass matching that object's bytes has begun, and never on an object whose bytes are never matched.

## A Result Reaches Its Caller Only After Its File's Scan Has Ended

- The code a caller gives `scan_paths` runs only on a finished result, never inside a running scan, at any `threads.scans`.
- From a result, the caller may scan another file on its own thread, or wait on another thread's scan, even one that spills, and every scan finishes.
- A scanner runs at most `threads.scans` scans at once, whichever way they come in, and a further scan waits for one to end, so scans that need its spill at the same time each finish.

## A Scanner Admits Every Way In In Arrival Order, Reading No Stream And Opening No Walked File While A Scan Waits

- A scanner admits at most `threads.scans` scans at once, whether they come in as paths, opened files or streams, in the order they arrived: no scan starts while one that arrived before it still waits.
- A scanner reports how many scans wait to be admitted.
- A stream waiting to be admitted has none of its bytes read.
- A file a `scan_paths` call walks to is opened for reading only once its scan is admitted, and a walk with no file left ends without waiting to be admitted.

## A Scanner Admits A Scan Only While Its Peak Fits What memory.budget Leaves

- With `memory.budget` set, a scan is admitted, in arrival order, only while its peak memory fits what the scans already running leave of the budget, however many scan permits are free.
- A scan that ends gives its peak back, and the next scan waiting is admitted once it fits.
- At `unbounded`, scans are admitted by `threads.scans` alone.

## A Library Scan Stops When Its Caller Asks, Waiting Or Running

- A scan asked to stop while it runs, whether it came in as a stream, an opened file or a path, gets the error record of a stopped scan (`scan-stop.lazyspec.md`), of kind `shutting-down` or `scan-wall-time` as asked, and gives up its place to the next scan.
- A stream asked to stop while it is read is read no further.
- A scan asked to stop while it waits to be admitted ends its wait at once with that record and no detections, and none of its stream is read; the scans behind it keep their order.
- A `scan_paths` call asked to stop walks to no further file and ends with an error naming the stop, so a walk cut short never reads as a whole one.
- A file a `scan_paths` call has walked to and that waits to be admitted when the stop comes gets that record, and nothing of it stays open.

## A scan_paths Call That walk.exclude Leaves No File Ends With An Error

- A `scan_paths` call whose whole walk left an entry out by `walk.exclude` and reached no file ends with an error naming `walk.exclude`, so it never reads as files found clean.
- One that reached a file ends well, and names each path given under which `walk.exclude` left an entry out and the walk reached no file.

## A Program Walks A Directory Through The Library's Directory Gate Without Following A Link

- Through `debar::directory`, a program opens a directory, lists each entry with its kind and file identity, and opens a listed entry relative to that directory.
- An entry that is a link is listed as a link, and opening it as a file or as a directory is refused.
- A listed entry is opened only while what has its name has the file identity it was listed with; a file, directory, pipe or device put in its place since is refused without being opened for reading.
- An entry that is not a regular file when it is opened as a file, or not a directory when it is opened as a directory, is refused without being opened for reading, whatever kind it was listed as.
- A file opened through the gate gets the result its path gets when handed in opened.
- A file identity names the filesystem it is on, so a program walking with the gate can keep to the filesystem of the directory it started from.
- Entries are listed one at a time without `/proc`, so a directory of any size is listed holding one entry; how many entries a walk takes is the program's to bound.

## Every debar Command Is Built On The Library Alone

- The `debar` program depends on no crate but the `debar` library.
