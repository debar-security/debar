> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# The library

What a program linking the `debar` crate observes: a `Scanner` over an image and the process's effective settings, the ways a file is handed in, the settings one scan may take, and the results that come back, in the shape `debar scan` writes (`scan-results.lazyspec.md`).

## The Library Gives A File The Same Result Through A Path, An Opened File Or A Stream

- A file named by its path, the same file handed in opened, and its bytes handed in as a stream of at most 16 MiB get the same verdict, detections and findings.
- A stream longer than `limits.file-size` gets the result a file of that length gets.
- A stream is held whole, up to 16 MiB: a longer one within `limits.file-size` gets an error record of kind `stream-too-large`, not retryable, with no verdict.
- Past its 16 MiB, a stream is read no further than the scan's read allowance: one that spends it before passing `limits.file-size` is `incomplete`, naming `limits.reads-per-scanned-byte`, however long it runs.
- A result handed in opened or as a stream names the file by the name its caller gave.
- The result's image and settings digests are those `debar scan` writes for the same image and settings.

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
- Asked for them, a result also gives every detection in the order the scan made it, a name repeated each time it was made again.

## A Result Reaches Its Caller Only After Its File's Scan Has Ended

- The code a caller gives `scan_paths` runs only on a finished result, never inside a running scan, at any `threads.scans`.
- From a result, the caller may scan another file on its own thread, or wait on another thread's scan, even one that spills, and every scan finishes.
- A scanner runs at most `threads.scans` scans at once, whichever way they come in, and a further scan waits for one to end, so scans that need its spill at the same time each finish.
