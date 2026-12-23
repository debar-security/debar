> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scan speed

How fast Debar scans, with every pinned database in its image and default settings.

## Debar Scans At Least Twice As Fast As The Reference Scanner

- For each kind of content in the standard benchmark corpus (system files, text, web pages, random binary data, PDF, OLE2 headers, OLE2 and OOXML Office documents, PNG and JPEG pictures, tar, ZIP, RAR, 7z, bzip2, xz and Windows programs), on each supported architecture, Debar scans at most the instructions per MiB that would run at twice the reference scanner's single-threaded rate on that kind.
- JPEG pictures are the one exception: they are held only to their best measured speed, by the requirement below. A JPEG slice that scans twice as fast as the reference fails this requirement's test until the exception is removed.
- The instructions are counted on fixed slices of each kind, generated the same way on every run, and system files from the toolchain image.
- The reference's rate, and the instructions Debar runs per nanosecond, are measured on each architecture by the comparison harness's speed race over those same slices, both scanners on one thread; the race's wall-clock figures are recorded and do not gate a change.
- The reference is measured like for like: with only the parsers, normalisers and programs Debar has switched on, and again in the change that switches one on.

## Debar Never Scans Slower Than Its Best Measured Speed

- For each kind of content in the standard benchmark corpus, on each supported architecture, Debar scans at most its best recorded instructions per MiB on that kind plus 2 %, counted as the requirement above counts them.
- A kind measured below its record passes and prints the figure to record; a record only ever tightens.

## Debar Never Spends More On A Small Object Than Its Best Measured Cost

- For each kind of content in the standard benchmark corpus, on each supported architecture, Debar spends at most its best recorded instructions per object plus 2 % scanning small objects of that kind: generated objects of 1 KiB, and for system files those of the toolchain image of at most 16 KiB.
- The cost of an object is the instructions to scan a set of them, less those of a run that scans nothing, over the number of objects.
- A kind measured below its record passes and prints the figure to record; a record only ever tightens.

## A Signature Program Never Spends More On A Unit Of Program Work Than Its Best Measured Cost

- For each kind of program work (simple instructions, calls, reading the object's bytes one at a time, searching the object, and setting up a run's state by zeroing its globals or by copying them in), on each supported architecture, a run spends at most its best recorded instructions per unit of program work plus 2 %.
- The cost of a kind is the instructions a run of a fixed program repeating that kind spends between 400,000 and 4,000,000 units, over the 3,600,000 units between them; a kind whose runs do whole units of work at a time is counted over the units its runs did.
- A kind measured below its record passes and prints the figure to record; a record only ever tightens.
