> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scan speed

How fast Debar scans, with every pinned database in its image and default settings.

## Debar Scans At Least Twice As Fast As The Reference Scanner

- For each kind of content in the standard benchmark corpus (system files, text, web pages, random binary data, PDF, OLE2, tar and Windows programs), on each supported architecture, Debar scans at most the instructions per MiB that would run at twice the reference scanner's single-threaded rate on that kind.
- The instructions are counted on fixed slices of each kind, generated the same way on every run, and system files from the toolchain image.
- The reference's rate, and the instructions Debar runs per nanosecond, are measured on each architecture by the comparison harness's speed race over those same slices, both scanners on one thread; the race's wall-clock figures are recorded and do not gate a change.
- The reference is measured like for like: with only the parsers, normalisers and programs Debar has switched on, and again in the change that switches one on.
- Until the speed race covers Windows programs, their reference rate is estimated as the reference's race rate on random binary data times the reference's measured ratio of its time on binary data to its time on Windows programs on those slices, and Debar's instructions per nanosecond on them are taken as random binary data's.

## Debar Never Scans Slower Than Its Best Measured Speed

- For each kind of content in the standard benchmark corpus, on each supported architecture, Debar scans at most its best recorded instructions per MiB on that kind plus 2 %, counted as the requirement above counts them.
- A kind measured more than 2 % below its record fails until the record is lowered to the new figure, so a record only ever tightens.

## Debar Never Spends More On A Small Object Than Its Best Measured Cost

- For each kind of content in the standard benchmark corpus, on each supported architecture, Debar spends at most its best recorded instructions per object plus 2 % scanning small objects of that kind: generated objects of 1 KiB, and for system files those of the toolchain image of at most 16 KiB.
- The cost of an object is the instructions to scan a set of them, less those of a run that scans nothing, over the number of objects.
- A kind measured more than 2 % below its record fails until the record is lowered to the new figure, so a record only ever tightens.
