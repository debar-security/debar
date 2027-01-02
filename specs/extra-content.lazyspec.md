> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Extra content

What Debar scans beyond what the signature format's reference scanner scans, and how that is kept from changing what the reference's own objects give.

## Content Found Beyond The Reference Never Takes A Limit's Room From The Reference's Objects

- Extra content is an object only Debar finds, such as a RAR 5 archive inside another file or a RAR comment the reference drops, and every object found inside one.
- It is scanned after every other object of the file, at whatever depth it is found, and counts against neither the `limits.scan-size`, the `limits.objects` nor the `limits.scan-work` of the reference's objects, so no object the reference scanner finds is refused for its sake.
- It is reported where it was found: its parent is the object it was found in.
- When one detection is asked for, extra content is scanned only when the file's other objects gave no detection and no alert, a potentially unwanted one included.

## limits.extra-content-objects, memory.extra-content And limits.extra-content-work Leave Extra Content Out And Name Themselves

- Extra content counts against `limits.depth`, `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`.
- At `limits.extra-content-objects` 0 no extra content is scanned; `extra-content-objects` is named among the limits reached and the scan is not wholly scanned.
- At most `limits.extra-content-objects` objects wait to be scanned as extra content; one found while that many wait is left out, and `extra-content-objects` is named.
- An extra object found while the reference's objects are scanned, whose bytes are not read straight from the scanned file, such as a member decompressed from an archive, waits within `memory.extra-content`; one that does not fit is not scanned, and `extra-content` is named.
- Extra content left when `limits.extra-content-work` is spent is not scanned, and `extra-content-work` is named.
- What a gzip, bzip2 or xz file, a 7z member or a CAB file inside extra content decompresses to is kept where the scan keeps what the reference's objects decompress to, which are done by then: in memory within `memory.produced-bytes`, and in the scan's spill beyond it, whatever `memory.extra-content` is.
- Extra content counts against a `limits.scan-size` of its own, apart from what the reference's objects count; what passes it is not scanned, and `scan-size` is named. A comparison report names `scan-size` only for what the reference's objects count, as the reference has no such amount for what Debar adds.
- `memory.extra-content` takes no `unbounded`, and a value over 1 GiB is refused, since what waits is held in memory.
- A file whose hash is listed as a false positive is `clean`, however much extra content they leave out.
- None of them changes what the file's other objects give.

## What Is Read Again After All Else Takes No Place From Other Extra Content

- An object a format reads once more after all else, such as a PDF named for a stream with a `/Crypt` filter (`specs/pdf-documents.lazyspec.md`), is read when no other extra content waits. What is found in it is scanned at once, as extra content.
- It counts among the objects that wait under `limits.extra-content-objects`. Where one more object is found while that many wait, the last one that waits to be read again gives up its place.
- What it waits with takes nothing of `memory.extra-content`, and what it is read with is spent of `limits.extra-content-work` only after the other extra content. Where that is spent by then, it is not read again. An object that is not read again is named for what its other readings left out, and for nothing more.

## limits.scan-work And limits.extra-content-work Each Say A Scan With Extra Content Can Do The Work Of Both

- What `debar settings --describe` says `limits.scan-work` does and what it says `limits.extra-content-work` does each say that a scan with extra content can do the work of `limits.scan-work` and `limits.extra-content-work` together.

## limits.certificate-trust-work Says A Scan With Extra Content Can Do The Work Of It, limits.scan-work, limits.all-programs-work And limits.extra-content-work Together

- What `debar settings --describe` says of the sizing of `limits.certificate-trust-work` is that a scan's processor work is at most the sum of it, `limits.scan-work` and nine eighths of `limits.all-programs-work`, whose reserve is one eighth more, and of `limits.extra-content-work` as well when the scan has extra content, and of a sixteenth of `limits.scan-work` and one of those nine eighths as well when it reads an Office document's macros.

## Extra Content No Comparison Has Proved Is Never Reported By A Scan

- A RAR comment the reference drops is extra content no comparison has proved, but for one whose data fails its BLAKE2sp hash, which a scan scans and names (`specs/rar-archives.lazyspec.md`).
- So are a RAR 5 archive inside another file that other bytes follow, or whose end block or headers cannot be read whole, a RAR 1.4 archive inside a self-extractor, a RAR 1.5 to 4.x or RAR 5 archive ending a partition object, and the entries after a file a size limit refuses that continues into a later volume (`specs/rar-archives.lazyspec.md`).
- So is what a ZIP member compressed with deflate64, bzip2 or implode decodes to before its data is damaged (`specs/zip-archives.lazyspec.md`).
- A scan does not scan it, whatever its settings: the limit its format names for it is named among the limits reached, and the scan is not wholly scanned.
- `debar comparison-report --unproved-extra-content` scans it as extra content, under the extra-content limits, for that report alone.
