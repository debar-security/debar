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
- `unbounded` normalises a page of any size.

## limits.page-without-tags-size Bounds The Web Pages Matched Through Their Page Without Tags

- A page larger than it is not matched through its page without tags, and is matched through its page without comments when `limits.normalised-page-size` allows it.
- A page of exactly it is matched through both when `limits.normalised-page-size` allows it, and through neither when it does not.

## limits.normalised-text-size Bounds The Text Matched Through Its Normalised Text

- Text larger than it is matched only through its own bytes; text of exactly it is also matched through its normalised text.

## limits.module-outputs Bounds The Views, Entries And Facts Format Modules Hand One Scan

- A scan may take this many, plus one for each byte of each object a format module reads; one handed more ends incomplete, naming the bound.

## limits.reads-per-scanned-byte Bounds The Bytes One Scan Reads From The File

- A scan reads at most this many times `limits.scan-size` from the file; one that would read more ends incomplete.

## limits.section-hash-bytes-per-object-byte Bounds The Bytes Hashed For One Windows Program's Sections

- Sections are hashed while the bytes hashed stay within this many times the program's size; past it the rest are not hashed, `section-hash-bytes-per-object-byte` is named among the limits reached and the scan is not complete.
- `unbounded` removes this bound.
- Under `unbounded` a section over 1 GiB is still not hashed, and `largest-hashed-section` is still named among the limits reached.
- Hashing reads the program in one forward pass, however its sections overlap.
- Hashing a program that is the scanned file reads it outside `limits.reads-per-scanned-byte`.
- A program produced again from a compressed member is decoded at most once more for hashing, its compressed bytes read like any other decode.

## memory.produced-bytes Leaves Detections Unchanged In A Decompressed Gzip Or ZIP Member

- A gzip member and a deflated ZIP member scanned at `0B` give the same detections and verdict as at the default.
- At `0B` they are decoded again from the file when read, so the scan reads more of the file than at the default.

## memory.pdf-object-stream-bytes Bounds The Memory A PDF Holds For Its Object Streams

- A PDF document holds its decoded object streams in memory only while together they fit it, however many object streams it has.
- An object stream beyond it is decoded again from the file each time its objects are read, so at `0B` a PDF gives the same detections and verdict as at the default, names no limit, and reads more of the file.
