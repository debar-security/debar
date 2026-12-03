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

- Sections are hashed while the bytes hashed stay within this many times the program's size, whatever the scan time limit, switched off included; past it the rest are not hashed, `section-hash-bytes-per-object-byte` is named among the limits reached and the scan is not complete.
- It takes no `unbounded`.
- Hashing that starts within the scan time limit runs on past it, hashing every section within this bound however far apart the sections lie; they keep their detections, and `scan-time` is named among the limits reached.
- Past the scan time limit, hashing a program that is the scanned file spends at most the work of reading the program once and taking three digests of this many times its size.
- A section over 1 GiB is not hashed, and `largest-hashed-section` is named among the limits reached.
- Hashing reads the program in one forward pass, however its sections overlap.
- Hashing a program that is the scanned file reads it outside `limits.reads-per-scanned-byte`.
- A program produced again from a compressed member is decoded at most once more for hashing, its compressed bytes read like any other decode.

## memory.produced-bytes Leaves Detections Unchanged In A Decompressed Gzip Or ZIP Member

- A gzip member and a deflated ZIP member scanned at `0B` give the same detections and verdict as at the default.
- At `0B` they are decoded again from the file when read, so the scan reads more of the file than at the default.

## limits.regular-expression-steps Bounds The Steps A Backtracking Regular Expression Takes From One Position

- A regular expression matched by backtracking that takes more steps than it from one start position does not match in that object, `regular-expression-steps` is named among the limits reached and the scan is not complete.
- Allowed more steps, the same object is detected, no limit is named and the scan is complete.
- It takes a whole number of at least 1, or `unbounded`.

## limits.regular-expression-choices Bounds The Choices A Backtracking Regular Expression Holds Open

- A regular expression matched by backtracking that holds more choices open than it does not match in that object, `regular-expression-choices` is named among the limits reached and the scan is not complete.
- Allowed more choices, the same object is detected, no limit is named and the scan is complete.
- It takes a whole number of at least 1, or `unbounded`.

## limits.regular-expression-stack Bounds The Entries A Backtracking Regular Expression Holds To Return To

- A regular expression matched by backtracking that holds more entries than it, its open choices and the captures to restore together, does not match in that object, `regular-expression-stack` is named among the limits reached and the scan is not complete.
- At the default the same object is detected, no limit is named and the scan is complete.
- It takes a whole number of at least 1; `0` and `unbounded` are refused.

## limits.regular-expression-instructions-per-step Bounds The Instructions Each Step Of A Backtracking Regular Expression Allows

- From one start position, a regular expression matched by backtracking runs at most one more than `limits.regular-expression-steps` times the lesser of it and one more than its program's instructions; one that needs more does not match in that object, `regular-expression-instructions-per-step` is named among the limits reached and the scan is not complete.
- Its default is `unbounded`, under which the same search matches.
- It takes a whole number of at least 1, or `unbounded`.

## memory.whole-object-bytes Leaves Detections And The Scan Time Charged Unchanged When An Object Is Matched Whole

- Regular expressions, those matched by backtracking among them, byte comparisons and regular expressions placed from the object's end give the same detections at `0B`, at `256KiB` and at the default.
- An object larger than it is matched in 128 KiB pages, as many as fit and at least one, read again from the file when needed, so the scan reads more of the file again than at the default.
- Matching an object is charged to `limits.scan-time` as if it were held: it is read once as a held object is, and a page read again is not charged the first time in each pass over the object. With each page read at most once per pass, a scan is charged the same work, and reaches the scan time limit with the same detections and limits named, at `0B` as at the default.

## memory.second-pass-programs Bounds The Programs The Second Pass Searches Through Its Own Index

- With at most this many programs armed by the first pass, the second pass searches them through an index of its own; with more, it searches every anchor table of the second pass.
- A logical signature whose subsignature is matched in the second pass is detected either way, at `0`, `1`, the default and `unbounded`.
