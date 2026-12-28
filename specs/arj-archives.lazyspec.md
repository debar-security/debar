> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# ARJ archives

What a scan finds inside an ARJ archive, and how each file in it is tested, as a user of the supported signature format observes it.

## An ARJ's Files Are Scanned As Objects Of Their Own

- Each file, stored (method 0) or compressed by method 1, 2, 3 or 4, is an object one level below the archive, holding the file's bytes.
- A file of five bytes or fewer is not an object.
- A detection in a file is reported on the file.

## Each ARJ File Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position

- The name tested is the whole name its header gives; the sizes are the packed and the original size it declares.
- The position counts the archive's files from 1.
- A file is tested even when it is not scanned: one that is encrypted, compressed by an unknown method, or refused by a limit.

## An ARJ Behind A Program Is Opened As An Object Of Its Own

- A self-extractor's archive is an object from its main header to its end mark, and its files are scanned one level below it.
- One that ends in a header that cannot be read is an object as far as the reference scanner reads that header.
- An archive whose main header holds, with no file header that can be read behind it, leaves the file `incomplete`, naming `arj-archive` with the cause `damage`.
- An archive of no files leaves no finding.

## What An ARJ Behind A Program Holds Beyond The Reference's End Is Named

- A file, or an archive whose main header no type signature recognises, leaves the file `incomplete`, naming `arj-archive` with the cause `damage`, however far behind the archive's end mark it stands, and also where another archive, such as a cabinet or a ZIP that stores an ARJ, was opened before or behind it. So does a file header without its size directly behind the end mark.
- So does an archive whose own main header is damaged, when a header whose check holds stands anywhere behind it.
- A header counts where it starts, though it reaches over an object that was opened.
- Another archive a type signature recognises, however far behind, is opened and leaves no finding, however many stand there with other bytes between them. An archive of no files is left out without a finding.
- The search for all this stops at `limits.extra-content-work`, which is named.
- With ARJ archives switched off by the databases, an ARJ behind a program is named with the cause `database-switch` and the switch, and one past the recorded count of objects names `object-found-past-the-recorded-count`.
- With one byte of any header changed, a detection in a file is still made or the file is not `clean`, for an archive at the start of a file and behind a program, as long as a type signature recognises its main header, and for an archive directly behind another.

## Marks Of No ARJ Past The Recorded Count Name Nothing And Hide No ARJ

- A file that holds more of an ARJ's marks by chance than the recorded count of objects, as long recordings do, is `clean` when no header of an ARJ holds behind any of them, whether it is a program, a picture, a recording or other data.
- An ARJ behind those marks, whole or with a damaged main header, leaves the file `incomplete`, naming `object-found-past-the-recorded-count`, however many marks stand behind it as well. So does an archive of another format behind them. An ARJ behind as many marks of other formats is named the same way.
- The search for one stops at `limits.extra-content-work`, which is named.

## An ARJ File Debar Cannot Decode Is Named

- An encrypted file leaves the archive `incomplete`, never `clean`, naming `encrypted` among the limits reached.
- A file compressed by a method other than 0 to 4 names `undecoded-compression` there, and one that goes on in another volume `missing-volume`.
- The files after it are scanned.

## A Damaged ARJ Is Never Clean

- An archive cut short, one with a header that cannot be read or whose check fails, a compressed file whose data does not decode or does not give the size and check its header lists, and a stored file of another size than its header lists name `damaged-structure` among the limits reached.
- The files before the damage are scanned, and a stored file cut short is scanned as far as it goes.
- A stored file whose own check fails has all its bytes scanned, and leaves no finding for the check.
- With one byte of any header changed, a detection in a file is still made or the archive is not `clean`.
- An object that starts with the four bytes of an ARJ's end mark, as other data can, names nothing in a scan when no ARJ header stands anywhere behind them, whatever its check; one that holds such a header, or bytes like one, names `damaged-structure`.

## What An ARJ Holds Beside Its Files' Own Bytes Is Scanned

- The comment of the archive and of each file, and the extended headers, are scanned.
- A file behind one whose data ends before its packed size, or behind an unreadable one, is scanned when its size and check hold.
- Another archive behind the end mark is opened too. Where other bytes, however many, stand before a header whose check holds, the archive names `damaged-structure`; other bytes there leave no finding, but what stands directly there in a format Debar knows is scanned or named (`specs/content-behind-an-end.lazyspec.md`).

## An ARJ File A Limit Refuses Is Named

- A file larger than the file-size limit is not scanned and names `file-size`; the files after it are scanned.
- The scan-size limit ends the archive, and is named.
- What only Debar reads in an archive stops at `limits.extra-content-work`, which is named; the files the reference scanner reads are scanned all the same.
