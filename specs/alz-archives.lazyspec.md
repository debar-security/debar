> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# ALZ archives

What a scan finds inside an ALZ archive, and how each file in it is tested, as a user of the supported signature format observes it.

## An ALZ's Files Are Scanned As Objects Of Their Own

- Each file is an object one level below the archive, whether it is stored (method 0), compressed by bzip2 (1), in the blocks ALZ writers make or as a whole bzip2 stream, or deflated (2), and whether its header gives its sizes in 1, 2, 4 or 8 bytes.
- A directory and a file of five bytes or fewer are not objects.
- A bzip2 stream whose code tables are not full is read as the scanner whose signatures Debar supports reads it.
- A bzip2 stream with randomised blocks, which that scanner does not decode, is extra content: it comes after the other files and takes nothing from the limits on them.
- A file whose packed bytes hold none names nothing.
- A detection in a file is reported on the file.

## Each ALZ File Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position

- The name tested is the whole name its header gives.
- The position counts the archive's files and directories from 1.
- A file is tested even when it is not scanned: one that is encrypted, compressed by a method Debar does not read, or refused by a limit. A directory is not tested.
- Every file is tested before the first one is scanned.

## An ALZ File Debar Cannot Decode Is Named

- An encrypted file leaves the archive `incomplete`, never `clean`, naming `encrypted` among the limits reached.
- A file of an unknown method names `undecoded-compression` there, and a volume of an archive in several `missing-volume`.
- The files after it are scanned.

## A Damaged ALZ Is Never Clean

- An archive cut short, one holding a header that cannot be read, and a file that does not decode or does not give the size and check its header lists name `damaged-structure` among the limits reached.
- The files before the damage are scanned, and those after it are when they give the size and check they list.
- What decodes of a damaged file is scanned as far as the scanner whose signatures Debar supports hands it on.
- A file with more packed bytes than its stream is long leaves the archive `incomplete`, and one without the bytes its header lists names `damaged-structure`.
- With one byte of any header changed, taken out or doubled, a detection in a file is still made or the archive is not `clean`, also when up to two more ALZ or EGG archives stand behind it.
- Every byte that is neither a file's data nor read as part of a record is searched for the four bytes that start a record of an ALZ or of an EGG: names, what follows a header that cannot be read, and what stands behind the end mark. Where one is found, the archive names `damaged-structure`; so a name whose length takes in another file names it, and so does one that holds such four bytes by chance.
- Files that each list more bytes than are left are gone through in step with the size of the archive.
- The files of damaged archives are those that the scanner whose signatures Debar supports finds in them.

## An ALZ Behind Another's End Is Opened

- The files of an ALZ archive behind another's end mark are scanned.
- An ALZ that cannot be read there, and the four bytes that start any other record of an ALZ or of an EGG, name `damaged-structure`; other bytes there leave no finding, but what stands directly there in a format Debar knows is scanned or named (`specs/content-behind-an-end.lazyspec.md`).

## An ALZ File A Limit Refuses Is Named

- No more of a file is scanned than the file-size limit and what the scan-size limit left when the archive was opened allow, and the limit that cut it is named; the files after it are scanned.
