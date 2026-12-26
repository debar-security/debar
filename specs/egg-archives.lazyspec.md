> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# EGG archives

What a scan finds inside an EGG archive, and how each file in it is tested, as a user of the supported signature format observes it.

## An EGG's Files Are Scanned As Objects Of Their Own

- Each file is an object one level below the archive, holding the bytes of its blocks one after another, whether they are stored (method 0), deflated (1), compressed by bzip2 (2) or by LZMA (4), and however these are mixed.
- A file of five bytes or fewer is not an object.
- A file with a block of a method that the scanner whose signatures Debar supports does not decode is extra content: it comes after the other files, takes nothing from the limits on them, and is scanned only when its blocks give the sizes and checks they list.
- A file whose blocks hold no bytes, and an LZMA block that ends with an end marker, name nothing.
- A file is read, and nothing is named, whether the size of its name counts the code page and the parent folder that stand before the name or leaves them out, and also when it holds the field that marks a solid archive.
- A detection in a file is reported on the file.

## Each EGG File Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position

- The name tested is the whole name its header gives, up to its first NUL byte; the sizes are the sums of its blocks' packed and unpacked sizes.
- The position counts the archive's files from 1.
- A file is tested even when it is not scanned: one that is encrypted, compressed by a method Debar does not read, or refused by a limit.

## The Files Of A Solid EGG Are Scanned

- The archive's blocks are decoded as one run, and each file is the part of it that its length and the lengths of the files before it say.
- Each file is tested against container signatures with a packed size of 0 and its length.
- When the lengths of the files are more or less than what the blocks give, or no block follows files that list bytes, the archive names `damaged-structure`.
- When a block does not give the size and check it lists, the files that lie wholly before it are scanned and the archive names `damaged-structure`.

## An EGG Inside A Program Is Opened Where A Type Signature Names It

- Where a type signature names an EGG self-extractor at an offset in another file, the archive is an object one level below that file, from that offset to its end, and its files are scanned as those of any EGG.
- One whose headers cannot be read leaves the file `incomplete`, never `clean`.

## An EGG File Debar Cannot Decode Is Named

- An encrypted file leaves the archive `incomplete`, never `clean`, naming `encrypted` among the limits reached, however its encryption field counts its own size.
- A file with a block of the AZO method or of an unknown one names `undecoded-compression` there, and a volume of an archive in several `missing-volume`.
- The files after it are scanned.

## A Damaged EGG Is Never Clean

- An archive cut short, one holding a record that cannot be read, and a file whose blocks do not decode or do not give the sizes and checks listed name `damaged-structure` among the limits reached.
- The files before the damage are scanned, and those after it are when their blocks give the size and check they list.
- What decodes of a damaged block is scanned as far as the scanner whose signatures Debar supports hands it on.
- A block with more bytes than its stream is long and a name of more than 65,535 bytes leave the archive `incomplete`.
- With one byte of any header changed, taken out or doubled, a detection in a file is still made or the archive is not `clean`, solid archives included, and also when up to two more EGG or ALZ archives stand behind it.
- Every byte that is neither a file's data nor read as part of a record is searched for the four bytes that start a record of an EGG or of an ALZ: what fields, names and comments hold, what follows a record that cannot be read, and what stands behind the end mark. Where one is found, the archive names `damaged-structure`, and a record of an EGG is read there.
- So a name, a comment or another field that holds such four bytes by chance names `damaged-structure`; a comment that is itself an EGG or an ALZ does not.
- Records, fields and comments that each list more bytes than they hold are gone through in step with the size of the archive.
- The files of damaged archives are those that the scanner whose signatures Debar supports finds in them.
- A file that starts with the letters of an EGG and holds nothing else of one names nothing.

## What An EGG Holds Beside Its Files' Own Bytes Is Scanned

- The comment of the archive, in its head or behind its files, and of each file is scanned.
- Another EGG behind the end mark is opened too. An EGG that cannot be read there, and the four bytes that start any other record of an EGG or of an ALZ, name `damaged-structure`; other bytes there leave no finding, but what stands directly there in a format Debar knows is scanned or named (`specs/content-behind-an-end.lazyspec.md`).

## An EGG File A Limit Refuses Is Named

- A file whose listed size is larger than the file-size limit is not scanned and names `file-size`; the files after it are scanned.
- A file that would pass the scan-size limit is not scanned, and the limit is named.
- A file whose blocks give more than the file-size limit, though they list less, is not scanned either, and the files after it are.
- Once the file-count limit is reached, nothing more of the archive is scanned, and `objects` is named.
