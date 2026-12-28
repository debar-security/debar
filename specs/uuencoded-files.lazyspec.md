> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Uuencoded files

What a scan finds in files written out as text by `uuencode`, as a user of the supported signature format observes it. Such a text has a `begin` line with a mode and a name, lines of encoded data, and an `end` line. What a mail message holds in this form is in `specs/mail-messages.lazyspec.md`.

## The First Block Of A Uuencoded File Is Scanned As One Object

- A file that starts with `begin`, a mode of three digits and a name has the data of the lines that follow scanned as one object one level below the file, typed from its bytes, and a detection in it is reported on it.
- Zeros may be written as backticks or as spaces, and lines may end with two bytes.
- The block ends at its `end` line, at a blank line, or at the first line that does not decode, and what follows it is not part of the object.
- A block of no data gives no object. A file whose first line has no name, or no mode of three digits, gives none here.

## Every Encoded Block Of A Text Is Scanned In Native Mode

- Every other block of the file is scanned too, however many there are, and so is a block written in base64 by `uuencode -m`, wherever in a text the block starts. The first block of a file is scanned here too when its `begin` line has no name or a mode of another length.
- So is a block whose lines are each quoted or indented, or start with an `X` as in a shell archive, and a block of a text in UTF-16.
- Only a text that names `uuencoded-file` is looked through for them, once more after all else (`specs/extra-content.lazyspec.md`). A text that does not lie in the scanned file as it stands, such as a packed member of an archive, is copied until then; where the copies of a file would pass 1 MiB together, the blocks of the text are not looked for, and it keeps its name.
- It is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.
- A text whose first lines show it to be a mail message is read as one instead (`specs/mail-messages.lazyspec.md`).

## Only A Uuencoded File In Its Plain Form Is Not Named

- A file that is one block and nothing else, in the one form every program reads alike, is scanned as what it encodes and not named: with nothing detected there, it is `clean`. Its first line is `begin`, a space, a mode of three octal digits, a space and a name. Each line of data has exactly the characters its first one calls for, from the space to the backtick, for at most 45 bytes. A line of length zero and an `end` line close it, only line ends follow, and all its lines end alike, in one byte or two.
- Every other file or text that shows uuencoded data (`specs/scan-results.lazyspec.md`) names `uuencoded-file`, though its blocks are scanned: one with several blocks, with other lines around them, in base64, quoted, in UTF-16, or with any line written otherwise.
- So does a file in the plain form whose content holds the word `begin`, in any letters, before a blank or a hyphen, as another uuencoded file does.

## A Block In A Mail Message's Text Is Scanned Once

- The blocks of a message's text are scanned and named as `specs/mail-messages.lazyspec.md` says, and not again as a uuencoded file's.
- So is a block of a text that its first lines show to be a message and that no signature takes for one, and a message in such a block, however many hold each other.

## Encoded Blocks A Limit Leaves Out Are Named

- A block is decoded as it is read, within `memory.extra-content`. Where that has no room for it, the block is not scanned, and `extra-content` is named.
- Blocks past `limits.extra-content-objects` name that limit, and a block within more blocks than `limits.depth` allows names that one.

## Text That Only Starts Like Uuencoding Names Nothing

- An SQL, Ruby or other text whose first word is `begin`, whatever number follows it, and an example of uuencoding shorter than a full line within a text, are `clean`.
