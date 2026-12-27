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
- It is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.
- A text whose blocks were all read to their ends is not named as holding uuencoded data, and with nothing detected it is `clean`.

## A Uuencoded Block Not Read To Its End Is Named

- A block with a line that does not decode, or with no `end` before the text ends, names `damaged-structure`; the lines that decode are scanned.
- Data in a form Debar recognises and does not decode, such as xxencoding, names `uuencoded-file`, and so does a line with more characters than its count and a checksum need.

## Encoded Blocks A Limit Leaves Out Are Named

- Blocks past `limits.extra-content-objects` name that limit, and a block within more blocks than `limits.depth` allows names that one.

## Text That Only Starts Like Uuencoding Names Nothing

- An SQL, Ruby or other text whose first word is `begin`, and an example of uuencoding shorter than a full line within a text, are `clean`.
