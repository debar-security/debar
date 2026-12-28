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

- In a file that shows uuencoded data, a block with a line that does not decode, or with no `end` before the text ends, names `damaged-structure`; the lines that decode are scanned.
- Data in a form Debar recognises and does not decode, such as xxencoding, names `uuencoded-file`, and so does a line with more characters than its count and a checksum need.

## Encoded Data That No Block Holds Is Named

- In a file that shows uuencoded data, a line of encoded data that belongs to no block names `uuencoded-file`: one behind an inner `end`, one that bare carriage returns hide in the first line, and one of a block that Debar does not read because of its mode, its quotes or its short lines.
- So does a block in base64 that goes on after its padding, or whose lines break its groups of four characters, since decoders read it in more than one way. One reading of it is scanned, and in a block of a message each.
- So does a line that belongs to no block and holds bytes no text holds, as a packed file does, or starts an RTF, PDF or XML document, a web page or a script.
- In what a block holds, a `begin` line in other letters, with tabs for its spaces, or before a line shorter than a full one, names `uuencoded-file` when it has a mode and a name and a line of data follows it.
- So does a line of data there that follows a `begin` line with a name and that neither the reader of uuencoded files nor, in a message, the reader of mail decodes.
- An encrypted text or a BinHex file in a block of a message is named as `specs/mail-messages.lazyspec.md` says.
- Words in any language, rules of dashes, padding and other lines that hold no encoded data name nothing.

## A Block In A Mail Message's Text Is Scanned Once

- The blocks of a message's text are scanned as `specs/mail-messages.lazyspec.md` says, and not again as a uuencoded file's.
- So is a block of a text that its first lines show to be a message and that no signature takes for one, and a message in such a block, however many hold each other. A web page or any other content in such a block is read for blocks of its own.

## Encoded Blocks A Limit Leaves Out Are Named

- A block within a block of base64, of a quoted block or of another block that is extra content is held while it is scanned. One that does not fit `memory.extra-content` is not scanned, and `extra-content` is named.
- Blocks past `limits.extra-content-objects` name that limit, and a block within more blocks than `limits.depth` allows names that one.

## Text That Only Starts Like Uuencoding Names Nothing

- An SQL, Ruby or other text whose first word is `begin`, whatever number follows it, and an example of uuencoding shorter than a full line within a text, are `clean`.
