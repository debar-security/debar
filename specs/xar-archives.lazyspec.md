> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# XAR archives

What a scan finds inside a XAR archive, the form of macOS installer packages (`.pkg`) and older Safari extensions, as a user of the supported signature format observes it. A XAR archive is a header, a table of contents that is compressed XML, and a heap that holds the files' data at the places the table gives.

## The Table Of Contents Of A XAR Archive Is Scanned As An Object Of Its Own

- It is the first object of the archive, one level below it, unpacked.
- The text inside each `subdoc` element before the table proper is an object as well, written anew as the reference writes it: entities resolved, attributes in double quotes, declared namespaces first. Where Debar cannot write it to the byte, as under a namespace declared further out, it is extra content; such a table is never in the plain form, so the archive names `damaged-structure`.

## The Files In A XAR Archive Are Scanned As Objects Of Their Own

- Each `data` and each `ea` element that gives an offset, a length and a size is one object, in the order of the table, a file's extended attributes included. A detection in it is reported on it.
- One whose encoding is `application/x-gzip` is inflated, and one whose encoding is `application/x-lzma` is unpacked. Every other is handed on as its bytes lie, so that bzip2 and xz data is recognised and unpacked one level further down.
- An element that gives only some of the three, or a number that is none, ends the archive by the reference's rules; what follows is extra content.

## What Else A XAR Archive Holds Is Scanned In Native Mode As Extra Content

- That is what the table describes after the place where the reference stops reading, or in a form that it does not read; the checksum of the table, the signatures, and a longer header.
- Bytes that nothing in the archive accounts for are scanned as they lie, and unpacked where they start as compressed data does; what follows that data is scanned by itself as well. Between the files, as where one was deleted, they name `damaged-structure`, unless they are all zero. After the last of the files they name nothing: signed installer packages carry the ticket of their notarization there.
- A header that gives another length for the table of contents than it has names `damaged-structure`.
- Data in an encoding Debar does not know is scanned as it lies and names `undecoded-compression`, unless it is as long as the file it unpacks to or starts as compressed data that Debar reads.
- A comparison report leaves all of it out unless given `--unproved-extra-content`, and a limit that leaves it out is named.

## A XAR Archive Whose Table Of Contents Is Not In The Plain Form Is Read All The Same, And Always Named

- The plain form is what macOS's `xar`, `pkgbuild` and `productsign` and libarchive's `bsdtar` write, and nothing else:
  - The table starts with `<?xml version="1.0" encoding="UTF-8"?>`, to the byte.
  - After it come tags and text in UTF-8 alone: no comment, no character data section, no processing instruction and no document type.
  - The names of elements and attributes are at most 64 ASCII letters, digits, `-`, `_` and `.`, without a prefix. A tag has at most 1,024 bytes and 8 attributes, each after one space, written `name="value"` with a value of printable ASCII without `<` and `>`, and none twice.
  - The only namespace is `http://www.w3.org/2000/09/xmldsig#`, declared as the default by `KeyInfo`.
  - The only references are `&lt;`, `&gt;`, `&amp;`, `&quot;` and `&#13;`, and in the value of an attribute `&#9;`, `&#10;` and, for a character that is not ASCII, its number as `&#xE9;` has it. A `>` in a text is written `&gt;`.
  - The element `xar` holds any number of `subdoc` elements and then one `toc`, which stand nowhere else. A `subdoc` holds text alone, without a carriage return of its own. An `offset`, a `length` and a `size` hold 1 to 18 digits and nothing else.
  - Every element is closed by its own name, and at most 200 are open at once.
  - The table has at most 256 different names of elements and attributes, where each different run of fewer than 60 spaces and line ends between two tags or references counts as one.
- A table in any other form is read as far as it can be, and what it describes is scanned: a detection there is reported. With nothing detected the archive is not wholly scanned, and names `damaged-structure`: Debar's reading of such a table may differ from the reference's.

## A XAR Archive That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named

- A table of contents that breaks off is scanned as far as it unpacks, and the files it describes up to there are scanned.
- A file whose data breaks off is scanned as far as it unpacks. So is one whose data is damaged, as extra content.
- Either names `damaged-structure`, and the scan is not wholly scanned.

## A XAR Archive Is Not Opened Where The Signature Databases Switch Its Reading Off

- The archive then names `xar-archive`, so with nothing detected it is not wholly scanned.
