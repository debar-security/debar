> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# PDF documents

What a scan finds inside a PDF document, as a user of the supported signature format observes it.

## A PDF's Streams Are Scanned As Their Decoded Bytes

- Each stream with a `FlateDecode`, `ASCIIHexDecode` or `ASCII85Decode` filter is an object one level below the document, holding the stream decoded by each of its filters in turn, `LZWDecode` and `RunLengthDecode` among them, typed from its bytes.
- A stream with no filter is an object holding the stream's bytes.
- A stream whose filters are only `LZWDecode` or `RunLengthDecode` is not an object.
- A stream whose first filter cannot be decoded is an object holding the stream's bytes as stored.
- A `FlateDecode` stream whose decoding fails before producing anything is decoded again from the start of its second line, however much of it the failed attempt read, and whichever filters come before it.
- An image stream that is not a JPEG is not an object.

## A PDF's Scripts Are Scanned As Objects Of Their Own

- Each `/JS` string following a `/JavaScript` name in an object that is not a stream is written out, the strings of one object together, and the result is an object one level below the document.

## Objects Inside A PDF Object Stream Are Scanned Like Any Other Object

- The objects an object stream holds are found in its decoded bytes, and a script among them is an object one level below the document.
- An object stream whose `FlateDecode` filter is decoded again from its second line, after another filter, holds the objects that decoding gives.
- An object stream larger than what remains of the scan-size limit is not scanned itself, and the objects it holds are still found and scanned when its filters decode it whole; a `FlateDecode`, `LZWDecode` or `RunLengthDecode` filter whose output grows past its first 256 KiB and past what remains of the scan-size limit is not decoded, and the stream's objects are not found.
- However large a document's decoded object streams are together, against any limits, no object in them is lost for the room the scan keeps them in.

## A PDF Page's Text Is Scanned As An Object Of Its Own

- The text inside the parentheses of a page's text arrays, lower-cased with each run of white space one space, is an object one level below the document, after the page's content stream.

## A Signature Naming A PDF As Its Container Matches What Is Extracted From It

- A logical signature with `Container:CL_TYPE_PDF` matches an object extracted from a PDF, and the normalised text of such an object.

## A PDF Name Written With Escapes Is Reported As An Obfuscated Name

- A document holding a common name written with `#` escapes, such as `/J#61vaScript`, is reported as `Heuristics.PDF.ObfuscatedNameObject`.

## An Object Refused By A Limit Ends The Scan Of A PDF's Objects

- When an object extracted whole from a PDF is refused by the scan-size limit, no later object of the document is scanned.

## An Encrypted PDF That Opens With An Empty Password Is Scanned Decrypted

- A PDF encrypted by the standard security handler, revisions 2 to 6, with RC4, AES-128 or AES-256, whose user password is empty, has each filtered stream deciphered before its filters, and each script string deciphered, then scanned as in a PDF that is not encrypted.
- Its page text is read from the deciphered content stream.
- A stream with no filter in such a PDF is scanned as stored.
- Such a PDF with nothing detected is `clean`.
- A PDF is decrypted only when its last 2 KiB hold a `startxref` before its last `%%EOF`; otherwise its streams and strings are scanned as stored.
- An encrypted PDF whose user password is not empty is scanned as stored and is `incomplete`, naming `encrypted-document`.

## A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It

- In native mode, every object of a PDF is read as the format defines it, beside the reading the reference scanner makes: strings, comments, names with escapes, nested dictionaries and references are what they are, and `stream` starts a stream's data only after its dictionary.
- An object is found by the cross-reference tables and streams of every revision of the document, and by a search of the whole file for the head of an object, so one the tables leave out, one in a string or a comment that hides it from the reference scanner, and one after an object that never ends are read too. An object found only by the search inside another the tables list and that is read whole is that object's own data.
- A number means the object the newest table lists for it. Where no table does and the objects that claim it say different things, the last is taken and the scan names `damaged-structure`.
- Where the two readings of a stream differ, in where its data starts or ends or in how it is decoded, it is also scanned as the format defines it, as an object one level below the document, as extra content (`specs/extra-content.lazyspec.md`). One both read alike is scanned once, and so is one whose data the reference scanner ends a line end later; a file the document attaches is then matched by its own bytes and hashes too, and what it holds is not opened again.
- The filters are the ones the dictionary names itself or by reference, in any order of its keys. White space in hexadecimal and base-85 data is passed over, and a PNG or TIFF prediction is undone, its parameters given in place, by reference or as a real number.
- The data ends where `/Length` says when `endstream` follows there, and otherwise at the first `endstream` or `endobj`, without the line end before it; hexadecimal and base-85 data then ends at its own mark, whatever keyword it holds before it. One with no filter is scanned as exactly those bytes. Of two `/Length` keys the last counts. Where `endobj` comes before `endstream`, or data in hexadecimal or base 85 has no mark, the scan names `damaged-structure`.
- One in an encrypted PDF that opens with an empty password is deciphered first, a file the document attaches unfiltered included.
- Data that is damaged as the format reads it names `damaged-structure`, and so do two `/Filter` or two `/Length` keys that disagree, unless the filters of both, one after the other, inflate the data whole, and a dictionary that never ends. A filter or a parameter Debar does not know, or cannot find, and a prediction it does not undo name `not-built`. Nothing is named for the reference's own misreading.
- What else such a stream holds is not read yet: the text of a page's content and the objects in an object stream. The scan names `not-built` for one, unless only a line end differs.
- A file the document attaches is scanned whatever `/Type` or `/Subtype` it states and whatever its filters are. Any other image but a JPEG, and any other cross-reference stream, stays as the reference scanner reads it.
- However the objects of a document overlap, its bytes are read a bounded number of times.
- A limit that refuses such a stream is named, and the rest of the document is scanned.
- `debar comparison-report` scans what the reference scanner does, unless it is given `--unproved-extra-content`.
