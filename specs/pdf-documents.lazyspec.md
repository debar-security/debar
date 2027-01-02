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
- The encryption is the one named in the PDF's last 2 KiB, where they hold a `startxref` before their last `%%EOF`. In a PDF saved for fast web view (linearized), the 1 KiB before the hint table its first object gives the place of name it too, in place of the last 2 KiB where both do, and each alone may name the encryption's dictionary or the document's identifier. A PDF whose encryption neither names is scanned as stored.
- A PDF is decrypted by that encryption, and is `clean` only when every program that opens it finds the same one. The last `startxref`, in the PDF's last 1 KiB, leads to a cross-reference written as the format lays it out, whose trailer names that encryption and a root, and which places both. Each of its rows is for an object below the trailer's `/Size`, and leads to that object, unless it places it at the PDF's first byte, where no object lies. No other trailer, and no other object of the encryption's number, says otherwise. A PDF of which one of these does not hold, or with bytes before its header, is `incomplete`, naming `damaged-structure`: programs may open it with another encryption, or with none.
- The settings of that encryption are certain only when the format gives the ones the PDF is decrypted with. They are read from the encryption's dictionary as the format defines it: a key that decides one stands in that dictionary itself, once, and its value beside it, not by reference; a name with escapes is the name they stand for, and nothing in a comment, a string or another value is a key. The version and the revision belong together, a crypt filter has a method of that version, and attached files have the filter of the streams. An empty owner's password and an empty user's password open the same key. A PDF of which one of these does not hold, or whose encryption's dictionary holds what is not of the format or what programs read in different ways, is `incomplete`, naming `damaged-structure`.
- An encrypted PDF whose user password is not empty is scanned as stored and is `incomplete`, naming `encrypted-document`.

## A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It

- In native mode, every object of a PDF is read as the format defines it, beside the reading the reference scanner makes: strings, comments, names with escapes, nested dictionaries and references are what they are, and `stream` starts a stream's data only after its dictionary.
- An object is found by a search of the whole file for the head of an object, wherever it stands, and by the rows of every cross-reference table and stream, so one no table lists, one in a string or a comment that hides it from the reference scanner, one a table lists under another number, and one after an object that never ends are read too. So are the values in an object stream, which may be a filter, a parameter, a length or what names an attached file. Data that starts with `stream` in no object that was read names `damaged-structure`.
- No table decides which object a number means. Where a filter, a parameter, a length or an attached file is given by reference and the document holds several objects of that number, the stream is read by each of them. Up to 16 readings of one stream that differ are scanned; more name `damaged-structure`.
- Where the two readings of a stream differ, in where its data starts or ends or in how it is decoded, it is also scanned as the format defines it, as an object one level below the document, as extra content (`specs/extra-content.lazyspec.md`). One is scanned once where the reference scanner's reading gives the same bytes, and where it only ends a line end later. A file the document attaches is matched by its own bytes and hashes also then, whatever `/Type` or `/Subtype` it states and whatever else refers to it, a page's `/Contents` included, and what it holds is not opened again.
- The filters are the ones the dictionary names itself or by reference, in any order of its keys. White space in hexadecimal and base-85 data is passed over, and a PNG or TIFF prediction is undone, its parameters given in place, by reference or as a real number. A filter that is null keeps its place, so that the parameters keep theirs. Where the filters are a list and the parameters are not, or the other way round, the stream is read with them as given, with one dictionary as every filter's, and with none.
- The data ends where `/Length` says when the word `endstream` follows there, and otherwise at the first `endstream` or `endobj`, without the line end before it; hexadecimal and base-85 data then ends at its own mark, whatever keyword it holds before it. One with no filter is scanned as exactly those bytes. Any white space may stand between, and before the data. The data starts at the byte after the line of `stream`. Where no length ends it from there, it is read from there to the end found, and also from each later place white space leads to that a length ends it from; where blanks other than spaces stand after `stream`, or spaces with no line end after them, it is read from after every blank and its line end, and from one byte or one line end after the spaces, too; from each of these places it is read to the end found as well, and no length settles where it ends. Each of these counts among the 16 readings, and is scanned once where white space before the data changes nothing. Of several lengths, each one `endstream` follows is read. A length settles where the data ends only if every length the document may mean was found, can be read and is followed by that word; a length that is another reference, held by no object, too large to be read or no count is not one that can be read, and one that fits only after white space is passed over does not settle it. One that fits from the byte after the line of `stream` settles it also where it fits after white space too. `endstreamendobj` without a space is that word only where neither word stands earlier in the data.
- Where no length settles it, the end found settles it if every length was found and can be read, none reaches past it, the word `endobj` follows `endstream`, and no other `endstream` comes before the next object. An end at the very start of data with no filter settles it so whatever the lengths say: some scanners' software writes a length beside a stream that holds nothing. The data up to each length that is shorter than that end, and not 0, is then an object to scan too, so that a hash of the shorter data is found; it counts among the 16 readings. Where neither settles it and the first filter meets no end of its own in the data, the scan names `damaged-structure`, and so does data a decoder leaves unread before the end, such as more than white space after the mark of data in hexadecimal, base 85, LZW or run lengths, where one word `endstream` cut short to its first three letters or more, between white space, holds nothing and counts as white space; what follows the mark at which data in Flate ends is no part of it, and stays matched as bytes of the document. Where `endobj` comes before `endstream`, or data in hexadecimal or base 85 has no mark, whatever its length says, the scan names `damaged-structure`.
- One in an encrypted PDF that opens with an empty password is deciphered first, a file the document attaches unfiltered included.
- A dictionary that gives a key twice, or by its short name too, is read by each; parameters under the short name alone are read with and without them. A compressed stream that holds nothing, or white space alone, is empty and not damaged. Two lengths that disagree name `damaged-structure`, and so do a parameter given twice, a list of an object stream's members that is interrupted where a value is sought in it, and so do a dictionary that never ends and data that is damaged as the format reads it, unless this reading is refused before it gives a byte and another one of the same stream inflates it whole. A filter or a parameter Debar does not know, or cannot find, and a prediction it does not undo name `not-built`. Nothing is named for the reference's own misreading.
- An object stream whose own reading is not certain names `damaged-structure` wherever a value, a member or an attached file is sought in it, whether or not one is found.
- What else such a stream holds is not read yet: the text of a page's content and the objects in an object stream. The scan names `not-built` for one, unless only a line end differs.
- A file is attached by any `/EF`, wherever that key stands in the document's text or in an object stream. A file the document attaches is scanned whatever `/Type` or `/Subtype` it states and whatever its filters are. Any other image but a JPEG, and any other cross-reference stream, stays as the reference scanner reads it.
- However the objects of a document overlap, refer to each other or fail to end, all reading of its text is counted against one bound that grows with its size; what is left when it is spent names `damaged-structure`, and what does not fit the memory for reading again names `container-reading`.
- A limit that refuses such a stream is named, and the rest of the document is scanned.
- `debar comparison-report` scans what the reference scanner does, unless it is given `--unproved-extra-content`.

## A PDF Stream Is Also Deciphered By The Crypt Filters It Names, After All Else Is Scanned

- In native mode, a PDF its other readings name `not-built` for a stream with a `/Crypt` filter is read once more after everything else the scan finds is scanned, all other extra content included (`specs/extra-content.lazyspec.md`). What is found then is extra content too. It only adds: every object, detection and name the other readings give stays. The PDF stays `incomplete`, naming `not-built`, also where that stream is deciphered, since programs differ in what they make of such a filter. A PDF they do not name so is not read once more.
- Such a stream is deciphered by the crypt filter its `/DecodeParms` name in the encryption's dictionary, with that filter's own method, where `/Crypt` stands among its filters, and not by the document's. One that names none, or `Identity`, is left as it is. This holds as the reference scanner reads the stream, every `/Crypt` filter of a stream with the method of the last name given, and as the format defines it, each with the parameters at its own place in the list, given in place, by reference or with escapes, several one after the other.
- The objects of an object stream with such a filter are found, as the reference scanner reads it: streams, scripts and page text, and what they say the document does.
- As the format defines it, the stream is also scanned with its `/Crypt` filters passed over, deciphered first as the document's streams are and not deciphered at all, and as the first of them leaves it before the filters that follow. Of these, one that reads the same as another is scanned once.
- One whose crypt filter the encryption does not list, or in a PDF that is not encrypted, is read as leaving the data as it is. One whose crypt filter has no method, a method of another version or one Debar does not know, is scanned with its `/Crypt` filters passed over only.
- A stream is deciphered by a crypt filter among the first 128 names that differ in the encryption's list, or, as the format defines the list, among up to 32 crypt filters. However long the list is, no stream costs more for it.
- A PDF that lies as it is in the scanned file is read again from there. Of one inside another file, such as a compressed archive, Debar holds a copy without the streams this reading has no use for, up to 1 MiB for all those of a scan together. One whose copy does not fit, or that names more than 1,024 such streams, is not read once more: what the other readings gave and named stands as it is. The copies take nothing of `spill.space`, `memory.produced-bytes` or `memory.extra-content`.

## Everything In A PDF Is Read, However Many Objects It Has

- The reference scanner reads the first 65,536 objects it finds in a PDF, the objects in object streams counted with the others. In native mode Debar reads those, then every object past them in the same way, as extra content (`specs/extra-content.lazyspec.md`): streams, scripts, page text, the objects in object streams, and what the document says it does. So it does in an encrypted PDF it opens.
- The encryption dictionary is sought among the first 65,536 objects only. A PDF that states it later, or names it only past them and away from the end of the file, is not opened: `encrypted-document` is named and the scan is not wholly scanned.
- An object may name one on the other side of that count, such as a page its content or an action its script. What it names is then scanned as if both stood before the count. So it is with a stream whose `/Length` is an object on the other side: it is read again to that length, and handed on a second time only where that may give other bytes.
- Objects past the count are held within `memory.container-reading`. Those that do not fit are not read, `container-reading` is named and the scan is not wholly scanned.
- `debar comparison-report` reads no object past the count, unless it is given `--unproved-extra-content`.
