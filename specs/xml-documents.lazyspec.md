> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Documents that are XML

What a scan finds inside a Word 2003 or Excel 2003 XML document, an HWP document saved as XML (HWPML) and an XDP package, as a user of the supported signature format observes it. Each is one XML file that holds pictures, macro projects, embedded files, scripts or whole PDFs as text.

## The Files A Word Or Excel 2003 XML Document Holds Are Scanned As Objects Of Their Own

- Each text of a `binData` element that holds base64 with a line break is one object, decoded, one level below the document, in the order of the document. A detection in it is reported on it.
- The element's name counts in any mix of capitals and small letters, with any prefix the document declares or with none.
- A comment or another element inside the element splits its text into several objects, each decoded alone. Text of white space only is none.
- A character written as a reference, such as `&#13;`, counts as that character.
- The document is read in the encoding it declares, from the end of that encoding's name on: UTF-8, ASCII, and every encoding the reference scanner reads, those of wide characters and of mainframes (EBCDIC) included. What stands in a document type, a quote or the opening of a comment included, hides nothing that follows it.

## The Binary Data And Scripts Of An HWPML Document Are Scanned As Objects Of Their Own

- The text of a `BINDATA`, `SCRIPTHEADER` or `SCRIPTSOURCE` element is one object: decoded from base64 where `Encoding` is `Base64`, and as it is written otherwise.
- `Encoding` and `Compress` count with a prefix the document declares as well, and the last of two counts.
- A script is handed on in UTF-8 where the encoding has one byte for each character, or is UTF-7 or one of wide characters. In another encoding, a script with other characters than ASCII is matched with U+FFFD in place of each of them, and `content-found-and-not-handed-on` is named.
- With `Compress` set to `true` it is inflated as well, but not where `Encoding` names something else.
- Data that is said to be compressed and inflates to nothing ends what the document is read for by the reference's rules; what follows is extra content.

## The PDFs In An XDP Package Are Scanned As Objects Of Their Own

- Each `chunk` element's base64 text is one object, decoded, where a PDF's `%PDF-` starts within its first 1,028 bytes.
- The first chunk that holds no PDF, an empty one included, ends that; what follows is extra content.

## What Else An XML Document Holds Encoded Is Scanned In Native Mode As Extra Content

- In a Word or Excel 2003 document that is the content below `styles` and `fonts`, below 20 other elements or more, in a CDATA section, without a line break, or with a prefix nothing declares, the values of `binaryData` elements and `gfxdata` attributes, and any attribute of 64 characters or more that is base64 throughout and no number in hexadecimal.
- In an HWPML document it is the content below `BODY` and the lists of styles, and data that inflates though nothing says that it is compressed.
- In an XDP package it is the chunks that hold no PDF, the chunks of one document joined, pictures, and every element that says it is base64.
- An ActiveMime file, the form in which Word and Excel keep a macro project, is scanned unpacked as well, as one level below it (`specs/active-mime-files.lazyspec.md`).
- A comparison report leaves all of it out unless given `--unproved-extra-content`, and a limit that leaves it out is named.

## An XML Document That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named

- What stands before the damage is scanned as in a whole document, but for the last few hundred bytes before it, whose content is extra content, as is all that follows the damage.
- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned.
- The same holds for a document in an encoding Debar does not know, one with an entity whose value holds an element, and one with an element inside a file's base64.
- Base64 that breaks off or holds other characters is decoded as far as it goes, and names `damaged-structure`.
- A placeholder where a file would stand, such as `${image}`, names nothing. Nor does a file that only speaks of such a document: prose, a program, or a style sheet that makes one, whose root element is another. What looks like a file in it is scanned as extra content.

## An XML Document Is Not Opened Where The Signature Databases Switch Its Reading Off

- The switches are those for XML documents of Office, for HWP documents and for PDFs, the last for XDP packages.
- The document then names `word-2003-xml-document`, `excel-2003-xml-document`, `hwp-xml-document` or `xdp-package`, so with nothing detected it is not wholly scanned.
