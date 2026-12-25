> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# TNEF files

What a scan finds inside a TNEF file, the `winmail.dat` that Outlook and Exchange attach to mail, as a user of the supported signature format observes it. Such a file starts with `78 9F 3E 22` and a two-byte key, and is then a row of attributes. Each belongs to the message or to an attachment, and has a tag, a type, a length, a value and the sum of the value's bytes.

## The Files Attached In A TNEF File Are Each Scanned As One Object

- A file is the data of an attachment, one object one level below the TNEF file, typed from its bytes, and a detection in it is reported on it.
- Attachments that follow each other with no attribute of the message between them give one object, their data joined.
- A file without a title is scanned only where no attribute of the message follows it.
- Where an attribute has a level that is neither the message's nor an attachment's, or a value longer than the rest of the file, no file is scanned.

## Everything Else In A TNEF File Is Scanned In Native Mode As Extra Content

- That is each attachment not scanned above as an object of its own, the bodies of the message, the texts and binary values of its properties and of its recipients', and the messages and documents embedded in its attachments, without the identifier before them.
- Compressed rich text is scanned as the text it unpacks to.
- The data and the resources of an attached file kept as MacBinary are scanned as objects of their own beside the whole file.
- A comparison report leaves it out unless given `--unproved-extra-content`.
- A limit that leaves it out is named, and the scan is not wholly scanned.

## A TNEF File That Is Not As Its Format Defines Is Named As Damaged

- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned, where an attribute is cut short, its checksum is wrong, its tag is not one the format has at that level with that type and size, a list of properties does not end where its attribute does or holds a type the format does not have, rich text is not of the length and checksum it states, an embedded object has another identifier before it than the format defines, an attached file said to be MacBinary is none or holds more than its header accounts for, or other bytes follow the last attribute.
- What such a file holds before the damage is scanned as above, and the bytes that cannot be read as the format defines are scanned as one object.
- Zeros, a line end, or zeros and then a line end after the last attribute are not damage.
- What follows an unknown identifier before an embedded object is scanned as an object of its own beside the whole value.
- Where attachments are scanned joined, damage that only the joined object shows is not named if each of them was also scanned by itself; it is named if one of them was not.
- Rich text compressed in a way the format does not define names `undecoded-compression`.

## A TNEF File In A Mail Is Opened As One Given Alone

- This holds whatever name and type the mail gives the part.

## A TNEF File Is Named As Not Scanned Where The Databases Switch Its Opening Off

- It is named `tnef-file`, and the scan is not wholly scanned.
