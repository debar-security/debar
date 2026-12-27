> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# ActiveMime files

What a scan finds in an ActiveMime file, the packed form in which Word, Excel and PowerPoint keep the macros and embedded objects of a page or of an XML document, often named `editdata.mso` or `oledata.mso`.

## What An ActiveMime File Packs Is Scanned In Native Mode, Wherever The File Lies

- An ActiveMime file is known by its first ten bytes, `ActiveMime`, whatever its name and whatever holds it: scanned alone, a part of a mail message or of a page archive (`.mht`), a member of an archive, or inside a document that is XML.
- What it packs is an object one level below it, typed from its bytes, so the macros of an OLE2 document packed there are scanned as those of any other.
- The file is a list of records, and the packed data of each record that holds some starts where that record says, behind the signature of signed macros, whatever the length of that signature and whatever it holds.
- Where no zlib data starts at the place a record says, whatever its kind, the first that starts in the 4 KiB behind its signature, or in the first 4 KiB of a record without one, is unpacked.
- What starts as zlib data where Word or Excel usually puts it, or else at the first such place in the file's first 4 KiB, is unpacked as well, also where the packed data of a record covers it.
- Bytes behind the packed data or behind the last record that belong to no record are an object as well, from the first of them that is no zero byte and no white space.
- The file's own bytes are matched as before, and a detection in them is reported whatever the file packs.
- What it packs is extra content (`specs/extra-content.lazyspec.md`): a limit that leaves it out is named, and a comparison report leaves it out unless given `--unproved-extra-content`.

## An ActiveMime File That Is Damaged Or Packed In Another Way Is Incomplete

- Packed data that is damaged or cut short is scanned as far as it unpacks, and `damaged-structure` is named among the limits reached.
- A file whose records do not go on to a whole last record names `damaged-structure`, so one that is cut anywhere does, and so does one with a record of the macros of Word, Excel or PowerPoint, each of which has a kind of its own, that says its data starts where no zlib data does, whatever is found in it elsewhere.
- A record of any other kind that leads to no zlib data packs nothing and names nothing: Word and PowerPoint write such records for keys and commands, embedded fonts and names, with no macros beside them.
- A text that starts with the word `ActiveMime` names nothing, for its first 4 KiB hold no zero byte.
