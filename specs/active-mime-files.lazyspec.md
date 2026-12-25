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
- The packed data starts where the file's header says; where no zlib data starts there, where Word or Excel puts it, and else at the first place in the file's first 4 KiB where zlib data starts.
- Bytes behind the packed data are an object as well.
- The file's own bytes are matched as before, and a detection in them is reported whatever the file packs.
- What it packs is extra content (`specs/extra-content.lazyspec.md`): a limit that leaves it out is named, and a comparison report leaves it out unless given `--unproved-extra-content`.

## An ActiveMime File That Is Damaged Or Packed In Another Way Is Incomplete

- Packed data that is damaged or cut short is scanned as far as it unpacks, and `damaged-structure` is named among the limits reached.
- A file that starts `ActiveMime` with a zero byte behind it and holds no zlib data names `damaged-structure`.
- A text that starts with the word `ActiveMime` names nothing.
