> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# OneNote files

What a scan finds inside a OneNote section (`.one`), as a user of the supported signature format observes it. A section is written in one of two forms that start with the same 16 bytes: the one the desktop program keeps on a disk, and the one OneDrive and SharePoint hand out.

## The Files Embedded In A OneNote Section Are Scanned Each As One Object

- Each is one object one level below the section, typed from its bytes, and a detection in it is reported on it.
- In a section kept on a disk they are the objects that start with the mark of embedded file data, in the order they lie in, up to the first that does not fit in the file. A length above 4 GiB counts by its lower four bytes.
- In a section handed out by OneDrive or SharePoint they are the files attached to a page in an outline's own paragraphs, the last one first. A file attached more than once is scanned once, at its last place.
- A section of that second form that is not wholly as the format defines it, or whose two identities in its first 48 bytes are not the same, is searched for the first form's objects.
- When the signature databases switch the reading of SIS files off, which is the switch that OneNote reading goes by as well, the section is not opened and names `onenote-document`, so with nothing detected it is not wholly scanned. The bit of the document switches that is named for OneNote changes nothing.

## What Else A OneNote Section Holds Is Scanned In Native Mode As Extra Content

- In a section kept on a disk that is the embedded files after one that does not fit, whether a list of the section still names them or not, and everything that is neither read as a part of the section's structure nor zeros: space no list of the section names, what a list names and nothing reads, and what follows the section's own end. What a list names that starts inside an embedded file is scanned from its own start as well.
- In a section handed out by OneDrive or SharePoint that is every other file it holds: pictures, files attached to a paragraph below another, on an earlier version of a page or on none, and what follows the section's end or the properties of an object.
- In both forms it is also each value of an object that is a run of bytes, unless it is shorter than 64 bytes or a text of two-byte characters: a value none of whose characters lies above U+20FF. Those are matched as bytes of the section only.
- So it is each list of 64 bytes or more of the objects an object refers to, unless the last of the four bytes of every entry is zero, and in a section kept on a disk what an entry of a list holds beside what it refers to, under the same rule as a value. An entry is read whether the count the section states for its list takes it in or not; one the count leaves out was left behind by a save that did not end, so whatever it names is scanned, and is not damage where it is gone or written over. The mark of an embedded file without its end mark is named wherever it lies.
- An embedded file scanned above is not scanned again where the format gives it the same bytes, and zeros that fill up the file are nothing.
- A comparison report leaves it out unless given `--unproved-extra-content`, and a limit that leaves it out is named.

## A OneNote Section Whose Structure Is Damaged Is Named And Scanned As Far As It Is Read

- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned, where the section ends before its own structure does, a list or an object of it is not as the format defines it, or the data of an embedded file has no end mark where its length puts it, or an object names a file the section does not hold, or a list ends before the number of its entries that the section states or goes on in what is no next part of it, or two lists or objects claim the same bytes. An embedded file no list names claims none: space the section has used again may lie in it.
- So it is where the pages of a section share their objects so often that reading each page would take more than 4 times the length of the section and 1 MiB. Its embedded files are then scanned as extra content.
- What of an embedded file is left is scanned as extra content.
- A file that only starts with the 16 bytes of a section names `damaged-structure`.

## A OneNote Section Protected By A Password Is Named As Encrypted

- In both forms, `encrypted` is named among the limits reached, and the scan is not wholly scanned.

## A OneNote Section Whose Parts Are Handed Out In Pieces Is Named As Not Built

- OneDrive and SharePoint can hand out a large part of a section in several pieces. `not-built` is named among the limits reached, and the scan is not wholly scanned, because Debar does not join them.
- Each piece is scanned by itself as extra content.
