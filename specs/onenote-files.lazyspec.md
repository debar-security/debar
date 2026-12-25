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

- In a section handed out by OneDrive or SharePoint that is every other file it holds: pictures, files attached to a paragraph below another, on an earlier version of a page or on none, and what follows the section's end or the properties of an object. An ISO 9660 or UDF image or an HFS+ volume there begins at its own start, the zeros before its first mark included.
- It is also each value of an object that is a run of bytes, unless it is shorter than 64 bytes or a text of two-byte characters: a value none of whose characters lies above U+20FF. Those are matched as bytes of the section only.
- So it is each list of 64 bytes or more of the objects an object refers to, unless the last of the four bytes of every entry is zero.
- An embedded file scanned above is not scanned again where the format gives it the same bytes, and zeros that fill up the file are nothing.
- A comparison report leaves it out unless given `--unproved-extra-content`, and a limit that leaves it out is named.

## A OneNote Section Kept On A Disk Is Named As Not Wholly Scanned

- The files embedded in it are scanned as said above. What else it holds, such as an embedded file after one that does not fit in the file, a file taken out of the section, or a value of an object, is matched as bytes of the section only.
- So in native mode a `not-scanned` finding names `onenote-document` with the cause `not-built`, and with nothing detected the section is `incomplete`, whether it is whole, damaged or protected by a password.
- So it is with every file that starts with the 16 bytes of a section and does not say in its first 64 bytes that it is in the second form, or whose next bytes do not start as that form does.

## A OneNote Section Whose Structure Is Damaged Is Named And Scanned As Far As It Is Read

- In a section handed out by OneDrive or SharePoint `damaged-structure` is named among the limits reached, and the scan is not wholly scanned, where the section ends before its own structure does, an object of it is not as the format defines it, or an object names a file the section does not hold.
- So it is where the pages of a section share their objects so often that reading each page would take more than 4 times the length of the section and 1 MiB. Its embedded files are then scanned as extra content.
- What of the section is left is scanned as extra content.

## A OneNote Section Protected By A Password Is Named As Encrypted

- In a section handed out by OneDrive or SharePoint, `encrypted` is named among the limits reached, and the scan is not wholly scanned.

## A OneNote Section Whose Parts Are Handed Out In Pieces Is Named As Not Built

- OneDrive and SharePoint can hand out a large part of a section in several pieces. `not-built` is named among the limits reached, and the scan is not wholly scanned, because Debar does not join them.
- Each piece is scanned by itself as extra content.
