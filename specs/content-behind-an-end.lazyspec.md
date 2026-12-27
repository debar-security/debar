> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Content behind an end

What a scan makes of a file that goes on where the format at its start has ended, and of a file whose first bytes pass for something it is not.

## What Stands Directly Behind The End Of An Archive Or A Document Is Scanned

- An archive, a document, a compressed file, a web page, a mail message, a program or a disk image that stands directly behind the end of a ZIP, RAR, 7z, ARJ, LHA, EGG or ALZ archive, a compiled AutoIt script, an NSIS installer, an OLE2, PDF or RTF document or a Flash file is extra content (`specs/extra-content.lazyspec.md`), scanned as an object of its own. Where Debar does not open its format there, or a limit leaves it out, it is named, as most disk images are.
- An archive is named `damaged-structure` and not scanned where the archive before it takes it for a damaged part of its own: an ARJ archive behind another with zero bytes or white space between the two, an EGG archive behind an ALZ archive, and an ALZ archive behind an EGG archive.
- Zero bytes and white space between the two are passed over, however many there are. A disk image or volume whose mark lies further on than its first byte is found where it starts.
- Behind a ZIP archive this holds both for what follows the end record and for what follows the archive's comment, whatever the comment reads as, so a comment holding a whole archive is scanned as well.
- An archive ends where its own structure says: at its end mark or end record, behind the header a 7z archive's first bytes lead to, behind the length an NSIS installer's first header states, behind the last sector an OLE2 document's allocation table says is in use, behind a PDF's last `%%EOF`, and behind the brace that closes the first group of an RTF document.
- What is found there is asked the same question about its own end, up to `limits.depth`, and so is an archive there whose files Debar opened as files of the outer one. A ZIP archive is not: what stands behind one that itself stands behind another file's end is not looked for (`docs/not-scanned/not-yet/files-behind-a-zip-archive-that-stands-behind-another-file.md`).
- A program there is searched for what it holds as a program that is a file of its own is: an installer, an archive or a disk image in it or behind it is opened. What the search of the file around it opens already is not opened a second time.
- Of each format, a program there has ten finds opened. The rest are named `object-found-past-the-recorded-count`, so a chain of programs takes work in step with its length, and `limits.extra-content-work` ends it.
- Text, and bytes in no format Debar knows, leave no finding there, nor does a file of a known format behind them. Such bytes behind a format Debar opens are matched as part of the file that holds them.

## An LHA Or Tar Archive Or A DMG Image That Starts As Another Format Is Scanned As What It Is

- An LHA archive whose first header holds by its own sum, a tar archive whose first header holds by its own checksum, and a file that ends in a DMG image's trailer are opened as such although their first bytes, or a page, program or document stored first in them, make the file types take them for something else. What they start as is opened all the same.
- So is an LHA archive whose first file is compressed by `-pm1-` or `-pm2-`, which the file types do not recognise.
- What Debar alone finds this way is extra content.
