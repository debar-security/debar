> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# RTF documents

What a scan finds inside an RTF document, as a user of the supported signature format observes it: the OLE1 objects embedded as hex in its `\objdata` destinations.

## An RTF Document's Embedded Objects Are Scanned As Objects Of Their Own

- A file is opened as RTF only when its first four bytes are `{\rt`.
- Each OLE1 object in the hex of an `\objdata` destination is an object one level below the document, typed from its bytes, in the order the objects end.
- An object whose native data, within its declared size, starts `D0 CF` is that native data; any other is read as a packaged file, and the object is the file it packages.
- A packaged object holding no file yields nothing and reports damaged structure.
- An object whose class is not `Package` and whose native data does not start `D0 CF` is read the same way, and names `not-built`, since its native data is not read as its own class.
- A detection in an object is reported on it, and the container it is tested in is the RTF document.
- When the signature databases switch RTF reading off, the document is not opened and names `rtf-document`, so with nothing detected it is not wholly scanned.
- A document holding, outside object data, a destination whose content can carry a file and is not extracted, `\pict`, `\bin`, `\datastore`, `\result`, `\datafield`, `\fontemb`, `\fontfile`, `\themedata`, `\colorschememapping`, `\objalias` or `\objsect`, or an `\objdata` word that does not start object data, names `rtf-content-outside-object-data`, so with nothing detected it is not wholly scanned; one holding only object data is not, even when such a word interrupts it.

## RTF Object Data Starts Only Where The Reference Starts It

- `\objdata` starts object data only when the byte right after it is a space, and only after an `\object` control word ended by anything but a letter or white space, anywhere earlier in the document.
- A `}` without its `{` forgets every `\object` before it.
- A following `\object` or `\objdata` word ends the object data of its group only once text has followed `\objdata `; before any text, object data stays on and the hex after the word is read.
- Control words are matched whatever their case.
- A control word whose parameter overflows is dropped, and reports damaged structure.
- A control word is read up to its 32nd letter and then dropped, and the byte after the 32nd letter is read again as after any word: `\`, `{` and `}` keep their meaning, and any other byte starts text. When that byte is a letter, a digit or `-`, the drop reports damaged structure, wherever the word falls, inside the hex of an object included, so a document holding such a word is never wholly scanned.

## RTF Object Data Is Read Through Whatever Interrupts Its Hex

- Bytes that are not hex digits are skipped, even between the two digits of one byte.
- Control words and nested groups inside object data are skipped, and the hex after them continues the same object.
- A `\'` escape is skipped and the two digits after it are read as hex.
- One `\objdata` destination may hold several objects, one after another.

## An RTF Object Cut Short Is Scanned As Far As It Goes

- An object ends at its declared size, at the `}` closing its destination, at a following `\object` or `\objdata` word, or at the end of the file.
- One ended before its declared size is, if its native data starts `D0 CF`, the bytes decoded so far, and otherwise those bytes cut to whole 8,192-byte blocks.
- A packaged file running past the end of its object is cut to whole 8,192-byte blocks, and reports damaged structure.
- Bytes a cut to whole blocks leaves out report damaged structure, so the scan is not wholly scanned.
- An object ended before its size field yields nothing.
- An object ended before its declared size reports damaged structure, unless a limit ended the reading, which is named instead.

## An RTF Object Header Is Read Only As The Reference Reads It

- An object whose class name is longer than 64 bytes yields nothing, and neither does anything after it in the same `\objdata` destination.
- The eight bytes after the class name are skipped only when the run of hex holding them, up to the next `{`, `}` or `\` or the next 8,192-byte boundary of the file, still has eight bytes to give; otherwise the rest of that run is dropped and eight bytes are skipped from the next.
- Each such drop, and a native object whose first decoded byte `D0` ends its run, reports damaged structure.
- An object declaring a native size of 0 yields nothing and names nothing.

## RTF Objects Waiting In Outer Groups Share The Room Left To Scan

- The bytes kept at once for every object not yet scanned stay within the room left to scan, plus 1 MiB, and within `limits.file-size` plus 1 MiB; whichever of the two is smaller is the bound, and what it refuses names `scan-size` or `file-size` after it.
- The record of each group opened inside object data while an object waits, and of each piece an object's bytes are kept in, is held within `memory.container-reading` instead, and never counts against the room left to scan.
- A group whose record does not fit ends the reading of the document as one past `limits.rtf-object-data-depth` does, and an object is kept as far as the pieces whose records fit; either names `container-reading`.
- The room an object's kept bytes take while it waits is not given to the objects scanned meanwhile, nor to anything inside them; one refused for want of it names the bound.
- While a packaged file handed on is scanned, the rest of the kept bytes it was read from count against the bound for everything kept beneath it, but not against the room it is itself scanned in.
- What is decoded from that file, or from anything inside it, is bounded by the room left to scan alone, so the bytes stored at once, in memory or spilled, can reach those kept bytes plus that room, at most twice the room left to scan plus 1 MiB.
- An object whose bytes were not all kept names the bound among the limits reached, with no limit alert, even when the packaged file it hands on lies within what was kept.
- A child not wholly kept is not scanned, and the scan also names any limit the child itself passes.

## RTF Object Data Nested Deeper Than Its Setting Ends The Reading

- A group opened inside object data while `limits.rtf-object-data-depth` such groups, 65,536 by default, are already open ends the reading of the document.
- The objects ended before it and the objects still open are scanned, and `rtf-object-data-depth` is named among the limits reached.
