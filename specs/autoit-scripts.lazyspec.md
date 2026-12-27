> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Compiled AutoIt scripts

What a scan finds inside a compiled AutoIt script (`EA05` and `EA06`), alone or in the program that carries it, as a user of the supported signature format observes it.

## A Compiled AutoIt Script's Members Are Scanned As Objects Of Their Own

- The script and each file packed with it, stored or packed, is an object one level below, holding the member's own bytes, in the archive's order.
- A detection in a member is reported on the member.
- An empty member is not an object, and neither is one that unpacks to fewer than four bytes.

## An EA06 Script Is Scanned As The Text Its Tokens Stand For

- Keywords, functions, numbers, operators and strings are written out one line to a line of the script, each followed by a space, with `$` before a variable, `@` before a macro, `.` before a property and quotes round a string.
- It is one object: the tokens themselves are not scanned.
- A string holding characters outside Latin script is written as the reference scanner writes it, and in native mode the script is scanned a second time, as extra content, with all its characters in UTF-8.

## A Compiled AutoIt Script A Windows Program Carries Is Opened

- Its members are scanned whether the script lies after the program's sections or within them.
- The same script inside a ZIP archive is opened too.

## Text Taken From A Compiled AutoIt Script Stays Text Whatever A Full Scan Finds In It

- A web page's mark past the first 1,024 bytes of a member does not make it a page: it is matched as text, with the text's own view, and tested as text against container signatures.
- A mark within those bytes makes the member a page, as anywhere else.
- This holds only for what lies directly in the script. The same text in a ZIP archive, one inside the script included, is a page.

## Members The Reference Scanner Misses Are Scanned In Native Mode

- These are the members after a packed one of fewer than four bytes, those from an EA06 member with no kind on, those of an archive whose mark is not the file's first bytes, and those of each archive that follows the last member read of another. In a program each archive is opened once, as an object of its own.
- They are extra content. The reference's report (`debar comparison-report`) leaves them out unless it is given `--unproved-extra-content`.

## A Compiled AutoIt Script Not Read Whole Is Incomplete, Naming What Was Left

- An archive with nothing detected is `incomplete`, never `clean`, and names `damaged-structure`, when a member is cut short, fails its checksum, does not unpack to its declared size, or does not say truly how it is stored; when a script's tokens cannot be read to their end; and when no script is among its members.
- So does an archive in which a member starts where the members before it do not lead: after bytes that belong to no member, inside another member's header or data, within the 16 bytes after the mark, or behind a mark of the other version. A member is known by its first four bytes and a kind of at most 299 characters.
- A file that is no program and is taken for a script by its mark, but has no member behind it, names `damaged-structure` too, and one with other bytes than padding ahead of the mark names `bytes-in-use` with the cause `not-accounted-for`: it is of another kind first of all, and may hold what nothing opened. A program that only holds the mark names nothing.
- The checksum of a `>>>AUTOIT NO CMDEXECUTE<<<` member is not judged, and neither is a difference between its two sizes.
- What a damaged member unpacks to before the damage is still scanned.
- A member packed in a way Debar does not know names `undecoded-compression`.
- An archive whose members were all scanned is `clean`, and so is a file that only holds the mark's text without a version.

## A Member Larger Than A Limit Is Left Out Alone

- A member whose stored or unpacked size is larger than `limits.file-size` is not scanned, that limit is named, and the members after it are scanned.
