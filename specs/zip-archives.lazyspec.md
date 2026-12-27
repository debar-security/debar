> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# ZIP archives

What a scan finds inside a ZIP file or an Office Open XML document (which is a ZIP file), and how each member and entry is tested, as a user of the supported signature format observes it.

## A ZIP's Members Are Scanned As Objects Of Their Own

- Each stored or deflated member is an object one level below the archive, holding the member's own bytes and typed from them.
- A detection in a member is reported on the member.
- A ZIP inside a member is opened in turn, its members one level deeper again.

## A ZIP Member Compressed With Deflate64, Bzip2 Or Implode Is Decoded And Scanned

- Each such member is an object of the bytes it decodes to.
- A deflate64 or implode member whose data ends early is the bytes decoded before the end; a bzip2 member is the blocks finished before it.
- A member whose data is corrupt, or whose bzip2 check values are wrong, is scanned only as "What A ZIP Member Decodes To Before Its Damage Is Scanned In Native Mode" says.

## What A ZIP Member Decodes To Before Its Damage Is Scanned In Native Mode

- In a file nothing else is detected in, or when every match is asked for, `debar scan` scans what a deflated member decodes to before the point where its data is corrupt, as extra content (`specs/extra-content.lazyspec.md`): the extra-content limits bound it, and what they leave out is named.
- Deflate data is corrupt where zlib refuses it, such as at a copy from before the start of the member or at a block with no code to end it. Data that only ends early is scanned as any member's.
- What a member compressed with deflate64, bzip2 or implode decodes to before its damage is extra content no comparison has proved (`specs/extra-content.lazyspec.md`), so only `debar comparison-report --unproved-extra-content` scans it.
- The member's damage is named whether or not what came before it is scanned.
- Nothing is scanned of such a member flagged as encrypted, or of a stored member, one not compressed, that holds fewer bytes than its size.
- A member found in an OLE2 document's raw bytes with its data split, because the sectors of the stream holding it lie out of order, is not decoded again when that stream's own scan scanned it.
- `debar comparison-report` scans none of it, unless it is given `--unproved-extra-content`.

## An Office Open XML Document Is Typed As Its Kind And Its Members Are Scanned

- A ZIP whose first entries name a `word/`, `xl/` or `ppt/` entry is typed as that kind of document.
- Its members are objects of their own, as a ZIP's are.

## Each ZIP Entry Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position

- The name tested is the entry's full name as stored, folders included.
- The sizes and the encryption flag tested are those the archive declares, and the position counts entries from 1.
- The container tested is the archive, of its own kind, and a detection is reported on it.

## A ZIP Entry Is Tested Against Container Signatures Wherever Its Header Is Read

- A local header the search for unlisted members finds and then refuses is still tested, by the facts it declares.
- The local header starting a ZIP found inside another file is tested with that file as the container, at position 0, whether or not the ZIP is then made an object.
- While a ZIP is typed as an Office Open XML document, each central record read is tested with any container, in a raw-only scan too.

## A ZIP Member Over The File-Size Limit Is Cut To It

- A member decoded from deflate, deflate64, bzip2 or implode that decodes to more than the file-size limit is cut to the largest multiple of 8,192 bytes within it, and its first bytes are scanned.

## A ZIP Stops Extracting At The File-Count Limit

- No more files are scanned than the file-count limit, the archive itself among them, and the members scanned are the first in the archive.

## A ZIP Inside Another File Is An Object For Each Of Its Local Headers

- Each local header after the start of a file that is not itself a ZIP makes a ZIP object of that one header and its data, holding its member.
- There are as many such objects as local headers, up to the file-count limit.

## A ZIP With A Duplicate Or Overlapping Record Has No Member Scanned

- A member listed twice in the central directory leaves every member of the archive unscanned.
- So do one to five records overlapping the record before them.

## More Than Five Overlapping ZIP Records Raise An Alert And Are Read From Their Local Headers

- Such an archive is reported as `Heuristics.Zip.OverlappingFiles`, potentially unwanted.
- Its members are then found from the local headers at the start of the archive alone.

## A Damaged ZIP Yields The Members Its Local Headers Still Hold

- With no central directory, every complete member is found from its local header.
- A member cut short by the end of the file is not scanned; the members before it are.
- A deflated member whose data is corrupt is scanned only as "What A ZIP Member Decodes To Before Its Damage Is Scanned In Native Mode" says.

## An Encrypted ZIP Member Is Scanned As The Bytes It Stores

- With no password to try, a stored member flagged as encrypted is scanned as the bytes the archive holds for it.

## A ZIP Archive Holding Content No Member Was Scanned From Is Incomplete, Naming It

- An archive with nothing detected is `incomplete`, never `clean`, when between its first byte and its end record it holds bytes that no scanned member was read from, that are no header, record or descriptor of its own, and that nothing else names. They name `bytes-in-use` with the cause `not-accounted-for`: data left in a member after its compressed stream ends, data between members, a member whose header is damaged and that the directory does not list, and data of a member said to hold none. This holds as well for an archive that stands behind other bytes, such as a program's, from its first listed member to its directory.
- An archive whose local header and directory disagree about a member's name, encryption, method or sizes names `damaged-structure`. Sizes kept in ZIP64 fields of the directory are compared as any others, and names that differ only in `/` and `\` agree.
- So does one that is not settled. An archive is settled when each end record in it that leads to a directory leads to one whole directory, its start, its length, its count and every ZIP64 end record agreeing, and one that tells of its directory in ZIP64 records leading to them and to that directory, and each member that directory lists lies where it says and is read with what it says. A member listed inside the data of another names `damaged-structure` too, and both are scanned. Members only the directory tells of are scanned as "Members Only The Directory Of A ZIP Tells Of Are Scanned In Native Mode" says.
- ZIP64 records count as told of where any program would follow them: a locator up to 64 bytes further back than its place, records whose marks are lost and whose lengths join up, and a ZIP64 end record without a locator that leads to a directory. An archive with such records is not settled, whatever its end record says.
- An end record counts wherever it lies in the file: in a comment or an extra field, between members, behind the archive, in a member's data stored or compressed, or in a part scanned on its own. It is passed over only where it and all it tells of, its ZIP64 records, its directory and each member listed there, lie in one copy that is scanned on its own: a part, a stored member, or a stretch that a Deflate or Deflate64 member holds as it stands. So an archive carried inside another is read once, where it is carried, and names nothing.
- An archive whose first header a program may pass over names `damaged-structure`, with an end record or without: one whose name goes on behind a zero byte, or whose extra field ends in the middle of a field and that has no name, a name longer than 512 bytes, or more than 512 bytes left there. Such a program looks for another place to start and may open a header that nothing else leads to. The members are scanned all the same.
- An archive whose end record and ZIP64 records, if it has any, agree that it holds no member names nothing.
- Bytes behind the end record and its comment name nothing, unless another end record there leads to a directory that does not agree, or a format Debar knows stands there (`specs/content-behind-an-end.lazyspec.md`).
- Padding of one repeated byte, an entry that holds nothing, a data descriptor with or without its mark and with sizes of four or eight bytes, and the block an Android package is signed in name nothing.
- An intact archive whose members are all scanned names nothing.
- The comparison report does not change.

## Members Only The Directory Of A ZIP Tells Of Are Scanned In Native Mode

- In a file nothing else is detected in, or when every match is asked for, `debar scan` scans each member that only the directory of a settled archive tells of, as extra content (`specs/extra-content.lazyspec.md`): one whose sizes follow its data in an archive behind other bytes, as in a Java module file, one whose header no search finds, and one that lies inside another member's extra field.
- Each such member is an object one level below the file that holds the archive, decoded as the directory says. The archive names nothing for it.
- An end record in carried data, a member's or a part's, that contradicts itself or the file names `damaged-structure`, but takes nothing from what the archive's own directory lists: those members are scanned as in a settled archive.
- `debar comparison-report` scans none of it, unless it is given `--unproved-extra-content`.

## What Any Reading Of A ZIP Extracts Is Scanned In Native Mode

- Programs do not agree on where a ZIP's directory and members lie. Some find the directory by the length its end record gives, some where it is said to start, counted from the start of the file or from its first local header, and some search on for the next record. Some take each member's place as it is listed, some move it as far as the directory was moved, and some take an end record before the last. `debar scan` reads every member as each of them does, for each end record and ZIP64 record in the file, wherever it lies.
- A member read so that was not scanned with the same start, method and length already is scanned as extra content (`specs/extra-content.lazyspec.md`): with the method and sizes its directory lists, and with those its local header gives where a program goes by them.
- A member read so that is told of as stored in fewer bytes than its size is scanned as those bytes and as what they decode to as Deflate, since that is how the reference scanner reads such a member. Data that does not decode so names nothing for it.
- A reading whose record, header and data all lie in one copy that is scanned on its own is made there alone, so an archive carried inside another costs one reading and names nothing.
- What a reading decodes to before its data is damaged is scanned. The archive names `damaged-structure` for that damage where a program that reads so writes content past it, or where the data is not Deflate. Elsewhere data that does not decode there names nothing, since no program extracts it.
- Where what an archive lists leads to nothing Debar can read, yet a program goes on, the archive names `damaged-structure`: a member the last end record's directory places outside the file, beyond its end or counted from a negative place; a ZIP64 record or directory said to lie outside it; an end record the file cuts short where unzip still takes it; and a first member that 7-Zip passes over for its long name or its method.
- An encrypted member and one of a method Debar does not decode name that, as any other member does.
- These readings take up to four times the bytes of the file and 64 KiB of directory records, and as many bytes of members' data. Where more is told of, the archive names `damaged-structure` and is not wholly scanned.
- `debar comparison-report` makes none of these readings, unless it is given `--unproved-extra-content`.

## A ZIP Member Whose Local Header Tells Its Sizes In A ZIP64 Field Is Scanned In Native Mode

- Many tools write a member's sizes in the ZIP64 field of its local header however small they are, `.conda` packages among them. The reference scanner reads no such member. `debar scan` reads each as extra content (`specs/extra-content.lazyspec.md`), in an archive of its own and in one inside another file, whether a directory lists it or not, and names nothing for it.
- That holds where every program takes the same two sizes from the header. Where the field is missing, too short or told twice with other sizes, the archive names `zip64-member-sizes`.
- Where such a member leaves the reference scanner no place to search from, so that it scans no member at all, each member is read as extra content too, those told as usual and those no directory lists. Where members told as usual overlap, the archive names `damaged-structure`.
- A header inside the data of a member read so is read with that member, not beside it. Bytes behind the end of a member's stream name `bytes-in-use`.
- One archive's members take up to four times its bytes and 64 KiB more. What is told of beyond that is named.
- `debar comparison-report` reads none of it, unless it is given `--unproved-extra-content`.

## What A Program Reads At A ZIP Mark Inside Another File Is Scanned In Native Mode

- A program may hold a ZIP mark as data of its own, with code or other data behind it. What stands there is read as the programs that open such a file read it.
- A header that states a method some program reads there is scanned as that member, as extra content, whatever its version, flags, name and sizes say, and whatever stands before it. Data that does not decode names nothing where the header does not read as one.
- Data of a method Debar does not read names `zip-member-compression-method` there, and data said to be encrypted names `encrypted-archive-member`.
- Programs do not begin an archive with a header whose name goes on behind a zero or whose extra field is damaged, nor with one whose name is longer than 16,384 bytes, unless another record follows its member. They read such a header only as the next member of an archive: right where the header before it says its member ends, or right behind the signed sizes that follow a member's data. Anywhere else it names neither a method nor an encryption, if it does not read as a header.
- A header that states another method, and whose version, flags, sizes and name do not read as those of a header, holds no member and names nothing.
- The reference scanner goes past every find in the bytes it takes such a mark to span. `debar scan` looks at each: a ZIP member there is scanned as extra content, and a cabinet, a program or another archive there names `damaged-structure`. So does a find past the count of finds acted on, as `object-found-past-the-recorded-count`.
- What is read at such marks in one file takes up to four times its bytes and 64 KiB more. What is found beyond that is named.
- The comparison report does not change.

## An Archive Found Inside Another File And Not Opened Is Named

- Where a ZIP local header, a cabinet or a Windows program is found in a file's own bytes and is not opened, the file is `incomplete` where nothing is detected. It names `damaged-structure`, `encrypted-archive-member` for a masked header and `zip64-member-sizes` for sizes kept in ZIP64 fields that programs may read in more than one way.
- This holds for a member whose sizes follow its data and that no directory of a settled archive lists, one said to hold no data and not to be empty, one whose data reaches past the end of the file, such as the last member in a volume of a split archive, a header cut short, a cabinet whose header does not read whole or that declares less than its header takes, and a program whose headers are damaged.
- So does a file of any kind holding a ZIP that is not settled, however long the comment and whatever lies behind it; one ending in an end record that lists members and leads to no directory; and the last volume of a split archive that starts inside a member.
- In the workbook stream of an old spreadsheet, where an archive's directory is not where it is said to be, a member may lie before the place its directory tells of by the header of each record the archive is continued in, four bytes or sixteen, for one record in every 8,208 bytes and one more, if no header lies at that place. In any other file, and for any other distance, the archive is not settled.
- A mark that no header follows, such as one a program holds as a constant, an entry that holds nothing, and what a part of the file scanned on its own holds name nothing here.
- Where a part of the file scanned on its own holds the end records of several ZIPs, the archives are settled in the file around it too, so none is left out because the part holds it.
- A volume of a split archive that holds only the middle of a member cannot be told from other data, and names nothing.
- The comparison report does not change.
