> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# File typing

The type a scan reports for a file, from the file-type databases loaded with the other databases, or from the types the signature format has by default.

## A File Is Typed From Its First Bytes As The File-Type Database Says

- A file starting with a magic the database lists is reported as that magic's type; where two magics match, the one listed later wins.
- A file with no listed magic is reported as text or as binary data, by the bytes it holds.
- A pattern the database lists, found in the first 1,024 bytes of text or binary data, gives its type.
- A file a listed magic types as binary data is read for those patterns too, and for the header of a tar archive.

## Every Mark In A File's First Bytes Is Weighed In The Order It Is Found

- Each place in the first 1,024 bytes of text or binary data where a pattern the database lists is found counts again, so a type found again after another can take the type back.
- A pattern in parts that has given the type counts again only from a new first part.

## A Mark Looked For Over A Range Of Starts Types The File And Hides Nothing In It

- A file whose UDF mark starts anywhere in its first 32,768 bytes, that one included, is typed as a UDF image; one whose mark starts later is not.
- A ZIP, RAR, 7z or cabinet archive before the mark, ending or starting beside it, or after it is scanned as it is in the same file without the mark.
- Marks count in the order they start, wherever in them they are recognised, and those that start at one byte in the order the databases list them. So an archive is scanned beside a mark that starts at the byte before its own mark or at the byte after, and beside one listed after it that starts at the same byte.

## A File Typed As Never Scanned Is Matched As Data

- A file the database types as never scanned, such as an MP3 or Ogg recording or an SQLite database, is reported with that type, and is detected as other data is: by its hash, by the signatures for files of any type, pattern and logical alike, and by those for data of no other type. So is such a file inside another, by the signatures for what lies in that type of file too, one inside extra content, and one typed so by a pattern after its start.
- The signatures for one type of file, such as those for Windows programs, are not matched against it. So a web page or a script typed so is matched as data only.
- A mark after its start that would type text or other data as a web page, a script or a document changes nothing. An archive or disk image behind it is looked for as `specs/content-behind-an-end.lazyspec.md` says.
- Where one detection is asked for, a detection in such a file's own bytes is reported only when nothing else in the scanned file gives a detection or an alert.
- Matching it counts against `limits.extra-content-objects` and `limits.extra-content-work`, which are named when they leave it out, never against `limits.scan-work`, and takes nothing of `memory.extra-content`.
- One the databases list as a false positive has no detection, nor has one inside an archive they list as one.

## Files Are Typed By The Signature Format's Default Types When No Database Lists A File Magic

- With one signature alone in the folder, what it matches is detected inside a gzip, bzip2, xz, ZIP, 7z, tar, CPIO, cabinet, RAR, OLE2, RTF, PDF, mail and Flash file, as it is in a plain file.
- A folder whose file-type databases list only patterns or partition magics is typed by those and the default types together.
- A folder whose file-type databases list any file magic is typed by its databases alone.
- The compiler says when the default types are used, and so does its account.
