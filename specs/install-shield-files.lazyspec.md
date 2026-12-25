> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# InstallShield files

What a scan finds in the files an InstallShield installer carries, as a user of the supported signature format observes it. An installer is a program with its files after it, in one of three forms: a package, which starts with `InstallShield` and holds scrambled, compressed files; plain records, each a file's name, path, version and length before its bytes; and a setup stream, which starts with `ISSetupStream`. The records may hold a cabinet set: `data1.hdr`, which lists files, and `data1.cab`, `data2.cab` and so on, which hold them. A cabinet starts with `ISc(` and also lies on setup disks by itself.

## The Files Of An InstallShield Package Are Each Scanned As One Object

- Each file is one object one level below the package, typed from its bytes, in the order the package holds them.
- A package that follows a program is an object one level below the program.
- A package is read as one also where it starts with a cabinet's mark, `ISc(`, in place of its own.

## An InstallShield Package Is Read As Far As Its Files Go, Whatever Is Damaged

- A damaged file does not keep the files after it from being scanned, and what was unpacked of a file before its damage is scanned.
- Files beyond the count the package states are scanned in native mode.
- Whatever cannot be read is named, and the scan is not wholly scanned.
- In a package stored without compression, or a setup stream, that follows a program: an entry with no data and an unprintable name is `damaged-structure` and the files after it are scanned, while an empty file with a printable name is no damage.

## The Files That Follow An InstallShield Program Are Each Scanned As One Object

- Each file of the plain records is one object one level below the program.
- The files of a cabinet set are scanned in place of its header and its cabinets. The header and the cabinets are scanned too where a file of the set cannot be read whole.
- One installer may hold one form after another: the files of each are scanned and no damage is named.
- A record needs no path, and the last record, or the set, may end where the installer does.
- Plain records have no mark. They are read right behind the sections of a 32-bit program, and at the other places of an installer where they hold or lead to a cabinet, a package or a setup stream, or where the program holds an InstallShield setup beside them. Elsewhere they are not (`docs/not-scanned/not-planned/files-without-a-mark-behind-a-program.md`).
- An installer that lies whole within another program is read the same.
- A setup that the certificate table only claims to hold is read, and a certificate at the end of an installer is no damage.
- Only a whole certificate bounds a setup: a file that ends like the start of one is read to its end.

## The Files Of An InstallShield Cabinet Are Scanned In Native Mode As Its Format Defines

- This holds for cabinets of every version: with files compressed in chunks, compressed as one stream or stored, scrambled or not, and lying in one cabinet or cut over several.
- It holds for a cabinet that is the whole file, a member of an archive, or one of the files after a program.
- It holds for every known version, and where the start of the cabinet makes the file another type, such as a web page or a PDF.
- It holds for a file cut over the cabinets of an old edition whose tables do not mark it as cut.
- An installer of a whole set names nothing: over one volume or several, in whatever order its records hold them, and as a cabinet that holds its own tables.
- What the bytes before offset 512 are left with names nothing, and neither does a cabinet whose files all lie beside it.
- Each file is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.

## A File An InstallShield Cabinet Hides Is Scanned In Native Mode Too

- A file its tables mark as deleted is scanned, and so is data that no table lists, and a cabinet that no table names.
- So is a file whose size the tables give as zero, and one whose link to another file disagrees with it. A file linked to one with the same data is scanned once.
- Each of several files no table lists is scanned by itself.
- Where the volume says that its data starts past data no table lists, that data is found all the same, and `damaged-structure` is named.
- So is data behind the start of a cabinet whose header says that its tables lie there: tables count as tables only where the set's files were read from them, or as a copy of those.
- A compressed file right behind the tables that were read, or behind the padding after them, is found and `damaged-structure` is named, whatever length of the tables or start of the data the header states.
- Tables that a cabinet's header says run past its end are `damaged-structure`.

## The Files Of An InstallShield Setup Stream Are Scanned In Native Mode

- This holds for a setup stream, and for a package whose files are stored without compression.
- It holds wherever the installer keeps them: after the program, after its certificate table or its debug data, or where the sizes of its headers and sections add up to, which lies within its last section when its sections leave a gap.
- This holds where the certificates are longer than the certificate table says.
- Each file is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.

## What Debar Cannot Read Of An InstallShield Installer Is Named

- `missing-volume` is named where a file continues in a cabinet that is not there, or where a cabinet lies by itself without the tables that list its files. The files that lie whole in such a cabinet are scanned.
- `damaged-structure` is named where a file is cut short, does not unpack, has another length than its tables say, or where bytes among the files belong to none of them.
- This holds for a set after a program too: a volume left out, or a cabinet cut right before its last file, is `missing-volume`.
- A record after a program whose name or path holds a control character or more than 260 bytes is `damaged-structure`.
- So are a stored file whose two sizes differ, and bytes after the records of a setup that form no record.
- `installshield-installer` is named for each package that is found, and for each program that holds a package or a setup stream right behind its sections, or where the sizes of its headers, sections, certificate table and debug data add up to, also where all of its files were read: a scan does not claim that nothing else lies in such an installer. With nothing detected it is `incomplete` (`docs/not-scanned/not-yet/installshield-setups-behind-other-bytes.md`).
- An installer that keeps its files as plain records or as a cabinet set, and a cabinet that is a file of its own, are not named so.
- A cabinet or a setup stream behind other bytes of a program is not looked for, and nothing is named for it where nothing before it was read; nor for a setup stream or a package of stored files that is a file of its own, or for a package with a file of another format behind it, in no program (`docs/not-scanned/not-yet/installshield-setups-behind-other-bytes.md`).
- Damage among plain records is named only where a cabinet, a package or a setup stream, or files already read, show that they are an InstallShield installer's. One file whose name has an extension and whose version is empty or in digits shows it, and so do two files in a row.
- A damaged first record behind a program names nothing where no cabinet, package or setup stream lies behind it (`docs/not-scanned/not-planned/files-without-a-mark-behind-a-program.md`).
- A limit that leaves a file out is named.

## A File That Only Starts Like An InstallShield Cabinet Names Nothing

- This holds for text or data that starts with `ISc(` without a known version after it, however short it is, for a program followed by bytes that form no record, for a program followed by text that reads like one, and for a program followed by its symbol table.
- It holds for a program that holds text that names the marks, or a cabinet of a version no InstallShield has.
