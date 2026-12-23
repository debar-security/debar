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

## An InstallShield Package Is Read As Far As Its Files Go, Whatever Is Damaged

- A damaged file does not keep the files after it from being scanned, and what was unpacked of a file before its damage is scanned.
- Files beyond the count the package states are scanned in native mode.
- Whatever cannot be read is named, and the scan is not wholly scanned.

## The Files That Follow An InstallShield Program Are Each Scanned As One Object

- Each file of the plain records is one object one level below the program.
- The files of a cabinet set are scanned in place of its header and its cabinets. The header and the cabinets are scanned too where a file of the set cannot be read whole.

## The Files Of An InstallShield Cabinet Are Scanned In Native Mode As Its Format Defines

- This holds for cabinets of every version: with files compressed in chunks, compressed as one stream or stored, scrambled or not, and lying in one cabinet or cut over several.
- It holds for a cabinet that is the whole file, a member of an archive, or one of the files after a program.
- Each file is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.

## A File An InstallShield Cabinet Hides Is Scanned In Native Mode Too

- A file its tables mark as deleted is scanned, and so is data that no table lists, and a cabinet that no table names.

## The Files Of An InstallShield Setup Stream Are Scanned In Native Mode

- This holds for a setup stream, and for a package whose files are stored without compression.
- It holds wherever the installer keeps them: after the program, after its certificate table or its debug data, or where the sizes of its headers and sections add up to, which lies within its last section when its sections leave a gap.
- Each file is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.

## What Debar Cannot Read Of An InstallShield Installer Is Named

- `missing-volume` is named where a file continues in a cabinet that is not there, or where a cabinet lies by itself without the tables that list its files. The files that lie whole in such a cabinet are scanned.
- `damaged-structure` is named where a file is cut short, does not unpack, has another length than its tables say, or where bytes among the files belong to none of them.
- A limit that leaves a file out is named.

## A File That Only Starts Like An InstallShield Cabinet Names Nothing

- This holds for text or data that starts with `ISc(` without a known version after it, for a program followed by bytes that form no record, and for a program followed by its symbol table.
