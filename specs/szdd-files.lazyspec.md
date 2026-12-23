> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# SZDD files

What a scan finds inside a file packed by COMPRESS.EXE, as setup disks and driver packages hold them (`SETUP.EX_`, `DRIVER.SY_`), as a user of the supported signature format observes it. Such a file has a 14-byte header: an 8-byte mark, the method, the last letter of the original name or zero, and the length of what is packed.

## An SZDD File That Keeps No Letter Of Its Name Has Its Content Scanned As One Object

- The content is one object one level below the file, typed from its bytes, and a detection in it is reported on it.
- A copy that starts before the content does gives zero bytes.
- The content ends where the packed data ends, or at the first multiple of 2,048 bytes that is not below the declared length, or at 2,048 bytes where the header declares none.
- A copy cut short by the end of the file gives nothing.

## An SZDD File Is Unpacked In Native Mode As Its Format Defines

- A file that keeps the last letter of its name is unpacked too, and so is one of the early method, `B`, whose copies count their places from two bytes earlier than those of the common method, `A`.
- The content has the length the header declares, and a copy that starts before the content does gives spaces.
- It is extra content, scanned beside the object above only where the two differ, and a comparison report leaves it out unless given `--unproved-extra-content`.
- A limit that leaves it out is named, and the scan is not wholly scanned.

## An SZDD File Whose Data Does Not End With Its Content Is Named As Damaged

- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned, where the header is cut short, the data ends before the declared length, a copy runs past it, or other bytes follow the data.
- What was unpacked before the damage is scanned.
- One byte repeated to the end of the file, such as the zeros that fill a disk's last sector, is not damage of the SZDD file itself.
- The content is scanned as each of the two readings above gives it, and what is damaged in either is named: a gzip file inside, whole as the format defines it, is named `damaged-structure` where the other reading breaks it.
- A method other than `A` and `B` names `undecoded-compression`.
- A file that only starts with the letters `SZDD`, without the rest of the mark, names nothing.

## An SZDD File Declaring More Than A Size Limit Allows Has Its Content Skipped

- The limit is reported when limit alerts are asked for.
- In native mode what the file really holds is unpacked as extra content, under the extra-content limits.
