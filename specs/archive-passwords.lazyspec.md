> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Archive passwords

What the passwords of a `.pwdb` database, `Name;Attributes;Storage;Password` a line, do for the encrypted members of a ZIP archive.

## An Encrypted ZIP Member A Listed Password Opens Is Scanned As Its Contents

- A stored, Deflate, Deflate64, bzip2 or imploded member in the traditional ZIP encryption is decrypted, decoded and scanned as any other member, and so is an archive inside it.
- It names nothing where the contents bear out everything the archive tells of the member ("A Member Stays Named Where Any Statement Of It Is Not Borne Out").
- It holds for a member whose sizes and CRC-32 follow its data.
- A password stored in hexadecimal, storage `1`, may be any bytes. The passwords for `ZIP` are tried before those for `ANY`, each kind from the last line read to the first.
- What entry signatures read of the member does not change.

## An Encrypted ZIP Member No Listed Password Opens Is Named

- With nothing detected the file is `incomplete`, naming `encrypted-archive-member`, as without a password database.
- So is a member decrypted to contents that do not have the CRC-32 the archive tells of: what was decrypted is scanned, and the member is named.
- A member in another encryption, such as AES, is tried with no password.

## A Member Stays Named Where Any Statement Of It Is Not Borne Out

- A member counts as opened only where what a listed password gives has the CRC-32 and the length told in its local header, in every record of the directory that tells of it ("Every Record Of The Directory That Tells Of A Member Is Compared, Wherever It Stands"), in every local header among the name and extra fields of its own, and behind its data, whichever of them a program goes by. Where one of them says otherwise, contents with the CRC-32 any of them tells are scanned, whatever length is told, and the file is `incomplete`, naming `encrypted-archive-member`.
- Each method, length and encryption the header and the directory tell of is held to that on its own.
- A header that leaves its CRC-32 and sizes to what follows the data, as its flags say, tells nothing with a zero there, nor with the time of the last change in the upper half of the CRC-32, as Info-ZIP writes it. What follows may stand with its mark or without, in sizes of four bytes or eight. A header that says they follow where nothing that fits does leaves the member named.
- A member said to be in another encryption, or with encrypted fields, in its header or in the directory, stays named, wherever the archive starts and wherever its sizes stand.

## Every Record Of The Directory That Tells Of A Member Is Compared, Wherever It Stands

- With passwords listed, each central directory record in the file is held against the encrypted member it leads to, whether or not an end record leads to that record: its CRC-32, length, method and encryption. Its place counts from the start of the file, from the first local header, or from where the last end record or the next one behind it says. Where it agrees, it changes nothing.
- Where it does not, the member stays named as in the requirement above, or the file is `incomplete`, naming `damaged-structure`.
- Beside an encrypted member, a record outside every member's data that leads to no member or is cut short, or an end record that lists members and leads to no directory, leaves the file `incomplete`, naming `damaged-structure`.
- The records are looked for once for each archive, as scan work that grows with its length. Without a password database nothing more is looked for.

## A Password That Passes The Header's Check By Chance Hides No Other In Native Mode

- The encryption header tells a wrong password from the right one by one or two bytes. Where the first password that passes gives contents that do not bear out what the archive tells of the member, `debar scan` tries the others and scans the contents that do, as extra content (`specs/extra-content.lazyspec.md`).
- `debar comparison-report` scans what the first password that passes gives, alone, unless it is given `--unproved-extra-content`.

## Trying Passwords Is Scan Work, And What Was Not Tried Is Named

- Each password tried on each member spends work, and so does what each decrypts. A scan that has none left names `scan-work` or `extra-content-work`, so nothing is untried in silence.
- However many records and headers tell of the same encrypted bytes, each password is tried on them once and decrypts them once for each method, length and encryption told, and what it gives is held against every CRC-32 and length told. A member behind them is still scanned.

## A Listed Password Is Never Shown

- No result, comparison report, account, message or log line holds a listed password, and a malformed line fails the compile naming its file and number, not its text.

## A Switch Line Against Encrypted Archives Leaves Their Members Unopened And Named

- With a line turning off `ARCHIVE` bit `0x400000`, nothing of an encrypted ZIP member is scanned. With a password database, the file names `encrypted-archive-member` with the cause `database-switch`.

## A Folder Holding Only Passwords Holds No Signature

- Its compile is refused as that of any folder in which nothing detects.
