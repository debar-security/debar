> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Archive passwords

What the passwords of a `.pwdb` database, `Name;Attributes;Storage;Password` a line, do for the encrypted members of a ZIP archive.

## An Encrypted ZIP Member A Listed Password Opens Is Scanned As Its Contents

- A stored, Deflate, Deflate64, bzip2 or imploded member in the traditional ZIP encryption is decrypted, decoded and scanned as any other member, and so is an archive inside it.
- It names nothing where the contents have the CRC-32 the archive tells of.
- It holds for a member whose sizes and CRC-32 follow its data.
- A password stored in hexadecimal, storage `1`, may be any bytes. The passwords for `ZIP` are tried before those for `ANY`, each kind from the last line read to the first.
- What entry signatures read of the member does not change.

## An Encrypted ZIP Member No Listed Password Opens Is Named

- With nothing detected the file is `incomplete`, naming `encrypted-archive-member`, as without a password database.
- So is a member decrypted to contents that do not have the CRC-32 the archive tells of: what was decrypted is scanned, and the member is named.
- A member in another encryption, such as AES, is tried with no password.

## A Password That Passes The Header's Check By Chance Hides No Other In Native Mode

- The encryption header tells a wrong password from the right one by one or two bytes. Where the first password that passes gives contents without the CRC-32 the archive tells of, `debar scan` tries the others and scans the contents that have it, as extra content (`specs/extra-content.lazyspec.md`).
- `debar comparison-report` scans what the first password that passes gives, alone, unless it is given `--unproved-extra-content`.

## Trying Passwords Is Scan Work, And What Was Not Tried Is Named

- Each password tried on each member spends work, and so does what each decrypts. A scan that has none left names `scan-work` or `extra-content-work`, so nothing is untried in silence.

## A Listed Password Is Never Shown

- No result, comparison report, account, message or log line holds a listed password, and a malformed line fails the compile naming its file and number, not its text.

## A Switch Line Against Encrypted Archives Leaves Their Members Unopened And Named

- With a line turning off `ARCHIVE` bit `0x400000`, nothing of an encrypted ZIP member is scanned. With a password database, the file names `encrypted-archive-member` with the cause `database-switch`.

## A Folder Holding Only Passwords Holds No Signature

- Its compile is refused as that of any folder in which nothing detects.
