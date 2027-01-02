> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Archive passwords

What the passwords of a `.pwdb` database, `Name;Attributes;Storage;Password` a line, do for the encrypted members of a ZIP archive.

## A Password List Takes Nothing From What Is Reported Without It

- A file is scanned whole first, as without a password database. Only then, and only where that scan names `encrypted-archive-member`, is it read a second time to try the passwords, and what they open is added to the result: every detection of the first scan stays.
- The second reading has what the first left of `limits.scan-work`, `limits.scan-time` and the limits of extra content, and starts with memory and disk that the first has given back. It never ends the scan.
- A file without such a member is read once, and its result is the same with a password database as without.

## An Encrypted ZIP Member A Listed Password Opens Is Scanned As Its Contents

- A stored, Deflate, Deflate64, bzip2 or imploded member in the traditional ZIP encryption is decrypted, decoded and scanned as any other member, and so is an archive inside it.
- It holds for a member whose sizes and CRC-32 follow its data, for an archive inside another and for one behind other bytes.
- A password stored in hexadecimal, storage `1`, may be any bytes. The passwords for `ZIP` are tried before those for `ANY`, each kind from the last line read to the first.
- What entry signatures read of the member does not change.

## An Encrypted ZIP Member No Listed Password Opens Is Named

- With nothing detected the file is `incomplete`, naming `encrypted-archive-member`, as without a password database.
- So is a member decrypted to contents that do not have the CRC-32 the archive tells of: what was decrypted is scanned, and the member is named.
- A member in another encryption, such as AES, is tried with no password.

## The Name Falls Away Only For An Archive In The Plain Form Whose Every Encrypted Member Was Opened

- Every encrypted member was opened to contents that have the CRC-32 and the length told of it.
- In the plain form the first member's header starts the archive, one end record closes it and leads to the one directory, and each record of the directory leads to a header that tells the same of its member. The members, the directory and the end record follow each other with nothing between, before or behind them, and no other mark of a header or record stands outside the members' data.
- In any other archive, one behind other bytes or with sizes of eight bytes among them, the members are opened and scanned all the same, and the file still names `encrypted-archive-member`.

## A Password That Passes The Header's Check By Chance Hides No Other In Native Mode

- The encryption header tells a wrong password from the right one by one or two bytes. Where the first password that passes gives contents that do not have the CRC-32 and the length told of the member, `debar scan` tries the others and scans the contents that do, as extra content (`specs/extra-content.lazyspec.md`).
- `debar comparison-report` scans what the first password that passes gives, alone, unless it is given `--unproved-extra-content`.

## Trying Passwords Is Scan Work, And What Was Not Tried Is Named

- Each password tried on each member spends work, and so does what each decrypts. A second reading that has none left names `scan-work` or `extra-content-work`, and the member stays named, so nothing is untried in silence.
- However many records and headers tell of the same encrypted bytes, each password is tried on them once.

## A Listed Password Is Never Shown

- No result, comparison report, account, message or log line holds a listed password, and a malformed line fails the compile naming its file and number, not its text.

## A Switch Line Against Encrypted Archives Leaves Their Members Unopened And Named

- With a line turning off `ARCHIVE` bit `0x400000`, no password is tried. The file is scanned and named as without a password database.

## A Folder Holding Only Passwords Holds No Signature

- Its compile is refused as that of any folder in which nothing detects.
