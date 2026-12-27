# Uuencoded data in forms Debar does not decode

- **What**: Uuencoded data in xxencoding's alphabet, with `&`, `<` and `>` written as HTML writes them, behind a `begin` line with no mode or one that is not an octal number, or with a line longer than its count says; and uuencoded, base64 or yEnc text in a mail message that is quoted. Forms Debar does not recognise yet, of this and other kinds, are listed in [#904](https://github.com/debar-security/debar/issues/904).
- **What Debar does instead**: The text is matched as its own bytes; what it encodes is not decoded. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content"). Every other uuencoded block of a text is scanned (`specs/uuencoded-files.lazyspec.md`).
- **Named**: `uuencoded-file`
- **Why**: Not built yet. Roadmap piece 6 (format modules).
- **Status**: Not yet. Roadmap piece 6.
