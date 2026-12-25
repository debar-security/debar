# Uuencoded files

- **What**: Uuencoded files, in base64 too, and uuencoded, base64 or yEnc text in a mail message that is quoted. Encoded data counts wherever in a text it starts. Forms Debar does not recognise yet, of this and other kinds, are listed in [#904](https://github.com/debar-security/debar/issues/904).
- **What Debar does instead**: The file is matched as its own bytes; what it encodes is not decoded. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `uuencoded-file`
- **Why**: Not built yet. Roadmap piece 6 (format modules).
- **Status**: Not yet. Roadmap piece 6.
