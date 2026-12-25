# Uuencoded files, encoded scripts and CryptFF files

- **What**: A uuencoded file, in base64 too, uuencoded, base64 or yEnc text in a mail message that is quoted, a script encoded by the Windows Script Encoder, and a CryptFF file. Encoded data counts wherever in a text it starts. Forms of these and of other kinds that Debar does not recognise yet are listed in [#904](https://github.com/debar-security/debar/issues/904).
- **What Debar does instead**: The file is matched as its own bytes; what it encodes is not decoded. With nothing detected, the file is reported not wholly scanned, naming `uuencoded-file`, `encoded-script` or `cryptff-file` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6 (format modules).
- **Status**: Not yet. Roadmap piece 6.
