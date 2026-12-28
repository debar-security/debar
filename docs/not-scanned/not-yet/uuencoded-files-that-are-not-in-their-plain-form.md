# Uuencoded files that are not in their plain form

- **What**: Uuencoded files and texts holding uuencoded data, in base64 too, other than a file that is one block in the plain form every program reads alike, and uuencoded, base64 or yEnc text in a mail message that is quoted. Encoded data counts wherever in a text it starts. Forms Debar does not recognise yet, of this and other kinds, are listed in [#904](https://github.com/debar-security/debar/issues/904).
- **What Debar does instead**: Outside a mail message, every block Debar decodes is scanned, and the file is named too, since programs read what is not in the plain form in more than one way. With nothing detected it is `incomplete` (`specs/uuencoded-files.lazyspec.md`, "Only A Uuencoded File In Its Plain Form Is Not Named"; `specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `uuencoded-file`
- **Why**: Not built yet. Roadmap piece 6 (format modules).
- **Status**: Not yet. Roadmap piece 6.
