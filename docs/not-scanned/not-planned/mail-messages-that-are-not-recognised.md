# Mail messages that are not recognised

- **What**: The encoded parts of a message that neither the databases nor Debar take for mail:
  - uuencoded text under a header that names no sender and states no encoding, such as one of `Subject` and `To` alone;
  - a uuencoded file behind a blank line or a byte-order mark, whose `begin` line is then not the first the databases look at, with no header above it;
  - a message behind a null byte, a form feed or any text that is no field;
  - one whose first field has a name that does not end within the file's first 1,024 bytes, or one holding a space or a quotation mark, and one with a later line that is no field above the first field of mail;
  - one that states an encoding no mail reader knows, or whose field does not begin with the name of one, and one whose body is not written in the encoding it states: the body is then as it is written;
  - encoded text no header of its part names, before the first boundary or within a part; no mail reader decodes it there;
  - a part behind a delimiter that names neither the boundary its section states nor the start of it, when no content field stands below it before the next empty line, or within text also decoded from quoted-printable;
  - one with a single body that is not encoded: its bytes are matched as the file's, so only a signature bound to where the body starts, to its hash or to its type misses it;
  - one the databases do type as mail, by a field such as `From` or `Subject`, whose lines end in carriage returns alone, which is read as one long line.
- **What Debar does instead**: The file is matched as its own bytes and as normalised text. Nothing in it is decoded, and nothing is recorded, so with nothing detected it is reported `clean` (`specs/mail-messages.lazyspec.md`, "A Message The Databases Do Not Type As Mail Has Its Parts Scanned As Extra Content").
- **Why**: Nothing there tells such a file from a text, a log or source code, which hold lines like these. Opening every one would name limits on files that hold no mail.
- **Status**: Not planned. Decided 2026-12-23, in the review of #845.
