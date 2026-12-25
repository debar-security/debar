# Mailboxes read as one message

- **What**: What a file that begins with a mailbox line (`From ` with an address and a date) holds for a program that knows no mailboxes and takes the whole file for one message. Its parts can then differ from those of the messages in the mailbox.
- **What Debar does instead**: The file is read as a mailbox, as the supported format does: every part of every message in it is scanned or named (`specs/mail-messages.lazyspec.md`, "Every Part Of A Mail Message Is Scanned Or The Message Is Not Clean"). What only the other reading shows is not scanned, and a file with nothing detected is `clean`, which does not say so yet.
- **Why**: Not built yet ([#1020](https://github.com/debar-security/debar/issues/1020)).
- **Status**: Not yet, [#1020](https://github.com/debar-security/debar/issues/1020).
