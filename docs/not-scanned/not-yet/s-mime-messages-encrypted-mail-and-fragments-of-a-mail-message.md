# S/MIME messages, encrypted mail and fragments of a mail message

- **What**: The content of an `application/pkcs7-mime` part, signed or encrypted; the encrypted part of a `multipart/encrypted` section, such as PGP makes, and PGP text in a body; and a message split over several, sent as `message/partial`. A message signed beside its content (`multipart/signed`) is scanned whole.
- **What Debar does instead**: The part is scanned as the bytes its transfer encoding decodes to, and a fragment as far as it reads on its own; neither the signed content's container nor any encryption is opened, and no fragments are joined. With nothing detected, the file is reported not wholly scanned, naming `s-mime-message`, `encrypted-mail-part` or `mail-message-fragment` (`specs/mail-messages.lazyspec.md`, "Every Part Of A Mail Message Is Scanned Or The Message Is Not Clean").
- **Named**: `s-mime-message`, `mail-message-fragment`
- **Why**: Not built yet for the S/MIME container. Decrypting needs a key Debar does not have, and the other fragments are in other files.
- **Status**: Not yet for signed S/MIME messages. Roadmap piece 6.
