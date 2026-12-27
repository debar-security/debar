# Links the check of a message's links passes over

- **What**: The links in mail that Debar does not check against the lists of monitored and allowed addresses (`.pdb`, `.gdb` and `.wdb` files): those in an attachment, in a page or document outside mail, and in a text part larger than the scanner the lists were written for checks. Also three options of that scanner: `PhishingScanURLs`, which turns its check off, and `AlertPhishingSSLMismatch` and `AlertPhishingCloak`, which report two disguises whatever domain the link shows.
- **What Debar does instead**: The message and its parts are matched against every other signature, and the result does not say that such links were not checked. The check is always on when the databases monitor an address, and makes the same reports as that scanner does with those options at their defaults (`specs/links-in-mail.lazyspec.md`).
- **Why**: The lists are written and tested against what their scanner checks. A wider check would report ordinary mail, and no comparison has proved such reports (Constitution §1).
- **Status**: Not planned. Decided 2026-12-23.
