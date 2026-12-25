# Packed data in Flash files and programs no scan names

- **What**: Four kinds of content that Debar neither opens nor recognises as left out: the compressed pixels of a Flash file's lossless pictures and other compressed picture data; a compressed file kept in a section of a program; what a 32-bit Windows program packed by a packer Debar does not know unpacks to; and the bytes of a Mach-O universal binary that belong to none of its slices.
- **What Debar does instead**: These bytes are matched as they stand, as part of the file that holds them. What they would unpack to is never looked at, and nothing says so: an otherwise complete scan with nothing detected reads `clean`.
- **Why**: Not built yet. Most such data is harmless and common, as pictures and resources are, so naming all of it would make ordinary programs and Flash files `incomplete`; each kind has to be recognised for what it is first.
- **Status**: Not yet. [#269](https://github.com/debar-security/debar/issues/269).
