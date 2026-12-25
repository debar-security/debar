# Large help files written by the Free Pascal tools

- **What**: The pages of a Windows help file (CHM) written by Free Pascal's `chmcmd` or `fpdoc` past the first 4 MiB of them, and past the first 10,000.
- **What Debar does instead**: The pages before are scanned. The scan is reported not wholly scanned, naming `extra-content` or `extra-content-objects`. With `memory.extra-content` and `limits.extra-content-objects` raised, every page is scanned (`docs/beyond-the-reference.md`, "What a help file holds beside its listed pages is scanned").
- **Why**: The reference scanner does not open these files, so their pages are extra content, which waits within `memory.extra-content` until the content the reference scanner scans is done.
- **Status**: Not yet. No issue. Three of the eight files of Free Pascal's own documentation are longer than the defaults allow.
