# Pages of a damaged help file moved off their place

- **What**: A page of a Windows help file (CHM) whose listed place was changed by damage, so that the page's bytes lie in a stretch no listed file covers.
- **What Debar does instead**: Every byte of it is scanned, in the stretch, in the stretch joined to the page before it, and in the page after it joined to as many of the bytes before that page as the page is long, but no object starts at the page's first byte where the listing no longer says where that is. A signature that asks for an offset from the start of the page, or for the hash of the whole page, can miss it, and nothing says so (`docs/beyond-the-reference.md`, "What a help file holds beside its listed pages is scanned").
- **Why**: The format marks the start of a page only in the listing.
- **Status**: Not yet. No issue.
