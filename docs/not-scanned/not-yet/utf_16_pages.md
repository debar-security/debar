# UTF-16 web pages

- **What**: Web pages encoded as UTF-16.
- **What Debar does instead**: The page is matched as its own bytes; Debar does not decode it to text, so no view is made from what the page says. With nothing detected, the file is reported not wholly scanned, naming what it holds (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `utf-16-web-page`
- **Why**: Not built yet. Roadmap piece 6 lists it.
- **Status**: Not yet. Roadmap piece 6.
