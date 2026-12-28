# Images in a web page's style after data that does not decode

- **What**: The images in the style of a web page, or of a text in mail, that come after `url(data:…;base64,…)` data that is not padded base64 free of whitespace.
- **What Debar does instead**: As the supported format does, it ends the search of the style there and matches no later image. With nothing detected and a `data:` after the data that does not decode, the page or the message is reported not wholly scanned, naming `web-page-style-after-undecodable-data` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `web-page-style-after-undecodable-data`
- **Why**: The supported format ends its search there too, so no signature sees those images; the finding says they went unmatched.
- **Status**: Not planned. Decided 2026-12-17.
