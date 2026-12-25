# Web pages whose normalising stops at a style's end

- **What**: The rest of a web page whose normalising stops at a `</style>` acted on fewer than 8 bytes into one of the 8,191-byte pieces the page is normalised in: its views end there, and no image in its style is matched. Otherwise each image in a page's style is matched as an object of its own unless the scan's limits refuse it, which names the limit, or data that does not decode comes before it (`docs/not-scanned/not-planned/images-in-a-web-pages-style-after-data-that-does-not-decode.md`), and a page only Debar finds is read past such a `</style>` (`specs/web-pages.lazyspec.md`, "An Image In A Web Page's Style Is Matched As An Object Of Its Own").
- **What Debar does instead**: As the supported format does, it matches the page's views up to that point and no image in the style. With nothing detected, the page is reported not wholly scanned, naming `web-page-cut-short-at-a-style-end` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `web-page-cut-short-at-a-style-end`
- **Why**: The supported format stops there too, so no signature sees what follows; the finding says it went unmatched.
- **Status**: Not planned. Decided 2026-12-17.
