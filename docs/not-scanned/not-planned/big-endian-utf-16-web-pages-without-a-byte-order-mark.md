# Big-endian UTF-16 web pages without a byte-order mark

- **What**: A web page in big-endian UTF-16 that neither starts with a byte-order mark nor with `<?`, and a page in UTF-32 whose bytes stand in an order that is neither big-endian nor little-endian.
- **What Debar does instead**: The page is matched as its own bytes, and the UTF-16 page as text, with its tags and its words. No view of it as a page is made, so its scripts are not normalised. The result does not name it: nothing in the first bytes says the text is a page.
- **Why**: The scanner whose signatures Debar supports does not read these as pages either, so no signature expects them. A browser does not take such a page for one unless its server names the encoding.
- **Status**: Not planned. Decided 2026-12-23.
