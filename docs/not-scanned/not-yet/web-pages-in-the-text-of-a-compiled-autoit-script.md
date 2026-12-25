# Web pages in the text of a compiled AutoIt script

- **What**: The views of a web page, its scripts and the files in its `data:` links, when the page stands in a member of a compiled AutoIt script and starts past the member's first 1,024 bytes.
- **What Debar does instead**: The member is matched as text, whole and in the text's own view, and nothing says that a page's views were not made (`specs/autoit-scripts.lazyspec.md`, "Text Taken From A Compiled AutoIt Script Stays Text Whatever A Full Scan Finds In It").
- **Why**: Signatures for text inside AutoIt scripts depend on it. The scanner they were written for leaves these pages out because scripts that only write a page were taken for one, so reading them as pages could make a false detection.
- **Status**: No.
