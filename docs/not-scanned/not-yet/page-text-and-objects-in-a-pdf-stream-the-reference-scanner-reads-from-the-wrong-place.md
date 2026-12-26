# Page text and objects in a PDF stream the reference scanner reads from the wrong place

- **What**: The text of a page's content, and the objects of an object stream, where the reference scanner starts reading that stream in the wrong place or stops before its end.
- **What Debar does instead**: The stream is scanned decoded, as extra content, in native mode, but the text and the objects in it are not made objects of their own. The scan names `not-built`, so a file with nothing detected is not wholly scanned (`specs/pdf-documents.lazyspec.md`, "A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It"). Compatibility mode scans the stream as the reference scanner does.
- **Why**: Not built yet.
- **Status**: Not yet. [#842](https://github.com/debar-security/debar/issues/842).
