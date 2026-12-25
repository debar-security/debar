# PDF streams filtered by /Crypt

- **What**: In an encrypted PDF that opens with an empty password, a stream whose `/DecodeParms` names a cipher of its own other than `Identity`, and an object stream filtered by `/Crypt`.
- **What Debar does instead**: The stream is scanned as stored, and the objects of such an object stream are not found. Native mode names `not-built`. A stream whose `/Crypt` filter changes nothing is scanned decoded by its other filters (`specs/pdf-documents.lazyspec.md`, "A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It").
- **Why**: Not built yet (#756).
- **Status**: Not yet, #756.
