# PDF streams filtered by /Crypt

- **What**: In an encrypted PDF that opens with an empty password, a stream whose filters start with `/Crypt`: one whose `/DecodeParms` names a crypt filter, and an object stream filtered by `/Crypt`.
- **What Debar does instead**: The stream is scanned as stored, and the objects of such an object stream are not found. No record is made.
- **Why**: Not built yet (#756).
- **Status**: Not yet, #756.
