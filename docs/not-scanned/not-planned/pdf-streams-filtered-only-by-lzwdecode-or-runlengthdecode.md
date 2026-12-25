# PDF streams filtered only by LZWDecode or RunLengthDecode

- **What**: A PDF stream whose filters are only `LZWDecode` or `RunLengthDecode`, unless the document attaches it as a file or its object is also marked as an embedded file, page contents, a script, an open action or a launch action. Those are child objects holding the stream decoded by its filters, or its stored bytes when the first filter fails to decode, as with malformed `RunLengthDecode` data.
- **What Debar does instead**: The stream is not an object of its own and is not decoded; its stored bytes stay part of the PDF, which is matched as its own bytes. No record is made: no signature observes such a stream as an object (`specs/pdf-documents.lazyspec.md`, "A PDF's Streams Are Scanned As Their Decoded Bytes").
- **Why**: Signatures were written against objects that do not include these streams, and Debar produces the same objects (Constitution §2). Adding them would change what a signature can match, which needs a person's decision.
- **Status**: Not planned. In force as a requirement since 2026-11-28.
