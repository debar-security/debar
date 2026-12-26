# PDF image streams that are not JPEG

- **What**: A PDF image stream with neither the `DCTDecode` filter (JPEG) nor the `JBIG2Decode` filter, unless the document attaches it as a file: an attached file is scanned whatever it claims to be, in native mode. An image stream with either is a child object holding the stream decoded by the filters before the image filter, `ASCIIHexDecode` for example, and its stored bytes when none precedes it.
- **What Debar does instead**: The stream is not an object of its own; its stored bytes stay part of the PDF, which is matched as its own bytes. No record is made: no signature observes such a stream as an object (`specs/pdf-documents.lazyspec.md`, "A PDF's Streams Are Scanned As Their Decoded Bytes").
- **Why**: Debar produces the objects signatures were written against, and these are not among them (Constitution §2). Adding them needs a person's decision.
- **Status**: Not planned. In force as a requirement since 2026-11-28.
