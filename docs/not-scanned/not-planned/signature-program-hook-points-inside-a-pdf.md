# Signature-program hook points inside a PDF

- **What**: The points in the reading of a PDF at which a signature program attached to PDFs would run.
- **What Debar does instead**: The PDF is scanned as any other: its objects, streams, scripts and text are matched. The two programs the supported databases attach to these points end without effect at every point measured, so leaving them out loses no detection, and nothing is recorded for them (`architecture-overview/signature-programs.md`, "The PDF hook points are not built", proposed in [#194](https://github.com/debar-security/debar/pull/194)).
- **Why**: The only programs that exist for these points do nothing. A program that did something would be a difference a signature could observe, and no supported database holds one.
- **Status**: Not planned. Decided 2026-12-08.
