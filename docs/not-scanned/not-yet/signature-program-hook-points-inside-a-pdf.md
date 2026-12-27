# Signature-program hook points inside a PDF

- **What**: The points in the reading of a PDF at which a signature program attached to PDFs would run.
- **What Debar does instead**: The PDF is scanned as any other: its objects, streams, scripts and text are matched. The two programs the supported databases attach to these points end without effect at every point measured, so leaving them out loses no detection, and nothing is recorded for them (`architecture-overview/signature-programs.md`, "The PDF hook points are not built yet"). Until the points are built, a program of an operator's own attached there refuses the compile unless it is proven to do nothing (`docs/signature-databases.md`, "Not supported").
- **Why**: Not built yet.
- **Status**: Not yet. Roadmap piece 7, [#1044](https://github.com/debar-security/debar/issues/1044).
