# VBA projects in a code page Debar does not decode

- **What**: The project text of a VBA project whose code page is none Debar decodes: a number that names no code page or a Macintosh code page other than Roman. A project that names code page 0 is among them only when it holds a byte above 127.
- **What Debar does instead**: The project is written out and matched with its bytes as they are stored, so its ASCII is matched and the rest is not decoded. With nothing detected, the file is reported not wholly scanned, naming `vba-project-code-page` (`specs/ole2-documents.lazyspec.md`, "A VBA Project's Text Is Converted From The Code Page It Names").
- **Named**: `vba-project-code-page`
- **Why**: Signatures are written against decoded text, and the scanner whose signatures Debar supports decodes none of these either.
- **Status**: Not yet. No issue.
