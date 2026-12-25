# A VBA project's text is matched with its ASCII as written

- **Debar reports**: in native mode, the detections in a VBA project's text with every ASCII byte kept as it is written, beside the text converted from the project's code page, where that conversion fails or gives an ASCII byte as another character. The backslash of a Japanese project is one.
- **The reference scanner reports**: only what the converted text matches, or, where the conversion fails, the text around a line saying so.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; the text is extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves it out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "A VBA Project's Text Is Converted From The Code Page It Names".
- **Never a false positive because**: the text is the project's own source, decompressed and normalised as the reference scanner does, and its ASCII is what the document's macros are written in. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
