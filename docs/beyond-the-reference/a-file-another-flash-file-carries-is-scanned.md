# A file another Flash file carries is scanned

- **Debar reports**: in native mode, the detections in the data of the `DefineBinaryData` tags of a Flash (SWF) file, compressed or not: another Flash file the program loads when it runs, a document, a program or an archive, opened and typed as any other file, at any depth `limits.depth` allows.
- **The reference scanner reports**: only what the bytes of the Flash file match, once it is decompressed. A file carried in it that is compressed itself is not opened.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; what Debar adds is extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves it out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/flash-files.lazyspec.md`, "A File Another Flash File Carries Is Scanned As An Object Of Its Own In Native Mode".
- **Never a false positive because**: the bytes scanned are a file as it was put into the Flash file, and they are matched as that file would be if it lay alone. The comparison harness's proof of each such detection is still outstanding (Constitution §1).
