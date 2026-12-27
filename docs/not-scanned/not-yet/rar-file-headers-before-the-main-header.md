# RAR file headers before the main header

- **What**: A file header, comment or service data that comes before a RAR archive's main header.
- **What Debar does instead**: It is neither tested nor scanned, as the reference scanner neither tests nor scans it, and the scan names `damaged-structure` among the limits reached, so it is not wholly scanned (`specs/rar-archives.lazyspec.md`, "Each RAR Entry Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position").
- **Why**: Not built yet. Such content could be scanned as extra content, after everything the reference finds; no issue yet.
- **Status**: Not yet.
