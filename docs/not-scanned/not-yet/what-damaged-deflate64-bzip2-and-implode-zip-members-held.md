# What damaged Deflate64, bzip2 and Implode ZIP members held

- **What**: What a ZIP member compressed with Deflate64, bzip2 or Implode decodes to before the point where its data is damaged. Of a deflated member it is scanned (`docs/beyond-the-reference.md`, "What a damaged ZIP member decodes to before its damage is scanned").
- **What Debar does instead**: It is not scanned, whatever the settings, as the reference scanner does not scan it either. The scan names `damaged-structure`, so with nothing detected the file is not wholly scanned. `debar comparison-report --unproved-extra-content` scans it (`specs/extra-content.lazyspec.md`, "Extra Content No Comparison Has Proved Is Never Reported By A Scan").
- **Why**: Not built yet. A detection beyond the reference's must be one a comparison proves, and the comparison harness has no independent extractor for these yet.
- **Status**: Not yet. The comparison harness's issue 108.
