# Large text and web pages, in one of their views

- **What**: The normalised text of a plain text or script larger than `limits.normalised-text-size`, 20 MiB by default, such as a large log file, and the page without tags of a web page larger than `limits.page-without-tags-size`, 8 MiB by default. Data of no known type whose first bytes could be UTF-16 text counts as text. Pages and texts only Debar finds are matched whole, whatever their size.
- **What Debar does instead**: The text's own bytes, and the page without its comments and its scripts, are matched as in a smaller file. With nothing detected, the file is reported not wholly scanned, naming the setting, and `debar scan` exits 2 (`specs/setting-bounds.lazyspec.md`; `specs/scan-results.lazyspec.md`, "A File Is Clean, Detected Or Incomplete, And Detected Wins").
- **Why**: The defaults are the bounds of the scanner whose signatures Debar supports. To have such files scanned whole, raise the setting: `limits.normalised-text-size` up to `limits.file-size` (100 MiB by default), `limits.page-without-tags-size` up to `limits.normalised-page-size` (40 MiB by default). Memory stays within `memory.produced-bytes`; the rest of the view goes to the scan's spill. The time below was measured on one arm64 machine with the official databases, as the median of seven runs of `debar scan` from start to exit:

  | File | At the default | With the setting raised | Private memory |
  | --- | --- | --- | --- |
  | log, 25 MiB | 0.44 s | 0.74 s | 1 MiB, then 21 MiB |
  | log, 100 MiB | 1.11 s | 2.98 s | 1 MiB, then 22 MiB |
  | web page, 10 MiB | 0.56 s | 0.61 s | 10 MiB, then 15 MiB |
  | web page, 40 MiB | 2.57 s | 3.30 s | 22 MiB, then 22 MiB |

- **Status**: Not scanned at the defaults; a setting decides it.
