# What a program reads at a ZIP mark inside another file is scanned

- **Debar reports**: in native mode, the detections in what stands at a ZIP mark in the bytes of another file, read as 7-Zip reads it there, whatever version and flags the header states. It also reports the detections in ZIP members that lie in the bytes such a mark is taken to span. Other archives and programs found there are named `damaged-structure`, and the file is then `incomplete` where nothing is detected. Compatibility mode and the comparison report scan and name none of it.
- **The reference scanner reports**: nothing: it refuses such a header, or opens it and goes past every find in the bytes it spans.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; what is read is extra content (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/zip-archives.lazyspec.md`, "What A Program Reads At A ZIP Mark Inside Another File Is Scanned In Native Mode".
- **Never a false positive because**: the bytes are those a program in use writes when it opens the file, and the reference scanner scans the same bytes when that program's output is given to it.
- **Admitted by**: the comparison harness's verified cause `zip-data-a-program-extracts`.
