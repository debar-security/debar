# Everything in a PDF is read, however many objects it has

- **Debar reports**: in native mode, the detections in every object of a PDF, also in those past the first 65,536: streams, scripts, page text and the objects in object streams. An object may name one on the other side of that count. Where the objects do not all fit the memory for them, the scan names `container-reading` and is not wholly scanned, never clean.
- **The reference scanner reports**: only what it finds in the first 65,536 objects, the objects in object streams counted with the others. It says nothing of the rest.
- **Settings that matter**: `memory.container-reading`, which at its default holds 262,144 objects, and `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; what stands past the count is extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves it out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/pdf-documents.lazyspec.md`, "Everything In A PDF Is Read, However Many Objects It Has".
- **Never a false positive because**: Debar reads an object past the count as it reads one before it, and the reference scanner makes the same detection in a PDF that holds the same objects and fewer others. The comparison harness has no verified cause for this case yet, so a comparison report leaves it out.
