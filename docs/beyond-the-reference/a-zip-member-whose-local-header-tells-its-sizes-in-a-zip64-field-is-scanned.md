# A ZIP member whose local header tells its sizes in a ZIP64 field is scanned

- **Debar reports**: in native mode, the detections in each ZIP member whose local header keeps its sizes in the header's ZIP64 field, as in the `.conda` packages of the conda package managers. Where such a member stops the reference scanner's search, the archive's other members are scanned too. An `extra-not-scanned` finding names the limit when the extra-content limits leave a member out. Compatibility mode and the comparison report scan none of it.
- **The reference scanner reports**: nothing for such a member: it does not read ZIP64 fields and goes past the header.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; the members are extra content (`specs/extra-content.lazyspec.md`). The comparison report leaves them out unless it is given `--unproved-extra-content`.
- **Proved by**: `specs/zip-archives.lazyspec.md`, "A ZIP Member Whose Local Header Tells Its Sizes In A ZIP64 Field Is Scanned In Native Mode".
- **Never a false positive because**: a member is read only where every program takes the same two sizes from its header, so the bytes are those they extract. The reference scanner scans the same bytes when the header tells the sizes in its own fields.
- **Admitted by**: the comparison harness's verified cause `zip-data-a-program-extracts`.
