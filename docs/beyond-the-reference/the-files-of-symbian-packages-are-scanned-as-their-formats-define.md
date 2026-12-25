# The files of Symbian packages are scanned as their formats define

- **Debar reports**: in native mode, the detections in the files of a package of Symbian 9, and in the files of a package of the older form that the reference scanner leaves unread: a package of the first version, with a header of 68 bytes, one made for several languages, one whose records or files are damaged, and one whose first bytes, or bytes further in, show the mark of another kind, such as a web page. A damaged package names `damaged-structure`, so with nothing detected it is `incomplete`.
- **The reference scanner reports**: nothing for a package of Symbian 9; of the older form, the files its reader reaches, and `OK` for the rest.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; this is extra content (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/symbian-packages.lazyspec.md`, "Files The Reference Scanner Leaves Unread Of A Symbian Package Are Scanned In Native Mode" and "The Files Of A Symbian 9 Package Are Scanned In Native Mode".
- **Never a false positive because**: the content is what the file's own encoding decodes to. Proof that the reference scanner makes each detection on that content is still owed, so a comparison report leaves it out unless given `--unproved-extra-content`.

# Gaps

Entries 2 to 6 have no requirement of their own yet. [#155](https://github.com/debar-security/debar/issues/155) lists what each needs.
