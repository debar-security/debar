# A BinHex file is read as its format defines where the reference scanner leaves content unread

- **Debar reports**: in native mode, the detections in the forks that lie before damage, in a stream further down the file or after a line of text, in bytes behind the forks and in a stream whose header does not hold. A check that fails, a stream cut short and a header that does not hold name `damaged-structure`, and so does any text outside a whole stream that is neither the notice nor blank: a line of prose or a checksum beside the streams keeps the file `incomplete`, though its streams are scanned.
- **The reference scanner reports**: the forks it reads before the damage, nothing for the rest, and `OK` for a fork that fails its check.
- **Settings that matter**: `limits.extra-content-objects`, `memory.extra-content` and `limits.extra-content-work`; this is extra content (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/binhex-files.lazyspec.md`, "What The Reference Scanner Leaves Unread Of A BinHex File Is Scanned In Native Mode" and "Damage In A BinHex File Is Named".
- **Never a false positive because**: the content is what the file's own encoding decodes to. Proof that the reference scanner makes each detection on that content is still owed, so a comparison report leaves it out unless given `--unproved-extra-content`.

Gaps

Entries 2 to 6 have no requirement of their own yet. [#155](https://github.com/debar-security/debar/issues/155) lists what each needs.
