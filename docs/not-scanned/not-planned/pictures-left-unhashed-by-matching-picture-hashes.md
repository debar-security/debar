# Pictures left unhashed by matching.picture-hashes

- **What**: Every PNG or GIF picture a loaded signature could test, when `matching.picture-hashes` is off.
- **What Debar does instead**: No picture is decoded. The pictures left are named, at any depth, in a `not-scanned` finding with `what` `fact`, `fact` `picture-fingerprint`, `cause` `setting` and `setting` `matching.picture-hashes`, so its file is not wholly scanned (`specs/picture-fingerprints.lazyspec.md`, "matching.picture-hashes Off Decodes No Picture And Names The Pictures Left").
- **Why**: Not planned: the setting exists to switch the decoders off, and what it leaves unchecked is reported.
- **Status**: Not planned. The owner kept each picture named on 2026-12-11; a setting decides it.
