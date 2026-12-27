# A regular expression with the global flag that can match empty text does not stop the scan

- **Debar reports**: the rest of the file scanned and detected as usual.
- **The reference scanner reports**: nothing found from that point on, after running to its scan work limit: `OK`, or `Heuristics.Limits.Exceeded.MaxScanTime FOUND` with `--alert-exceeds-max`, unless something was detected before.
- **Settings that matter**: a logical signature whose regular expression has the `g` flag and can match empty text, and the reference scanner's scan work limit.
- **Proved by**: no requirement or test yet (see Gaps in `docs/beyond-the-reference/README.md`).
- **Never a false positive because**: the detections are of signatures matching the file's later content as written, which the reference scanner makes on that content when the stalling signature is not loaded. No option lifts the miss, and keeping this kind is a person's decision, recorded on [#152](https://github.com/debar-security/debar/pull/152#issuecomment-7367664576). The proof of each such detection is still outstanding (Constitution §1).
