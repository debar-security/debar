# An RTF object refused while outer objects hold the scan room alerts its limit

- **Debar reports**: in compatibility mode with `--alert-exceeds-max`, near `--max-scan-size`, `Heuristics.Limits.Exceeded.MaxScanSize` for an RTF document when an embedded object is refused because the bytes of objects waiting in its outer groups hold the room left to scan. Debar keeps those bytes in the room so that the objects scanned meanwhile cannot spend it (`specs/rtf-documents.lazyspec.md`, "RTF Objects Waiting In Outer Groups Share The Room Left To Scan").
- **The reference scanner reports**: not yet recorded for this case.
- **Settings that matter**: `--max-scan-size` (`MaxScanSize`) and `--alert-exceeds-max` (`AlertExceedsMax`). Without `--alert-exceeds-max` the refusal names `scan-size` and adds no detection.
- **Proved by**: `specs/rtf-documents.lazyspec.md`, "RTF Objects Waiting In Outer Groups Share The Room Left To Scan", which proves the refusal and the named `scan-size` but runs without `--alert-exceeds-max`.
- **Never a false positive because**: proof is owed. A comparison case with `--alert-exceeds-max` near `--max-scan-size` has to record what the reference scanner reports for the same file. The alert is a limit notice, not a signature's detection.
