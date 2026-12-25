# A file identical to one the scan work limit cut short is still scanned

- **Debar reports**: each file's own verdict and detections, as when it is scanned alone, even when an identical file earlier in the same run reached the scan work limit.
- **The reference scanner reports**: `OK` for the later file, in the same command run or the same daemon, even when that file is detected when scanned on its own. It needs a file that runs past the time limit, 120 seconds by default.
- **Settings that matter**: the reference scanner's scan cache (`--disable-cache`, `DisableCache`, on by default) and its time limit (`--max-scantime`, `MaxScanTime`).
- **Proved by**: `specs/scan-verdicts.lazyspec.md`, "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once", which covers it only in general (see Gaps in `docs/beyond-the-reference/README.md`).
- **Never a false positive because**: the detection is the one the reference scanner makes when it scans that file on its own, or with `--disable-cache`.
