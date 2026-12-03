# Beyond the reference scanner

Debar loads ClamAV signature databases unchanged, and every detection ClamAV makes, Debar makes (Constitution §1). ClamAV's detections are a floor, not a ceiling: where it misses something because of a defect or a limit set for its own design, Debar may report more. A detection beyond ClamAV's is never a false positive.

This page lists every case where Debar, as it is now, reports more than ClamAV at its pinned version for the same file, databases and settings: a detection ClamAV does not make, or a file reported as not wholly scanned where ClamAV prints `OK`. A change that adds or removes such a case updates this page in the same pull request.

Each case is one `##` section with the same fields, in this order:

- **Debar reports**: what Debar reports, and through which interface.
- **ClamAV reports**: what `clamscan` and `clamd` print at default settings.
- **Settings that matter**: the options or settings the difference depends on.
- **Proved by**: the requirement in `specs/` that proves Debar's side, or the test where no requirement covers it yet.
- **Never a false positive because**: why what Debar adds is something ClamAV itself reports or would report, or what proof is still owed.

## A file a limit left partly unscanned is reported as not wholly scanned

- **Debar reports**: in native mode, a scan that detected nothing and was stopped by a limit has the verdict `NotWhollyScanned` and names each limit reached. So does a scan that failed in Debar itself, for example a read error or one of Debar's own bounds. Debar's own failures do not include damaged content: a damaged archive is reported as a fact and still ends with nothing found.
- **ClamAV reports**: `OK` with exit status 0. With `--alert-exceeds-max` (`AlertExceedsMax`) it reports `Heuristics.Limits.Exceeded.<Name> FOUND` for the first limit reached only. Some limits never alert, even with that option. These include a PE section over 1 GiB, which needs the size limits raised before such a file is scanned at all, the mail parsing limits, and the VBA module size.
- **Settings that matter**: native mode only. Compatibility mode, and the comparison report (`debar comparison-report`), give the scan ClamAV's verdict, nothing found. Any limit can cause it: the file size, the scan size, the depth, the file count, the scan time, `limits.vba-module-size`, the `limits.email-*` limits, and the largest hashed section. It can also come from Debar's own bounds, `limits.section-hash-bytes-per-object-byte`, the decoded script size and `memory.produced-bytes`. Those own bounds can also lose a detection ClamAV makes, so for them this verdict is what makes the loss visible, not a gain.
- **Proved by**: `specs/scan-limits.lazyspec.md`, "A Scan That Leaves Content Unscanned Is Never Reported As Nothing Found".
- **Never a false positive because**: it is not a detection. No signature name is reported and the verdict is not a threat class. It only says which limits left content unscanned.

## A file identical to one the scan time limit cut short is still scanned

- **Debar reports**: every file is scanned on its own, so a file is detected even when an identical file was cut short by the scan time limit earlier in the same run.
- **ClamAV reports**: it can cache a file its time limit cut short as clean. An identical file later in the same `clamscan` run, or the same `clamd` process, then prints `OK` without being scanned. It needs a file that runs past the time limit, 120 seconds by default.
- **Settings that matter**: ClamAV's scan cache is on by default (`--disable-cache`, `DisableCache`), and so is its time limit (`--max-scantime`, `MaxScanTime`). Debar keeps no clean cache.
- **Proved by**: `specs/scan-verdicts.lazyspec.md`, "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once". It proves that each file gets the result it gets when scanned alone. No requirement names the cut-short case yet.
- **Never a false positive because**: the detection is the one ClamAV makes when it scans that file first, or with `--disable-cache`.

## A regular expression that exhausts ClamAV's matching limits still matches

- **Debar reports**: the logical signature whose regular expression matches the content is detected, whatever the expression's backtracking would cost.
- **ClamAV reports**: no match for that regular expression, with nothing reported, when matching runs past its match or recursion limit. The file prints `OK` unless another signature matches.
- **Settings that matter**: ClamAV's `--pcre-match-limit` and `--pcre-recmatch-limit` (`PCREMatchLimit`, `PCRERecMatchLimit`) at their defaults.
- **Proved by**: no requirement yet. The test is `an_expression_that_exhausts_a_backtracking_engines_step_limit_still_matches` in `crates/matching/tests/plug_in_subsignatures.rs`.
- **Never a false positive because**: the expression does match the content. ClamAV makes the same detection with its match limits raised through those options.

## A regular expression with the global flag that can match empty text does not stop the scan

- **Debar reports**: an empty match counts once and matching goes on, so the rest of the file is scanned and detected as usual.
- **ClamAV reports**: it repeats the empty match at the same place until the scan time limit, then stops the whole scan. It prints `OK` unless something was found before, or `Heuristics.Limits.Exceeded.MaxScanTime` with `--alert-exceeds-max`.
- **Settings that matter**: a logical signature whose regular expression has the `g` flag and can match empty text, and ClamAV's scan time limit.
- **Proved by**: no requirement or test yet.
- **Never a false positive because**: the detections it allows are those of signatures matching content after that point, which ClamAV makes on that content when the stalling signature is not loaded. No option lifts the stall, so this kind is admitted only by a person's decision with its evidence (Constitution §1), and that decision is not yet recorded.

## An Excel workbook with an unreadable macro sheet still has its streams matched

- **Debar reports**: each stream of the workbook is matched as an object of its own, as in any OLE2 document.
- **ClamAV reports**: none of the document's streams are matched when its macro sheet's records cannot be read. The file prints `OK` unless its own bytes match.
- **Settings that matter**: OLE2 scanning and macro reading at their defaults. Debar does not read macro sheets yet, which is why its streams are still matched.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "An OLE2 Document's Streams Are Scanned As Objects Of Their Own". No requirement names this case yet.
- **Never a false positive because**: the streams are the ones ClamAV matches in a workbook whose macro sheet it can read. No option lifts the miss, so this kind is admitted only by a person's decision with its evidence (Constitution §1), and that decision is not yet recorded.

## Inputs that stop ClamAV report a verdict

- **Debar reports**: a verdict for every file, as for any other input.
- **ClamAV reports**: no result line for that file, because the process stops. One example is an `SL+n` signature on an ELF file with no sections.
- **Settings that matter**: custom databases only. No signature in the official databases does this.
- **Proved by**: no requirement names this case yet. Constitution §8 forbids Debar from aborting on any input, and every format module is fuzzed against it.
- **Never a false positive because**: no detection is added. A signature placed in a section the file does not have does not match.
