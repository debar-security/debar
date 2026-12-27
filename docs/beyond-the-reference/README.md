# Beyond the reference scanner

Debar loads the signature databases of each supported signature format unchanged (`PRODUCT.md`). Debar's aim is to make every detection the reference scanner makes (Constitution §1); where one of Debar's own bounds stops a scan short, it can miss one, and the file is then reported as not wholly scanned, never clean. The reference scanner's detections are a floor, not a ceiling: where it misses something because of a defect or a limit set for its own design, Debar may report more. A detection beyond the reference scanner's is never a false positive.

The pages here list every case where Debar, as it is now, reports more than the reference scanner at its pinned version for the same file, databases and settings: a detection the reference scanner does not make, or a file reported as not wholly scanned where the reference scanner reports it clean. A change that adds or removes such a case updates its page in the same pull request.

Each case is one page with the same fields, in this order:

- **Debar reports**: what Debar reports, and through which interface.
- **The reference scanner reports**: what it prints for the file at default settings.
- **Settings that matter**: the options or settings the difference depends on.
- **Proved by**: the requirement in `specs/` that proves Debar's side, or the test where no requirement covers it yet.
- **Never a false positive because**: why what Debar adds is something the reference scanner itself reports or would report, or what proof is still owed.

## Gaps

These pages have no requirement of their own yet:

- `docs/beyond-the-reference/a-body-with-alternatives-of-several-lengths-is-found-where-the-reference-scanner-fails-on-it.md`
- `docs/beyond-the-reference/a-file-identical-to-one-the-scan-work-limit-cut-short-is-still-scanned.md`
- `docs/beyond-the-reference/a-regular-expression-that-exhausts-the-reference-scanners-matching-limits-still-matches.md`
- `docs/beyond-the-reference/a-regular-expression-with-the-global-flag-that-can-match-empty-text-does-not-stop-the-scan.md`
- `docs/beyond-the-reference/an-excel-workbook-with-an-unreadable-macro-sheet-or-drawing-group-still-has-its-streams-matched.md`
- `docs/beyond-the-reference/an-ioc-file-in-an-unsigned-container-loads.md`
- `docs/beyond-the-reference/an-ioc-file-the-reference-scanner-gives-up-on-is-read-to-its-end.md`
- `docs/beyond-the-reference/inputs-that-stop-the-reference-scanner-get-a-verdict.md`

[#155](https://github.com/debar-security/debar/issues/155) lists what each needs.
