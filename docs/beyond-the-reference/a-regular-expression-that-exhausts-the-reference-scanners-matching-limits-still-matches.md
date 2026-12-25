# A regular expression that exhausts the reference scanner's matching limits still matches

- **Debar reports**: the logical signature whose regular expression matches the content, when the expression has a form that needs no backtracking: the backtracking bounds do not apply to it, and its work counts against `limits.scan-work` like any other matching. One that needs backtracking is bounded by `limits.regular-expression-steps` and `limits.regular-expression-choices`, whose defaults, 100,000 and 2,000, are the pinned reference version 1.5.4's defaults for its match and recursion limits.
- **The reference scanner reports**: `OK` unless another signature matches, when matching that expression passes its match or recursion limit.
- **Settings that matter**: `--pcre-match-limit` and `--pcre-recmatch-limit` (`PCREMatchLimit`, `PCRERecMatchLimit`) at their defaults.
- **Proved by**: the test `an_expression_that_exhausts_a_backtracking_engines_step_limit_still_matches` in `crates/matching/tests/plug_in_subsignatures.rs`; no requirement yet (see Gaps in `docs/beyond-the-reference/README.md`).
- **Never a false positive because**: the expression does match the content. The reference scanner makes the same detection with those limits raised.
