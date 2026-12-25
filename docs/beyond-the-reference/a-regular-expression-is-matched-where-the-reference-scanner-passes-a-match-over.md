# A regular expression is matched where the reference scanner passes a match over

- **Debar reports**: the logical signature whose regular expression matches the content. One that starts with a possessive group around `.*`, such as `(.*?)++(e)`, and one that holds a `{0}` group with a branch after its first that starts with `^` or `\A`, such as `(|(^)){0}d`, match anywhere in the content.
- **The reference scanner reports**: `OK` for these signatures, unless they match at the start of the content or, for the first, of a line.
- **Settings that matter**: none.
- **Proved by**: `specs/logical-detection.lazyspec.md`, "A Regular Expression Is Matched Where The Reference Scanner Passes A Match Over".
- **Never a false positive because**: the expression does match the content. The reference scanner makes the same detection when the expression starts with `(*NO_DOTSTAR_ANCHOR)`, and when the group repeated no times, which takes part in no match, is left out.
