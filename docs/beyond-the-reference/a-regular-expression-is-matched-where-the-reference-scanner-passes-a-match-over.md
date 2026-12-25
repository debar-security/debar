# A regular expression is matched where the reference scanner passes a match over

- **Debar reports**: the logical signature whose regular expression matches the content. One that starts with a possessive group around `.*`, such as `(.*?)++(e)`, and one that holds a `{0}` group with a branch after its first that starts with `^` or `\A`, such as `(|(^)){0}d`, match anywhere in the content. One that holds both an extended class `(?[...])` and a lookbehind, such as `(?<=(?[ [a-d] - [c] ]))x`, is loaded and matched too.
- **The reference scanner reports**: `OK` for these signatures, unless they match at the start of the content or, for the first, of a line. It refuses the third expression and with it loads no database at all.
- **Settings that matter**: none.
- **Proved by**: `specs/logical-detection.lazyspec.md`, "A Regular Expression Is Matched Where The Reference Scanner Passes A Match Over".
- **Never a false positive because**: the expression does match the content. The reference scanner makes the same detection when the expression starts with `(*NO_DOTSTAR_ANCHOR)`, and when the group repeated no times, which takes part in no match, is left out; and of the third when the class is written without an extended class, as `(?<=[abd])x`.
