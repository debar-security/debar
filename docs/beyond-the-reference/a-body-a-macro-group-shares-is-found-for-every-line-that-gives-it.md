# A body a macro group shares is found for every line that gives it

- **Debar reports**: the logical signature whose macro subsignature `${minimum-maximum}group$` holds, for every group a line of an extended signature file gives the body to, and also when another line gives the same body under a name or in a subsignature. The same goes for one part of a body, such as `5e5e` in `7337*5e5e*316f`: the gaps of a body, `*` and `{n-m}`, divide it into parts.
- **The reference scanner reports**: `OK` unless another signature matches, when lines give one body, or bodies that share a part, to two groups, or to a group and to a name or a subsignature, and the macro names a group it does not count that body or part for.
- **Settings that matter**: databases of your own only. No signature in the official databases uses a macro subsignature.
- **Proved by**: "A Macro Subsignature Counts The Matches Of The Subsignature Before It That A Body Of Its Group Follows" in `specs/logical-detection.lazyspec.md`.
- **Never a false positive because**: the file holds what the signature asks for. The reference scanner makes the same detection when only the macro's own group is given the body or the part.
