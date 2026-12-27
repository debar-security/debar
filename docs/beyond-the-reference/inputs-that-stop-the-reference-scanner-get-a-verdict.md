# Inputs that stop the reference scanner get a verdict

- **Debar reports**: a verdict for every file, as for any other input.
- **The reference scanner reports**: no result line for the file, because it stops. One case is an `SL+n` signature scanned against an ELF file with no sections.
- **Settings that matter**: custom databases only. No signature in the official databases causes this.
- **Proved by**: no requirement yet (see Gaps in `docs/beyond-the-reference/README.md`). Constitution §8 forbids Debar from aborting on any input, and every format module is fuzzed against it.
- **Never a false positive because**: no detection is added. A signature placed in a section the file does not have does not match.
