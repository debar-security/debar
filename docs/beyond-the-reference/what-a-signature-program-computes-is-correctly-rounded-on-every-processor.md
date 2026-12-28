# What a signature program computes is correctly rounded on every processor

- **Debar reports**: what a signature program detects from an exponential above 2^32, or from a power with a small negative exponent that lands exactly on a half, with the correctly rounded number, the same on every processor.
- **The reference scanner reports**: the same for nearly every such number. For a few in a million at most, its number is one off, and which ones depends on the processor it runs on, so a program that compares with that exact number can detect there what it does not detect here, or the other way round.
- **Settings that matter**: a database holding a program that does so, and `matching.unsigned-programs` for programs outside a publisher's signed containers. The supported databases hold no such program.
- **Proved by**: `specs/signature-programs.lazyspec.md`, "A Signature Program's Small Computations Answer Alike On Every Processor".
- **Never a false positive because**: the detection is of the program's own signature, made on the number its computation has.
