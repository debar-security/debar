# A body is detected however many occurrences of a part follow the one in reach

- **Debar reports**: a body signature whose parts stand at a bounded distance, wherever an occurrence of each part stands at that distance from the next, however many occurrences of the earlier part, too close to the next one, come in between.
- **The reference scanner reports**: nothing for that signature when eight or more such occurrences follow the one at the right distance and that one is not the first in the file.
- **Settings that matter**: none.
- **Proved by**: `specs/pattern-detection.lazyspec.md`, "A Body Whose Parts Are A Bounded Distance Apart Is Detected From Every Occurrence Of A Part In Reach", and `acceptance/tests/random_bodies.rs`, which compares random bodies with a plain model of the signature format.
- **Never a false positive because**: the file holds every part of the body at the distances the signature asks for; the reference scanner reports the same bytes when fewer occurrences come in between.
