# A body with alternatives of several lengths is found where the reference scanner fails on it

- **Debar reports**: a body signature with alternatives of several lengths, such as `(8281|82)8182`, wherever the file holds the body.
- **The reference scanner reports**: for some such bodies nothing in some files that hold them, and an internal error (`Unknown metatype`) among its messages. Whether it does depends on the signature and the file.
- **Settings that matter**: none.
- **Proved by**: `acceptance/tests/random_bodies.rs`, which compares random bodies with a plain model of the signature format; no requirement covers it yet.
- **Never a false positive because**: the file holds the body as the signature describes it, and the reference scanner reports the same signature in other files that hold it.
