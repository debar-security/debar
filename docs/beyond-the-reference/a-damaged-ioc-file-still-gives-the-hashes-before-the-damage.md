# A damaged .ioc file still gives the hashes before the damage

- **Debar reports**: a file whose hash an `.ioc` document states anywhere before its first damage, under the name such a hash always has. The result also counts the lines not read in `signatures_left_out`, with `cause` `damaged`. Damage that leaves the markup clear, such as an `&` alone, an entity nobody declared, a second document in the same file, a version other than 1.0, elements more than 256 deep or a text above 10 million bytes, does not end the reading at all.
- **The reference scanner reports**: nothing for the hashes that stand up to about a thousand bytes before the damage, nor for any behind a fault of the kinds above. A document that is short, or damaged in its first line, gives it none. It warns when it loads the databases and calls the file clean.
- **Settings that matter**: a database folder with an `.ioc` file that is not well formed.
- **Proved by**: `specs/signature-databases.lazyspec.md`, "A Damaged .ioc File Is Read Up To The Damage And Every Result Says So".
- **Never a false positive because**: the reference scanner reports the same detection from the same document once the damage is mended. A hash cut short is never taken for a shorter one.
