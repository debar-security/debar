# An .ioc file the reference scanner gives up on is read to its end

- **Debar reports**: a file whose hash an `.ioc` document states behind one of these: an element named `ioc` that ends inside the document's own; a byte, or a pair of bytes, that the declared encoding gives no character; a declared encoding whose name XML does not permit, such as `437`; entities 10 to 40 deep within one another; the same parameter entity used twice; a parameter entity used in a place XML does not permit.
- **The reference scanner reports**: nothing for those hashes, and for most of these documents nothing at all. It calls the file clean.
- **Settings that matter**: a database folder with such an `.ioc` file.
- **Proved by**: `what_a_document_says_beside_its_hashes_decides_which_of_them_count`, `an_encoding_that_extends_ascii_is_read_under_every_name_it_has`, `declarations_a_parameter_entity_holds_count_and_outside_ones_are_passed_over` and `an_entity_used_again_keeps_its_value_however_deep_it_stands` in `crates/clamav-signatures/tests/indicator_documents.rs`.
- **Never a false positive because**: the reference scanner reports the same detection from the same document with the one thing taken out, and the document states the hash either way.
