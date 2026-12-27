# An .ioc file in an unsigned container loads

- **Debar reports**: each file whose hash an `.ioc` document inside a `.cud` container states, as it does for a document beside the container.
- **The reference scanner reports**: nothing. It crashes while it loads such a container.
- **Settings that matter**: a database folder with a `.cud` container that holds an `.ioc` file.
- **Proved by**: `an_ioc_file_in_an_unsigned_container_loads_as_one_beside_it_does` in `crates/clamav-signatures/tests/database_files.rs`.
- **Never a false positive because**: the reference scanner reports the same detection when the document lies beside the container.
