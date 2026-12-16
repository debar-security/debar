#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[allow(dead_code)]
#[path = "builders/fsg_packed.rs"]
mod fsg_packed;
#[allow(dead_code)]
#[path = "builders/lzma_symbols.rs"]
mod lzma_symbols;
#[allow(dead_code)]
#[path = "builders/mew_packed.rs"]
mod mew_packed;
#[allow(dead_code)]
#[path = "builders/nspack_packed.rs"]
mod nspack_packed;

use acceptance::{
    comparison_report_objects, compile, peak_heap_bytes_to_scan, scratch_directory, write_file,
};
use mew_packed::{Mew, marked_text};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";
const UNPACKED_LENGTH: u32 = 32 << 20;
const PACKED_ROOM: u32 = 16 << 20;
const PACKED_AT: u32 = 0x200;
const HEAP_ALLOWED_FOR_THE_LARGER_SECTION: u64 = 4 << 20;

fn packed(section_bytes: Option<u32>) -> Vec<u8> {
    let text = marked_text();
    let mut packed = Mew::of(&[(0, &text)]);
    packed.unpacked_length = UNPACKED_LENGTH;
    packed.packed_room = PACKED_ROOM;
    if let Some(length) = section_bytes {
        packed.packed_length = Some(length);
        packed.file_length = Some(usize::try_from(PACKED_AT + length).unwrap());
    }
    packed.bytes()
}

#[test]
fn a_mew_packed_sections_bytes_are_read_into_the_working_buffer_and_held_nowhere_else() {
    let directory = scratch_directory("mew-section-bytes-held-once").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "mew-section-bytes-held-once").unwrap();

    let few = directory.join("few-section-bytes");
    write_file(&few, &packed(None)).unwrap();
    let many = directory.join("many-section-bytes");
    write_file(&many, &packed(Some(PACKED_ROOM))).unwrap();
    for input in [&few, &many] {
        let found =
            comparison_report_objects(&compiled.image, &["--every-match"], input, &directory)
                .unwrap();
        assert_eq!(
            found.iter().filter(|object| object["depth"] == 1).count(),
            1,
            "both unpack, so no later packer holds the section's bytes: {found:?}"
        );
    }

    let with_few = peak_heap_bytes_to_scan(&compiled.image, &few, &directory).unwrap();
    let with_many = peak_heap_bytes_to_scan(&compiled.image, &many, &directory).unwrap();
    println!("peak heap with a 512-byte section: {with_few}, with a 16 MiB section: {with_many}");
    assert!(
        with_many.saturating_sub(with_few) < HEAP_ALLOWED_FOR_THE_LARGER_SECTION,
        "16 MiB of section bytes are read into the working buffer, not held beside it: {with_few} then {with_many}"
    );
}
