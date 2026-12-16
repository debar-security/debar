#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/fsg_packed.rs"]
mod fsg_packed;
#[allow(dead_code)]
#[path = "builders/pespin_packed.rs"]
mod pespin_packed;

use acceptance::{
    comparison_report_objects, compile, peak_heap_bytes_to_scan, scratch_directory, write_file,
};
use pespin_packed::{Spin, SpinSection, marked_text};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";
const LARGE_SECTION_BYTES: usize = 16 << 20;
const HEAP_ALLOWED_BESIDE_THE_FILE_AND_ITS_IMAGE: u64 = 4 << 20;

fn packed(section_bytes: usize) -> Vec<u8> {
    let mut section = marked_text();
    section.resize(section_bytes, 0);
    Spin::of(vec![SpinSection::keyed(&section)]).bytes()
}

#[test]
fn a_pespin_packed_file_is_held_once_while_unpacking_beside_its_unpacked_image() {
    let directory = scratch_directory("pespin-file-held-once").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "pespin-file-held-once").unwrap();

    let small = directory.join("small-section");
    write_file(&small, &packed(0x200)).unwrap();
    let large = directory.join("large-section");
    write_file(&large, &packed(LARGE_SECTION_BYTES)).unwrap();
    for input in [&small, &large] {
        let found =
            comparison_report_objects(&compiled.image, &["--every-match"], input, &directory)
                .unwrap();
        assert_eq!(
            found.iter().filter(|object| object["depth"] == 1).count(),
            1,
            "both unpack: {found:?}"
        );
    }

    let with_small = peak_heap_bytes_to_scan(&compiled.image, &small, &directory).unwrap();
    let with_large = peak_heap_bytes_to_scan(&compiled.image, &large, &directory).unwrap();
    println!(
        "peak heap with a 512-byte section: {with_small}, with a 16 MiB section: {with_large}"
    );
    let file_and_image = 2 * u64::try_from(LARGE_SECTION_BYTES).unwrap();
    assert!(
        with_large.saturating_sub(with_small)
            < file_and_image + HEAP_ALLOWED_BESIDE_THE_FILE_AND_ITS_IMAGE,
        "16 MiB of section bytes are held once in the working copy of the file and once in the unpacked image, never a third time: {with_small} then {with_large}"
    );
}
