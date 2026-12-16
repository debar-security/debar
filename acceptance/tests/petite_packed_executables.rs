#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/petite_packed.rs"]
mod petite_packed;

use acceptance::{
    comparison_report_objects, compile, peak_heap_bytes_to_scan, scratch_directory, write_file,
};
use petite_packed::{Petite, Target, marked_text, section};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";
const LARGE_SECTION_BYTES: usize = 16 << 20;
const HEAP_ALLOWED_BESIDE_THE_IMAGE_AND_ITS_CHILD: u64 = 4 << 20;

fn packed(section_bytes: usize) -> Vec<u8> {
    let mut plain = marked_text();
    plain.resize(section_bytes, 0);
    let mut petite = Petite::of(vec![section(&plain, 0x1000)]);
    let memory = u32::try_from(section_bytes.next_multiple_of(0x1000)).unwrap();
    petite.targets = vec![Target::of(b".text", 0x1000, memory, vec![0; 0x200])];
    petite.bytes()
}

#[test]
fn a_petite_packed_file_is_unpacked_in_one_working_image_beside_its_unpacked_image() {
    let directory = scratch_directory("petite-image-held-once").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "petite-image-held-once").unwrap();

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
    let image_and_child = 2 * u64::try_from(LARGE_SECTION_BYTES).unwrap();
    assert!(
        with_large.saturating_sub(with_small)
            < image_and_child + HEAP_ALLOWED_BESIDE_THE_IMAGE_AND_ITS_CHILD,
        "16 MiB of section bytes are held once in the working image and once in the unpacked image, never a third time: {with_small} then {with_large}"
    );
}
