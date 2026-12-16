#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/aspack_packed.rs"]
mod aspack_packed;

use acceptance::{
    comparison_report_objects, compile, peak_heap_bytes_to_scan, scratch_directory, write_file,
};
use aspack_packed::one_long_block;

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";
const SMALL_BLOCK_BYTES: u32 = 0x1000;
const LARGE_BLOCK_BYTES: u32 = 16 << 20;
const HEAP_ALLOWED_BESIDE_TWO_COPIES: u64 = 4 << 20;

#[test]
fn an_aspack_block_is_held_at_most_twice_while_unpacking() {
    let directory = scratch_directory("aspack-block-held-twice").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "aspack-block-held-twice").unwrap();

    let small = directory.join("small-block");
    write_file(&small, &one_long_block(SMALL_BLOCK_BYTES)).unwrap();
    let large = directory.join("large-block");
    write_file(&large, &one_long_block(LARGE_BLOCK_BYTES)).unwrap();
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
    println!("peak heap with a 4 KiB block: {with_small}, with a 16 MiB block: {with_large}");
    let two_copies = 2 * u64::from(LARGE_BLOCK_BYTES);
    assert!(
        with_large.saturating_sub(with_small) < two_copies + HEAP_ALLOWED_BESIDE_TWO_COPIES,
        "16 MiB of block bytes are held in the image beside either the block's copy or the unpacked image, never a third time: {with_small} then {with_large}"
    );
}
