#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::path::Path;

use debar_image::Image;
use debar_platform::threads::ThreadCount;
use debar_scan::{
    Completion, DeepestLevel, FormatModules, Limit, ProcessSpill, ScanFailure, ScanReport,
    ScanSettings, SpillOfTheProcess, Unobserved, scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER_MODULE, test_container_image_builder};

const STORE_CHUNK_BYTES: u64 = 128 * 1024;
const PRODUCED_PART_BYTES: usize = 60_000;

fn scanned_with_a_spill_that_fails(deepest_level: DeepestLevel) -> ScanReport {
    let spill = ProcessSpill::in_directory(
        Path::new("/nonexistent/debar-depth-refusal-before-spill"),
        ThreadCount::ONE,
    );
    let mut produced = b"\x00\x00\x00\x00produced part ".to_vec();
    produced.resize(PRODUCED_PART_BYTES, b'p');
    let file = ContainerWriter::new()
        .kept_until_the_end(b'k', 3 * STORE_CHUNK_BYTES + 4096)
        .produced(&produced)
        .end()
        .finish();
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        spill: SpillOfTheProcess(&spill),
        ..ScanSettings::default()
    };
    settings.limits.most_produced_bytes_held = Some(2 * STORE_CHUNK_BYTES);
    settings.limits.deepest_level = deepest_level;
    scan_with_modules(
        &image,
        &file.as_slice(),
        &settings,
        FormatModules::new(&[&TEST_CONTAINER_MODULE]),
        &mut Unobserved,
    )
}

#[test]
fn a_produced_part_the_depth_limit_refuses_is_refused_before_the_store_makes_room_for_it() {
    let within_the_depth = scanned_with_a_spill_that_fails(DeepestLevel::new(1).unwrap());
    let past_the_depth = scanned_with_a_spill_that_fails(DeepestLevel::new(0).unwrap());

    assert!(
        matches!(
            within_the_depth.completion,
            Completion::Incomplete(ScanFailure::Store(_))
        ),
        "making room for the part needs the spill, which fails: {:?}",
        within_the_depth.completion
    );
    assert!(
        !matches!(past_the_depth.completion, Completion::Incomplete(_)),
        "the depth limit refuses the part before the store is asked for room: {:?}",
        past_the_depth.completion
    );
    assert!(
        past_the_depth
            .limits
            .iter()
            .any(|event| event.limit == Limit::DeepestLevel),
        "{:?}",
        past_the_depth.limits
    );
}
