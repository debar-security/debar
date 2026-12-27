#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{FormatModule, Limit};
use debar_image::Image;
use debar_scan::{
    DEFAULT_MOST_HELD_FOR_RESULTS, FormatModules, ScanSettings, Unobserved, scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER_MODULE, test_container_image_builder};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

fn limits_and_the_objects_they_were_reached_in(room: Option<u64>) -> Vec<(Limit, u64)> {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let inner = ContainerWriter::new()
        .quiet_limit()
        .quiet_limit()
        .end()
        .finish();
    let outer = ContainerWriter::new()
        .stored(&inner)
        .stored(&inner)
        .quiet_limit()
        .quiet_limit()
        .end()
        .finish();
    let mut settings = ScanSettings::default();
    settings.limits.most_held_for_results = room;
    scan_with_modules(
        &image,
        &outer.as_slice(),
        &settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
    .limits
    .iter()
    .map(|event| (event.limit, event.layer.0))
    .collect()
}

#[test]
fn a_limit_is_told_once_for_each_object_it_was_reached_in_and_in_the_order_reached() {
    let each_once = [
        (Limit::LargestVbaModule, 1),
        (Limit::LargestVbaModule, 2),
        (Limit::LargestVbaModule, 0),
    ];

    for room in [None, Some(DEFAULT_MOST_HELD_FOR_RESULTS)] {
        assert_eq!(limits_and_the_objects_they_were_reached_in(room), each_once);
    }
}

#[test]
fn the_first_object_a_limit_was_reached_in_is_told_without_room() {
    assert_eq!(
        limits_and_the_objects_they_were_reached_in(Some(0)),
        [(Limit::LargestVbaModule, 1), (Limit::ResultsMemory, 0)]
    );
}
