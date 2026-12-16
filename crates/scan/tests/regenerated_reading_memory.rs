#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_image::Image;
use debar_scan::{
    FormatModules, LayerId, Limit, Limits, Matching, ScanReport, ScanSettings, Unobserved,
    scan_with_modules,
};
use test_container::{
    ContainerWriter, READING_STATE_LENGTH, TEST_CONTAINER_MODULE, add_body,
    test_container_image_builder,
};

const PART_BODY: &[u8] = b"REGENERATEDREADINGBODY";

fn part(number: u8) -> Vec<u8> {
    let mut part = format!("\x00\x00\x00\x00part {number} ").into_bytes();
    part.extend_from_slice(PART_BODY);
    part
}

fn scanned_within(file: &[u8], most_regenerated_reading_memory: u64) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Part", PART_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &file,
        &ScanSettings {
            matching: Matching::EveryMatch,
            limits: Limits {
                most_regenerated_reading_memory: Some(most_regenerated_reading_memory),
                most_produced_bytes_held: Some(0),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(&[&TEST_CONTAINER_MODULE]),
        &mut Unobserved,
    )
}

fn reading_memory_named(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .any(|event| event.limit == Limit::RegeneratedReadingMemory)
}

fn parts_detected(report: &ScanReport) -> usize {
    report
        .reported
        .iter()
        .filter(|reported| reported.name.starts_with("Test.Part") && reported.layer != LayerId(0))
        .count()
}

#[test]
fn a_regenerated_part_whose_reading_does_not_fit_is_not_scanned_and_names_the_limit() {
    let file = ContainerWriter::new()
        .streamed_with_a_reading_state(&part(1))
        .end()
        .finish();

    let short = scanned_within(&file, READING_STATE_LENGTH - 1);
    let exact = scanned_within(&file, READING_STATE_LENGTH);

    assert_eq!(
        (parts_detected(&short), reading_memory_named(&short)),
        (0, true),
        "{:?}",
        short.limits
    );
    assert_eq!(
        (parts_detected(&exact), reading_memory_named(&exact)),
        (1, false),
        "{:?}",
        exact.limits
    );
}

#[test]
fn a_regenerated_part_holds_its_reading_until_its_layer_pops() {
    let siblings = ContainerWriter::new()
        .streamed_with_a_reading_state(&part(1))
        .streamed_with_a_reading_state(&part(2))
        .end()
        .finish();
    let inner = ContainerWriter::new()
        .streamed_with_a_reading_state(&part(3))
        .end()
        .finish();
    let nested = ContainerWriter::new()
        .streamed_with_a_reading_state(&inner)
        .end()
        .finish();

    let siblings_within_one = scanned_within(&siblings, READING_STATE_LENGTH);
    let nested_within_one = scanned_within(&nested, READING_STATE_LENGTH);
    let nested_within_two = scanned_within(&nested, 2 * READING_STATE_LENGTH);

    assert_eq!(
        (
            parts_detected(&siblings_within_one),
            reading_memory_named(&siblings_within_one)
        ),
        (2, false),
        "the first part's reading is given back when its layer pops: {:?}",
        siblings_within_one.limits
    );
    assert_eq!(
        (
            parts_detected(&nested_within_one),
            reading_memory_named(&nested_within_one)
        ),
        (1, true),
        "the outer part's reading is held while the part inside it is read: {:?}",
        nested_within_one.limits
    );
    assert_eq!(
        (
            parts_detected(&nested_within_two),
            reading_memory_named(&nested_within_two)
        ),
        (2, false),
        "{:?}",
        nested_within_two.limits
    );
}
