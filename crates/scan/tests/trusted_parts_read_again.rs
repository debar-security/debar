#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::sync::atomic::Ordering;

use debar_image::{Category, Digest, HashPurpose, HashSignature, HashedSize, Image, Indicator};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_scan::{
    Completion, FormatModules, Limits, ScanReport, ScanSettings, Unobserved, Verdict,
    scan_with_modules,
};
use test_container::{
    ContainerWriter, MOST_READING_STATE_BYTES_HELD, READING_STATE_LENGTH, READING_STATES_MADE,
    TEST_CONTAINER_MODULE, test_container_image_builder,
};

const TRUSTED_STREAMS: u64 = 64;

fn sha256_of(bytes: &[u8]) -> Digest {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Digest::Sha256(ObjectDigests::of(bytes, need).sha256.unwrap())
}

fn trusted_stream(number: u64) -> Vec<u8> {
    format!("\x00\x00\x00\x00stream {number:04} trusted by its hash").into_bytes()
}

fn scanned_trusting_each_stream(
    each_stream_within: impl Fn(ContainerWriter, &[u8]) -> ContainerWriter,
    settings: &ScanSettings<'_>,
) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    let mut writer = ContainerWriter::new();
    for number in 0..TRUSTED_STREAMS {
        let stream = trusted_stream(number);
        for (purpose, name) in [
            (HashPurpose::WholeObjectDetection, "Test.Detected"),
            (HashPurpose::WholeObjectTrust, "Test.Trusted"),
        ] {
            builder
                .add_hash_signature(&HashSignature {
                    purpose,
                    category: Category::Malware,
                    size: HashedSize::Exactly(u32::try_from(stream.len()).unwrap()),
                    digest: sha256_of(&stream),
                    name,
                    indicator: Indicator::Strong,
                })
                .unwrap();
        }
        writer = each_stream_within(writer, &stream);
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let file = writer.end().finish();
    scan_with_modules(
        &image,
        &file.as_slice(),
        settings,
        FormatModules::new(&[&TEST_CONTAINER_MODULE]),
        &mut Unobserved,
    )
}

fn assert_every_stream_trusted_and_read_again(
    report: &ScanReport,
    reading_states_on_the_way_to_a_stream: u64,
) {
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.completion
    );
    assert_eq!(report.verdict, Verdict::NothingFound);
    assert!(
        READING_STATES_MADE.load(Ordering::Relaxed)
            >= 2 * reading_states_on_the_way_to_a_stream * TRUSTED_STREAMS,
        "each trusted stream is read when scanned and again when the scan ends"
    );
    assert_eq!(
        MOST_READING_STATE_BYTES_HELD.load(Ordering::Relaxed),
        reading_states_on_the_way_to_a_stream * READING_STATE_LENGTH
    );
}

#[test]
fn trusted_streams_kept_to_be_read_again_hold_one_reading_state_at_a_time() {
    let report = scanned_trusting_each_stream(
        ContainerWriter::streamed_with_a_reading_state,
        &ScanSettings::default(),
    );

    assert_every_stream_trusted_and_read_again(&report, 1);
}

#[test]
fn trusted_streams_regenerated_from_a_regenerated_part_hold_one_chain_of_reading_states_at_a_time()
{
    let report = scanned_trusting_each_stream(
        |writer, stream| {
            let inner = ContainerWriter::new()
                .streamed_with_a_reading_state(stream)
                .end()
                .finish();
            writer.streamed_with_a_reading_state(&inner)
        },
        &ScanSettings::default(),
    );

    assert_every_stream_trusted_and_read_again(&report, 2);
}

#[test]
fn trusted_windows_of_a_regenerated_part_hold_one_reading_state_at_a_time() {
    let report = scanned_trusting_each_stream(
        |writer, stream| {
            let inner = ContainerWriter::new().stored(stream).end().finish();
            writer.streamed_with_a_reading_state(&inner)
        },
        &ScanSettings {
            limits: Limits {
                most_produced_bytes_held: Some(1),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
    );

    assert_every_stream_trusted_and_read_again(&report, 1);
}
