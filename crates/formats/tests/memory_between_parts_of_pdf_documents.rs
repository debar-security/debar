#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;

use std::fmt::Write as _;
use std::io::Write as _;

use debar_formats::{ContentBeingScanned, Limit, PDF_DOCUMENTS};
use debar_image::ObjectKind;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use walked_between_parts::{
    Module, Walked, measured_alone, walked_with_its_accounts_within,
    walked_with_its_accounts_within_each,
};

const PDF: Module = (&PDF_DOCUMENTS, ObjectKind::Pdf, None);
const HELD_BY_ONE_READER: usize = 8192;
const INFLATER: u64 = 48 * 1024;
const LESS_THAN_AN_INFLATER: u64 = 40_000;
const FILTERS_IN_A_CHAIN: usize = 60;
const READINGS_OF_ONE_STREAM: usize = 16;

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn pdf(objects: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    let mut document = b"%PDF-1.7\n".to_vec();
    for object in objects {
        document.extend(object);
    }
    document.extend(b"trailer\n<<>>\n%%EOF\n");
    document
}

fn attached(number: usize, keys: &str, data: &[u8]) -> Vec<u8> {
    [
        format!("{number} 0 obj\n<< /Type /EmbeddedFile {keys} >>\nstream\n").as_bytes(),
        data,
        b"\nendstream\nendobj\n",
    ]
    .concat()
}

fn of_small_inflated_streams(streams: usize) -> Vec<u8> {
    pdf((1..=streams).map(|number| {
        attached(
            number,
            "/Filter /FlateDecode",
            &zlib(format!("the contents of stream {number}").as_bytes()),
        )
    }))
}

fn of_large_inflated_streams() -> Vec<u8> {
    let contents: Vec<u8> = (0u32..30_000)
        .flat_map(|line| line.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    pdf((1..=20).map(|number| attached(number, "/Filter /FlateDecode", &zlib(&contents))))
}

fn of_streams_whose_filter_an_object_stream_holds_beside(others: usize) -> Vec<u8> {
    let filler: String = (0..30_000).fold(String::new(), |filler, number| {
        filler + &format!("({number} of an object) ")
    });
    let first = "50 0 51 13 ";
    let members = format!("{first}/FlateDecode [{filler}]");
    let holder = [
        format!(
            "1 0 obj\n<< /Type /ObjStm /N 2 /First {} /Filter /FlateDecode >>\nstream\n",
            first.len()
        )
        .into_bytes(),
        zlib(members.as_bytes()),
        b"\nendstream\nendobj\n".to_vec(),
    ]
    .concat();
    let streams = (2..=20).map(|number| {
        attached(
            number,
            "/Filter 50 0 R",
            &zlib(format!("the contents of stream {number}").as_bytes()),
        )
    });
    let filters = "/FlateDecode ".repeat(FILTERS_IN_A_CHAIN);
    let others = (0..others).map(|other| {
        format!(
            "{} 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Filter [{filters}] >>\nstream\nx\nendstream\nendobj\n",
            other + 100
        )
        .into_bytes()
    });
    pdf([holder].into_iter().chain(others).chain(streams))
}

fn of_a_stream_read_in_the_most_ways() -> Vec<u8> {
    let data =
        (0..FILTERS_IN_A_CHAIN).fold(b"a file in many wrappings".to_vec(), |data, _| zlib(&data));
    let filters = "/FlateDecode ".repeat(FILTERS_IN_A_CHAIN);
    let mut stream = data;
    let mut lengths = String::new();
    for _ in 0..READINGS_OF_ONE_STREAM {
        writeln!(lengths, "7 0 obj {} endobj", stream.len()).unwrap();
        stream.extend(b"\nendstream\nmore");
    }
    pdf([
        attached(1, &format!("/Length 7 0 R /Filter [{filters}]"), &stream),
        lengths.into_bytes(),
    ])
}

fn walked(file: &[u8], most: Option<u64>) -> Walked {
    walked_with_its_accounts_within(PDF, file.to_vec(), most, ContentBeingScanned::Required)
}

#[test]
fn a_pdf_keeps_nothing_uncharged_between_two_streams() {
    let _alone = measured_alone();
    for (name, file) in [
        ("small inflated streams", of_small_inflated_streams(500)),
        ("large inflated streams", of_large_inflated_streams()),
        (
            "streams whose filter an object stream holds",
            of_streams_whose_filter_an_object_stream_holds_beside(0),
        ),
        (
            "many object streams of many filters",
            of_streams_whose_filter_an_object_stream_holds_beside(2_000),
        ),
        (
            "a stream read in many ways",
            of_a_stream_read_in_the_most_ways(),
        ),
    ] {
        let walked = walked(&file, None);
        assert!(walked.parts.len() > 1, "{name}");
        walked.holds_uncharged_at_most(HELD_BY_ONE_READER, name);
    }
}

#[test]
fn a_pdf_whose_inflater_finds_no_room_to_be_kept_hands_on_every_stream_all_the_same() {
    let _alone = measured_alone();
    let file = of_small_inflated_streams(20);
    let whole = walked(&file, None);
    assert!(whole.most_charged_to_the_reading > INFLATER);
    let without = walked(&file, Some(LESS_THAN_AN_INFLATER));
    assert_eq!(without.parts, whole.parts);
    assert_eq!(without.limits, []);
}

#[test]
fn readings_of_a_stream_that_find_no_room_to_wait_are_left_out_by_name() {
    let _alone = measured_alone();
    let file = of_a_stream_read_in_the_most_ways();
    let whole = walked(&file, None);
    assert_eq!(whole.limits, []);
    let refused = walked(&file, Some(LESS_THAN_AN_INFLATER));
    assert!(refused.parts.len() < whole.parts.len());
    assert_eq!(refused.limits, [Limit::ExtraSize]);
}

#[test]
fn an_object_stream_that_finds_no_room_to_be_known_is_never_passed_over_silently() {
    let _alone = measured_alone();
    let file = of_streams_whose_filter_an_object_stream_holds_beside(200);
    let refused = walked_with_its_accounts_within_each(
        PDF,
        file,
        [None, Some(100_000)],
        ContentBeingScanned::Required,
    );
    assert!(
        refused.limits.contains(&Limit::ExtraSize)
            && !refused.limits.contains(&Limit::RegeneratedReadingMemory),
        "{:?}",
        refused.limits
    );
}
