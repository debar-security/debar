#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::io::Write as _;

use debar_image::{
    ByteSet, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_interfaces::{EffectiveSettings, GivenSettings};
use debar_platform::input::InputError;
use debar_scan::{Completion, Limit, ObjectBytes, ScanReport, ScanSettings, Unobserved, scan};
use flate2::Compression;
use flate2::write::ZlibEncoder;

const PDF_MAGIC: &[u8] = b"%PDF-";
const LARGE_MEMBER_BYTES: usize = 16 * 1024 * 1024;
const LARGE_MEMBER: u32 = 5;
const LOOKUPS: usize = 20_000;
const WORK_UNITS_A_MILLISECOND: u64 = 31_590;
const WORK_UNITS_FOR_A_BYTE_ADDED: u64 = 1;

fn pdf_image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
    });
    builder.add_type_magic(MagicTable::Files, 0, PDF_MAGIC, ObjectKind::Pdf);
    for kind in [ObjectKind::Pdf, ObjectKind::Text, ObjectKind::BinaryData] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::NotMatched,
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.finish().unwrap()
}

fn pdf_with_lengths_in_one_large_member(lookups: usize) -> Vec<u8> {
    let mut header = String::new();
    write!(header, "{LARGE_MEMBER} 0 ").unwrap();
    let mut decoded = header.clone().into_bytes();
    decoded.resize(decoded.len() + LARGE_MEMBER_BYTES, b'a');
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&decoded).unwrap();
    let data = encoder.finish().unwrap();
    let mut document = b"%PDF-1.5\n".to_vec();
    write!(
        &mut document,
        "1 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
        header.len(),
        data.len()
    )
    .unwrap();
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\n");
    for lookup in 0..lookups {
        write!(
            &mut document,
            "{} 0 obj\n<< /Length {LARGE_MEMBER} 0 R >>\nstream\nX\nendstream\nendobj\n",
            lookup + 10
        )
        .unwrap();
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn settings(given: &[(&str, String)]) -> ScanSettings<'static> {
    EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect(),
    })
    .unwrap()
    .scan_settings()
}

fn scanned(image: &Image<'_>, document: &[u8], given: &[(&str, String)]) -> ScanReport {
    scan(image, &Held(document), &settings(given), &mut Unobserved)
}

#[test]
fn lengths_read_from_one_large_object_stream_member_cost_work_linear_in_the_file() {
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let fewer = pdf_with_lengths_in_one_large_member(LOOKUPS);
    let more = pdf_with_lengths_in_one_large_member(2 * LOOKUPS);
    let added = u64::try_from(more.len() - fewer.len()).unwrap();
    for held in ["unbounded", "0B"] {
        let room = [("memory.produced-bytes", held.to_owned())];
        let fewer = scanned(&image, &fewer, &room);
        let more = scanned(&image, &more, &room);
        assert!(
            matches!(fewer.completion, Completion::Complete)
                && matches!(more.completion, Completion::Complete),
            "{held}: {:?} {:?}",
            fewer.completion,
            more.completion
        );
        let work_added = more.work_spent - fewer.work_spent;
        assert!(
            work_added <= added * WORK_UNITS_FOR_A_BYTE_ADDED,
            "{held}: {LOOKUPS} more lookups added {work_added} work units for {added} bytes"
        );
    }
}

#[test]
fn lengths_read_from_one_large_object_stream_member_stop_at_the_scan_time_limit_named() {
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let document = pdf_with_lengths_in_one_large_member(LOOKUPS);
    for held in ["unbounded", "0B"] {
        let room = ("memory.produced-bytes", held.to_owned());
        let whole = scanned(&image, &document, std::slice::from_ref(&room));
        assert!(
            matches!(whole.completion, Completion::Complete),
            "{held}: {:?}",
            whole.completion
        );
        let half = (whole.work_spent / 2 / WORK_UNITS_A_MILLISECOND).max(1);
        let stopped = scanned(
            &image,
            &document,
            &[room, ("limits.scan-time", format!("{half}ms"))],
        );
        assert!(
            stopped
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::ScanTime),
            "{held}: {half}ms of {} work units: {:?}",
            whole.work_spent,
            stopped.limits
        );
    }
}
