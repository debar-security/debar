#![forbid(unsafe_code)]

use std::io::Write as _;

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, Limit, ObjectBytes, ObjectObserver, ScanReport, ScanSettings,
    ScanTime, Unobserved, scan,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;

const PDF_MAGIC: &[u8] = b"%PDF-";
const LARGE_MEMBER_BYTES: usize = 16 * 1024 * 1024;
const LARGE_MEMBER: u32 = 5;
const LOOKUPS: usize = 20_000;
const ROOM_FOR_THE_LARGE_MEMBER: &str = "64MiB";
const SPACES_AFTER_THE_FIRST_TOKEN: usize = 200 * 1024;
const SPACES_PAST_TWO_MILLISECONDS_OF_WORK: usize = 64 * 1024 * 1024;
const LOOKUPS_INTO_THE_SPACED_OBJECT: usize = 16;
const WORK_UNITS_FOR_A_BYTE_ADDED: u64 = 4;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn pdf_image() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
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
    Ok(builder.finish()?)
}

fn pdf_with_lengths_in_one_large_member(
    lookups: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let header = format!("{LARGE_MEMBER} 0 ");
    let mut decoded = header.clone().into_bytes();
    decoded.resize(header.len().saturating_add(LARGE_MEMBER_BYTES), b'a');
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&decoded)?;
    let data = encoder.finish()?;
    let mut document = b"%PDF-1.5\n".to_vec();
    write!(
        &mut document,
        "1 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
        header.len(),
        data.len()
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\n");
    for object in (10..).take(lookups) {
        write!(
            &mut document,
            "{object} 0 obj\n<< /Length {LARGE_MEMBER} 0 R >>\nstream\nX\nendstream\nendobj\n"
        )?;
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

fn pdf_with_lengths_in_one_large_document_object(
    lookups: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    pdf_with_lengths_in_one_document_object_spaced(lookups, SPACES_AFTER_THE_FIRST_TOKEN)
}

fn pdf_with_lengths_in_one_document_object_spaced(
    lookups: usize,
    spaces: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    pdf_with_lengths_in_one_document_object_starting("A", lookups, spaces)
}

fn pdf_with_lengths_in_one_document_object_starting(
    first_token: &str,
    lookups: usize,
    spaces: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut document = format!("%PDF-1.5\n{LARGE_MEMBER} 0 obj{first_token}").into_bytes();
    document.resize(document.len().saturating_add(spaces), b' ');
    document.extend_from_slice(b"9\nendobj\n");
    for object in (10..).take(lookups) {
        write!(
            &mut document,
            "{object} 0 obj\n<< /Length {LARGE_MEMBER} 0 R >>\nstream\nX\nendstream\nendobj\n"
        )?;
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

type Shape = fn(usize) -> Result<Vec<u8>, Box<dyn std::error::Error>>;

const SHAPES: [(&str, Shape); 2] = [
    ("object stream member", pdf_with_lengths_in_one_large_member),
    (
        "document object",
        pdf_with_lengths_in_one_large_document_object,
    ),
];

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn settings(given: &[(&str, String)]) -> Result<ScanSettings<'static>, Box<dyn std::error::Error>> {
    Ok(EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .chain([(
                "memory.extra-content".to_owned(),
                ROOM_FOR_THE_LARGE_MEMBER.to_owned(),
            )])
            .collect(),
    })?
    .scan_settings())
}

fn scanned(
    image: &Image<'_>,
    document: &[u8],
    given: &[(&str, String)],
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    Ok(scan(
        image,
        &Held(document),
        &settings(given)?,
        &mut Unobserved,
    ))
}

#[test]
fn lengths_read_from_one_large_object_cost_work_linear_in_the_file() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    for (shape, pdf_with_lengths) in SHAPES {
        let fewer = pdf_with_lengths(LOOKUPS)?;
        let more = pdf_with_lengths(LOOKUPS.saturating_mul(2))?;
        lookups_cost_work_linear_in_the_file(&image, shape, &fewer, &more)?;
    }
    Ok(())
}

fn lookups_cost_work_linear_in_the_file(
    image: &Image<'_>,
    shape: &str,
    fewer: &[u8],
    more: &[u8],
) -> Outcome {
    let added = u64::try_from(more.len().saturating_sub(fewer.len()))?;
    let fewer_direct = with_direct_lengths(fewer);
    let more_direct = with_direct_lengths(more);
    for held in ["unbounded", "0B"] {
        let room = [("memory.produced-bytes", held.to_owned())];
        let work_added = work_added_by(image, shape, held, fewer, more, &room)?;
        let work_added_without_lookups =
            work_added_by(image, shape, held, &fewer_direct, &more_direct, &room)?;
        let work_added_by_lookups = work_added.saturating_sub(work_added_without_lookups);
        assert!(
            work_added_by_lookups <= added.saturating_mul(WORK_UNITS_FOR_A_BYTE_ADDED),
            "{shape} {held}: {LOOKUPS} more lookups added {work_added_by_lookups} work units beyond the same objects with direct lengths, for {added} bytes"
        );
    }
    Ok(())
}

fn only_its_unreadable_lengths_are_named(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .all(|reached| reached.limit == Limit::DamagedStructure)
}

fn work_added_by(
    image: &Image<'_>,
    shape: &str,
    held: &str,
    fewer: &[u8],
    more: &[u8],
    room: &[(&str, String)],
) -> Result<u64, Box<dyn std::error::Error>> {
    let fewer = scanned(image, fewer, room)?;
    let more = scanned(image, more, room)?;
    assert!(
        only_its_unreadable_lengths_are_named(&fewer)
            && only_its_unreadable_lengths_are_named(&more),
        "{shape} {held}: {:?} {:?}",
        fewer.completion,
        more.completion
    );
    Ok(more.work_spent.saturating_sub(fewer.work_spent))
}

fn with_direct_lengths(document: &[u8]) -> Vec<u8> {
    let looked_up = format!("<< /Length {LARGE_MEMBER} 0 R >>").into_bytes();
    let direct = b"<< /Length 1 >>";
    let mut written = Vec::with_capacity(document.len());
    let mut rest = document;
    while !rest.is_empty() {
        if rest.starts_with(&looked_up) {
            written.extend_from_slice(direct);
            rest = rest.get(looked_up.len()..).unwrap_or_default();
        } else {
            written.extend_from_slice(rest.get(..1).unwrap_or_default());
            rest = rest.get(1..).unwrap_or_default();
        }
    }
    written
}

#[test]
fn lengths_read_from_one_large_object_stream_member_stop_at_the_scan_work_limit_named() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let document = pdf_with_lengths_in_one_large_member(LOOKUPS)?;
    let work_a_millisecond = ScanTime::from_milliseconds(1).work_allowed();
    for held in ["unbounded", "0B"] {
        let room = ("memory.produced-bytes", held.to_owned());
        let whole = scanned(&image, &document, std::slice::from_ref(&room))?;
        assert!(
            only_its_unreadable_lengths_are_named(&whole),
            "{held}: {:?}",
            whole.completion
        );
        let hardly_read_again = [
            room.clone(),
            ("limits.extra-content-work", "1ms".to_owned()),
        ];
        let read_once = scanned(&image, &document, &hardly_read_again)?;
        let half = read_once
            .work_spent
            .checked_div(work_a_millisecond.saturating_mul(2))
            .unwrap_or(0)
            .max(1);
        let stopped = scanned(
            &image,
            &document,
            &[room, ("limits.scan-work", format!("{half}ms"))],
        )?;
        assert!(
            stopped
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::ScanTime),
            "{held}: {half}ms of {} work units: {:?}",
            read_once.work_spent,
            stopped.limits
        );
    }
    Ok(())
}

const STREAM_BYTES: &[u8] = b"stream content ending in two bytes cut XY";
const CUT_BYTES: usize = 1;

struct ObjectsBelowTheDocument(Vec<Vec<u8>>);

impl ObjectObserver for ObjectsBelowTheDocument {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth != 1 {
            return;
        }
        let mut bytes = vec![0u8; usize::try_from(object.bytes.length()).unwrap_or(0)];
        if object.bytes.read_at(0, &mut bytes).is_ok() {
            self.0.push(bytes);
        }
    }
}

#[test]
fn a_length_pointing_at_a_document_object_ends_one_reading_of_the_stream_where_that_object_says()
-> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let declared = STREAM_BYTES.len().saturating_sub(CUT_BYTES);
    let mut document = format!("%PDF-1.4\n{LARGE_MEMBER} 0 obj\n{declared}\nendobj\n").into_bytes();
    write!(
        &mut document,
        "6 0 obj\n<< /Length {LARGE_MEMBER} 0 R >>\nstream\n"
    )?;
    document.extend_from_slice(STREAM_BYTES);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 6 0 R >>\n%%EOF\n");
    let mut extracted = ObjectsBelowTheDocument(Vec::new());

    let report = scan(&image, &Held(&document), &settings(&[])?, &mut extracted);

    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.completion
    );
    let expected = STREAM_BYTES
        .get(..declared)
        .ok_or("declared past the stream")?;
    assert_eq!(
        extracted.0,
        [expected, STREAM_BYTES],
        "as the length says, then to the end found, since readers differ"
    );
    Ok(())
}

#[test]
fn the_walk_through_one_long_document_object_stops_at_the_scan_work_limit_named() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let walked = pdf_with_lengths_in_one_document_object_starting(
        "A",
        LOOKUPS_INTO_THE_SPACED_OBJECT,
        SPACES_PAST_TWO_MILLISECONDS_OF_WORK,
    )?;
    let not_walked = pdf_with_lengths_in_one_document_object_starting(
        "/",
        LOOKUPS_INTO_THE_SPACED_OBJECT,
        SPACES_PAST_TWO_MILLISECONDS_OF_WORK,
    )?;
    let work_a_millisecond = ScanTime::from_milliseconds(1).work_allowed();
    let whole_walked = scanned(&image, &walked, &[])?;
    let whole_not_walked = scanned(&image, &not_walked, &[])?;
    let two_milliseconds = work_a_millisecond.saturating_mul(2);
    let added_by_the_walk = whole_walked
        .work_spent
        .saturating_sub(whole_not_walked.work_spent);
    assert!(
        added_by_the_walk > two_milliseconds,
        "the walk added {added_by_the_walk} work units to {}, past {two_milliseconds} expected",
        whole_not_walked.work_spent
    );
    let past_all_but_the_walk = whole_not_walked
        .work_spent
        .div_ceil(work_a_millisecond)
        .saturating_add(1);
    let limit = [("limits.scan-work", format!("{past_all_but_the_walk}ms"))];

    let without_the_walk = scanned(&image, &not_walked, &limit)?;
    let with_the_walk = scanned(&image, &walked, &limit)?;

    assert!(
        only_its_unreadable_lengths_are_named(&without_the_walk),
        "{past_all_but_the_walk}ms: {:?}",
        without_the_walk.limits
    );
    assert!(
        with_the_walk
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::ScanTime),
        "{past_all_but_the_walk}ms of {} work units: {:?}",
        whole_walked.work_spent,
        with_the_walk.limits
    );
    Ok(())
}
