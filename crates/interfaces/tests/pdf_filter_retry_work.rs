#![forbid(unsafe_code)]

use std::io::Write as _;

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, Limit, ObjectBytes, ScanReport, ScanSettings, ScanTime, Unobserved, scan,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;

const PDF_MAGIC: &[u8] = b"%PDF-";
const RETRIED_FILTERS: usize = 16;
const FAILED_ATTEMPT_BYTES: usize = 512 * 1024;
const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
const AMPLE_DECODER_MEMORY: &str = "64MiB";
const NO_ROOM: &str = "0B";
const UNBOUNDED: &str = "unbounded";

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

fn zlib(contents: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents)?;
    encoder.finish()
}

fn pdf_of_one_stream_of_retried_filters() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut layer = b"payload under every retried filter".to_vec();
    for _ in 0..RETRIED_FILTERS {
        let mut outer = vec![0x78, 0x9c];
        while outer.len() < FAILED_ATTEMPT_BYTES {
            outer.extend_from_slice(EMPTY_STORED_BLOCK);
        }
        outer.push(b'\r');
        outer.extend_from_slice(&zlib(&layer)?);
        layer = outer;
    }
    let mut document = b"%PDF-1.4\n".to_vec();
    write!(
        &mut document,
        "1 0 obj\n<< /Filter [{}] /Length {} >>\nstream\n",
        "/FlateDecode ".repeat(RETRIED_FILTERS),
        layer.len()
    )?;
    document.extend_from_slice(&layer);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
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

fn scanned(
    image: &Image<'_>,
    document: &[u8],
    given: &[(&str, &str)],
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let settings: ScanSettings<'static> = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    })?
    .scan_settings();
    Ok(scan(image, &Held(document), &settings, &mut Unobserved))
}

#[test]
fn filters_rebuilt_for_a_retry_memory_decoder_cannot_hold_are_charged_and_stop_at_the_scan_time_limit_named()
-> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let document = pdf_of_one_stream_of_retried_filters()?;
    let work_a_millisecond = ScanTime::from_milliseconds(1).work_allowed();
    let room = |held| ("memory.decoder", held);
    let holding = scanned(&image, &document, &[room(AMPLE_DECODER_MEMORY)])?;
    let rebuilding = scanned(&image, &document, &[room(NO_ROOM)])?;
    assert!(
        matches!(holding.completion, Completion::Complete)
            && matches!(rebuilding.completion, Completion::Complete),
        "{:?} {:?}",
        holding.completion,
        rebuilding.completion
    );
    let two_milliseconds = work_a_millisecond.saturating_mul(2);
    let charged_for_the_rebuilds = rebuilding.work_spent.saturating_sub(holding.work_spent);
    assert!(
        charged_for_the_rebuilds > two_milliseconds,
        "rebuilding added {charged_for_the_rebuilds} work units to {}, past {two_milliseconds} expected",
        holding.work_spent
    );
    let past_the_held_retries = format!(
        "{}ms",
        holding
            .work_spent
            .div_ceil(work_a_millisecond)
            .saturating_add(1)
    );
    let limit = ("limits.scan-time", past_the_held_retries.as_str());

    let held_within_the_limit = scanned(&image, &document, &[room(AMPLE_DECODER_MEMORY), limit])?;
    let rebuilt_within_the_limit = scanned(&image, &document, &[room(NO_ROOM), limit])?;

    assert!(
        matches!(held_within_the_limit.completion, Completion::Complete),
        "{past_the_held_retries}: {:?}",
        held_within_the_limit.completion
    );
    assert!(
        rebuilt_within_the_limit
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::ScanTime),
        "{past_the_held_retries} of {} work units: {:?}",
        rebuilding.work_spent,
        rebuilt_within_the_limit.limits
    );
    Ok(())
}

#[test]
fn filters_retried_cost_the_same_work_however_many_produced_bytes_are_held() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let document = pdf_of_one_stream_of_retried_filters()?;
    let produced_bytes = |held| ("memory.produced-bytes", held);

    for decoder_memory in [AMPLE_DECODER_MEMORY, NO_ROOM] {
        let decoder = ("memory.decoder", decoder_memory);
        let unbounded = scanned(&image, &document, &[produced_bytes(UNBOUNDED), decoder])?;
        let none_held = scanned(&image, &document, &[produced_bytes(NO_ROOM), decoder])?;

        assert!(
            matches!(unbounded.completion, Completion::Complete)
                && matches!(none_held.completion, Completion::Complete),
            "{decoder_memory}: {:?} {:?}",
            unbounded.completion,
            none_held.completion
        );
        assert_eq!(
            none_held.work_spent, unbounded.work_spent,
            "memory.decoder {decoder_memory}: work holding no produced bytes and holding them without bound"
        );
    }
    Ok(())
}
