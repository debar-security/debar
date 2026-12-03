#![forbid(unsafe_code)]

use std::io::Write as _;

use debar_image::{
    ByteSet, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_interfaces::{EffectiveSettings, GivenSettings};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, Limit, ObjectBytes, ScanReport, ScanSettings, ScanTime, Unobserved, scan,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;

const PDF_MAGIC: &[u8] = b"%PDF-";
const LARGE_MEMBER_BYTES: usize = 16 * 1024 * 1024;
const LARGE_MEMBER: u32 = 5;
const LOOKUPS: usize = 20_000;
const WORK_UNITS_FOR_A_BYTE_ADDED: u64 = 1;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn pdf_image() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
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
fn lengths_read_from_one_large_object_stream_member_cost_work_linear_in_the_file() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let fewer = pdf_with_lengths_in_one_large_member(LOOKUPS)?;
    let more = pdf_with_lengths_in_one_large_member(LOOKUPS.saturating_mul(2))?;
    let added = u64::try_from(more.len().saturating_sub(fewer.len()))?;
    for held in ["unbounded", "0B"] {
        let room = [("memory.produced-bytes", held.to_owned())];
        let fewer = scanned(&image, &fewer, &room)?;
        let more = scanned(&image, &more, &room)?;
        assert!(
            matches!(fewer.completion, Completion::Complete)
                && matches!(more.completion, Completion::Complete),
            "{held}: {:?} {:?}",
            fewer.completion,
            more.completion
        );
        let work_added = more.work_spent.saturating_sub(fewer.work_spent);
        assert!(
            work_added <= added.saturating_mul(WORK_UNITS_FOR_A_BYTE_ADDED),
            "{held}: {LOOKUPS} more lookups added {work_added} work units for {added} bytes"
        );
    }
    Ok(())
}

#[test]
fn lengths_read_from_one_large_object_stream_member_stop_at_the_scan_time_limit_named() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let document = pdf_with_lengths_in_one_large_member(LOOKUPS)?;
    let work_a_millisecond = ScanTime::from_milliseconds(1).work_allowed();
    for held in ["unbounded", "0B"] {
        let room = ("memory.produced-bytes", held.to_owned());
        let whole = scanned(&image, &document, std::slice::from_ref(&room))?;
        assert!(
            matches!(whole.completion, Completion::Complete),
            "{held}: {:?}",
            whole.completion
        );
        let half = whole
            .work_spent
            .checked_div(work_a_millisecond.saturating_mul(2))
            .unwrap_or(0)
            .max(1);
        let stopped = scanned(
            &image,
            &document,
            &[room, ("limits.scan-time", format!("{half}ms"))],
        )?;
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
    Ok(())
}
