#![forbid(unsafe_code)]

use std::io::Write as _;

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{Completion, ObjectBytes, ScanReport, ScanSettings, Unobserved, scan};
use flate2::Compression;
use flate2::write::ZlibEncoder;

const PDF_MAGIC: &[u8] = b"%PDF-";
const DECODED_STREAM_BYTES: usize = 12 * 1024 * 1024;
const LINE: &[u8] = b"BT 72 712 Td (a line of the page) Tj ET\n";
const AT_THE_END: &[u8] = b"the end of the stream";
const FOUND_AT_THE_END: &str = "Test.FoundAtTheEnd";

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn pdf_image() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.add_type_magic(MagicTable::Files, 0, PDF_MAGIC, ObjectKind::Pdf);
    for kind in [ObjectKind::Pdf, ObjectKind::Text, ObjectKind::BinaryData] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.add_pattern_signature(&PatternSignature {
        group: SignatureGroup(0),
        category: Category::Malware,
        placement: Placement::Anywhere,
        report_rank: 0,
        pattern: &Pattern {
            before: None,
            elements: AT_THE_END
                .iter()
                .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                .collect(),
            after: None,
        },
        outcome: PatternOutcome::Detection {
            name: FOUND_AT_THE_END,
            indicator: Indicator::Strong,
        },
    })?;
    Ok(builder.finish()?)
}

fn pdf_of_one_flate_stream(decoded: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(decoded)?;
    let data = encoder.finish()?;
    let mut document = b"%PDF-1.4\n".to_vec();
    write!(
        &mut document,
        "1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
        data.len()
    )?;
    document.extend_from_slice(&data);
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

fn scanned_at_the_defaults(
    image: &Image<'_>,
    document: &[u8],
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let settings: ScanSettings<'static> = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: Vec::new(),
    })?
    .scan_settings();
    Ok(scan(image, &Held(document), &settings, &mut Unobserved))
}

#[test]
fn a_decoded_stream_smaller_than_the_produced_bytes_held_is_kept_without_spilling() -> Outcome {
    let image = pdf_image()?;
    let image = Image::open(&image)?;
    let mut decoded: Vec<u8> = LINE
        .iter()
        .copied()
        .cycle()
        .take(DECODED_STREAM_BYTES)
        .collect();
    decoded.extend_from_slice(AT_THE_END);
    let document = pdf_of_one_flate_stream(&decoded)?;

    let report = scanned_at_the_defaults(&image, &document)?;

    let pages_opened = report.pages_opened_from_the_spill;
    let Completion::Complete = report.completion else {
        panic!("{:?}", report.completion);
    };
    assert!(
        report
            .reported
            .iter()
            .any(|reported| reported.name == FOUND_AT_THE_END),
        "the stream's end is matched"
    );
    assert_eq!(
        pages_opened, 0,
        "a decoded stream of {DECODED_STREAM_BYTES} bytes, within the default memory.produced-bytes, was spilled"
    );
    Ok(())
}
