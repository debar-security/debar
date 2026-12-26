#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{Completion, FinishedObject, Limit, ObjectObserver, ScanReport, scan};
use ole2_document::{Node, ole2_document_whose_first_stream_has_two_sectors_exchanged};
use zip_archive::Member;

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const OLE2_MAGIC: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const SECTOR_BYTES: usize = 512;
const LARGEST_ROOM_TRIED: u32 = 1 << 16;
const NAME_FILLING_A_SECTOR: usize = SECTOR_BYTES - 30;

struct Held(Vec<u8>);

impl ObjectBytes for Held {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0.as_slice())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn matched(recognising_types: bool) -> KindDescription {
    KindDescription {
        format_name: "kind".to_owned(),
        groups: vec![GENERIC],
        recognition: RecognitionRank::default(),
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types,
        },
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable: false,
    }
}

fn image_finding_zips() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, OLE2_MAGIC, ObjectKind::Ole2);
    builder.describe_object_kind(ObjectKind::Zip, matched(false));
    for kind in [ObjectKind::Ole2, ObjectKind::Text, ObjectKind::BinaryData] {
        builder.describe_object_kind(kind, matched(true));
    }
    builder.describe_object_kind(
        ObjectKind::ZipSelfExtracting,
        KindDescription {
            recognition: RecognitionRank {
                left_for_the_full_scan: true,
                ..RecognitionRank::default()
            },
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::Zip,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ObjectKind::Zip]),
            }),
            ..matched(false)
        },
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: ZIP_MAGIC
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::ZipSelfExtracting,
                required: None,
            }),
        })
        .unwrap();
    builder.finish().unwrap()
}

fn stored_block(length: usize, last: u8) -> Vec<u8> {
    const HEADER_BYTES: usize = 5;
    let contents = vec![b'a'; length - HEADER_BYTES];
    let stored = u16::try_from(contents.len()).unwrap();
    [
        &[last],
        &stored.to_le_bytes()[..],
        &(!stored).to_le_bytes(),
        &contents,
    ]
    .concat()
}

fn document_holding_a_zip_across_exchanged_sectors() -> Vec<u8> {
    const DEFLATED: u16 = 8;
    const BLOCK_BEFORE_THE_EXCHANGE: usize = 300;
    let data = [
        stored_block(BLOCK_BEFORE_THE_EXCHANGE, 0),
        stored_block(4 * SECTOR_BYTES, 1),
    ]
    .concat();
    let member = Member::coded(
        &"n".repeat(NAME_FILLING_A_SECTOR - BLOCK_BEFORE_THE_EXCHANGE),
        DEFLATED,
        0,
        &data,
        &data,
    );
    let mut stream = vec![b' '; SECTOR_BYTES];
    stream.extend(member.local_record());
    stream.resize(9 * SECTOR_BYTES, b' ');
    stream.extend_from_slice(&[0xff; SECTOR_BYTES]);
    ole2_document_whose_first_stream_has_two_sectors_exchanged(
        &[Node::stream("Data", &stream)],
        [2, 9],
    )
    .unwrap()
}

#[derive(Default)]
struct ZipsFinished {
    cacheable: Vec<bool>,
    found_by_debar_alone: usize,
}

impl ObjectObserver for ZipsFinished {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.kind == Some(ObjectKind::Zip) {
            self.cacheable.push(object.cacheable);
        }
        if object.found_by == FoundBy::DebarAlone {
            self.found_by_debar_alone += 1;
        }
    }
}

fn scanned_within(image: &Image<'_>, container_reading: &str) -> (ScanReport, ZipsFinished) {
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![(
            "memory.container-reading".to_owned(),
            container_reading.to_owned(),
        )],
    })
    .unwrap();
    let document = Held(document_holding_a_zip_across_exchanged_sectors());
    let mut finished = ZipsFinished::default();
    let report = scan(image, &document, &settings.scan_settings(), &mut finished);
    (report, finished)
}

#[test]
fn a_fragment_no_room_is_left_to_note_is_scanned_as_an_object_of_its_own() {
    let compiled = image_finding_zips();
    let image = Image::open(&compiled).unwrap();
    let (report, finished) = (0..LARGEST_ROOM_TRIED)
        .step_by(16)
        .map(|room| scanned_within(&image, &format!("{room}B")))
        .find(|(report, _)| {
            report
                .limits
                .iter()
                .all(|event| event.limit != Limit::RegeneratedReadingMemory)
        })
        .unwrap();

    assert_eq!(
        finished.cacheable.len(),
        2,
        "the member in its stream, then its fragment in the document"
    );
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::DamagedStructure),
        "the least room that holds the document's own reading notes no fragment: {:?}",
        report.limits
    );
}

#[test]
fn a_fragment_whose_damage_is_not_named_is_never_reused_for_the_same_bytes_elsewhere() {
    let compiled = image_finding_zips();
    let image = Image::open(&compiled).unwrap();
    let (report, finished) = scanned_within(&image, "40MiB");

    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.limits
    );
    assert_eq!(
        finished.cacheable,
        [true, false],
        "the member in its stream, then its fragment in the document"
    );
    assert_eq!(
        finished.found_by_debar_alone, 0,
        "what the fragment holds of the member its stream gave whole"
    );
}
