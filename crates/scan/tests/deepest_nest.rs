#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_platform::threads::{ThreadCount, each_in_parallel};
use debar_scan::{
    Completion, DeepestLevel, FinishedObject, Limits, Matching, ObjectBytes, ObjectObserver,
    ScanSettings, scan,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const BODY: &[u8] = b"DEEPESTNESTEDBODY";
const DETECTION: &str = "Test.DeepestBody";
const CRC_POLYNOMIAL: u32 = 0xedb8_8320;

fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, own_bytes: OwnBytes) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes,
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
}

fn image() -> Vec<u8> {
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
    builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
    describe(&mut builder, ObjectKind::Zip, OwnBytes::NotMatched);
    for kind in [ObjectKind::Text, ObjectKind::Untyped] {
        describe(
            &mut builder,
            kind,
            OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
        );
    }
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(BODY),
            outcome: PatternOutcome::Detection {
                name: DETECTION,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ CRC_POLYNOMIAL
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn stored_zip_holding(contents: &[u8]) -> Vec<u8> {
    let name = b"m";
    let size = u32::try_from(contents.len()).unwrap();
    let crc = crc32(contents);
    let mut archive = Vec::new();
    archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    for value in [20u16, 0, 0, 0, 0x21] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [crc, size, size] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [1u16, 0] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    archive.extend_from_slice(name);
    archive.extend_from_slice(contents);
    let central_offset = u32::try_from(archive.len()).unwrap();
    let mut central = 0x0201_4b50u32.to_le_bytes().to_vec();
    for value in [20u16, 20, 0, 0, 0, 0x21] {
        central.extend_from_slice(&value.to_le_bytes());
    }
    for value in [crc, size, size] {
        central.extend_from_slice(&value.to_le_bytes());
    }
    for value in [1u16, 0, 0, 0, 0] {
        central.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0u32, 0] {
        central.extend_from_slice(&value.to_le_bytes());
    }
    central.extend_from_slice(name);
    let central_length = u32::try_from(central.len()).unwrap();
    archive.extend_from_slice(&central);
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    for value in [0u16, 0, 1, 1] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [central_length, central_offset] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn nest_of_depth(depth: u32) -> Vec<u8> {
    let mut nest = BODY.to_vec();
    for _ in 0..depth {
        nest = stored_zip_holding(&nest);
    }
    nest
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

#[derive(Default)]
struct DeepestReached(u32);

impl ObjectObserver for DeepestReached {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0 = self.0.max(object.depth);
    }
}

#[test]
fn a_nest_as_deep_as_the_deepest_level_allowed_is_scanned_to_its_bottom_on_a_worker_thread() {
    let deepest = DeepestLevel::DEEPEST_THE_CALL_STACK_HOLDS;
    let image = image();
    let image = Image::open(&image).unwrap();
    let nest = nest_of_depth(deepest);
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            deepest_level: DeepestLevel::new(deepest).unwrap(),
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    let workers = ThreadCount::new(2).unwrap();
    let scanned = each_in_parallel(&[&nest, &nest], workers, |nest| {
        let mut deepest_reached = DeepestReached::default();
        let report = scan(&image, &Held(nest), &settings, &mut deepest_reached);
        (report, deepest_reached.0)
    })
    .unwrap();
    for (report, deepest_reached) in scanned {
        assert!(
            matches!(report.completion, Completion::Complete),
            "{:?}",
            report.completion
        );
        assert_eq!(deepest_reached, deepest);
        let names: Vec<&str> = report
            .reported
            .iter()
            .map(|reported| reported.name.as_str())
            .collect();
        assert!(names.contains(&DETECTION), "{names:?}");
    }
}
