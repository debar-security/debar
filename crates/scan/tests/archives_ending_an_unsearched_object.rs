#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_formats::{
    AccountsForItself, ExtentFound, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object,
    PartSource, Stage,
};
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    ExtraContentLimits, FormatModules, Limit, Limits, ScanReport, ScanSettings, ScanTime,
    Unobserved, scan_with_modules,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const CARRIER_MAGIC: &[u8] = b"PK\x03\x04";
const MARK: &[u8] = b"ENDINGARCHIVEMARK";
const CARRIER: ObjectKind = ObjectKind::Zip;
const PARTITION_MAGIC: &[u8] = b"PARTITIONMAGIC";
const PARTITION: ObjectKind = ObjectKind::AnyPartition;
const FOUND: ObjectKind = ObjectKind::Rar5SelfExtracting;
const ARCHIVE: ObjectKind = ObjectKind::Rar;
const ARCHIVE_LENGTH: usize = 64;
const ONE_BYTE_READS_IN_A_STEP: usize = 256;
const MOST_STEPS_TRIED: usize = 64;

struct NothingInside;

impl<'o> PartSource<'o> for NothingInside {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

struct ArchiveReadByteByByte {
    one_byte_reads: usize,
}

impl FormatModule for ArchiveReadByteByByte {
    fn kinds(&self) -> &[ObjectKind] {
        &[ARCHIVE]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(NothingInside))
    }

    fn ends_with_an_archive_found_beyond_the_reference(
        &self,
        _object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        Ok(true)
    }

    fn extent_found_beyond_the_reference(
        &self,
        from: &Object<'_>,
    ) -> Result<ExtentFound, ModuleError> {
        let mut byte = [0u8];
        for _ in 0..self.one_byte_reads {
            from.read_at(0, &mut byte)?;
        }
        Ok(ExtentFound::ToTheEnd)
    }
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

fn image_finding_archives_in_carriers() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 1,
        recognition_beyond_the_reference: Some(GENERIC),
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, CARRIER_MAGIC, CARRIER);
    builder.add_type_magic(MagicTable::Files, 0, PARTITION_MAGIC, PARTITION);
    builder.describe_object_kind(CARRIER, matched(false));
    builder.describe_object_kind(PARTITION, matched(false));
    for kind in [ARCHIVE, ObjectKind::Text, ObjectKind::BinaryData] {
        builder.describe_object_kind(kind, matched(true));
    }
    builder.describe_object_kind(
        FOUND,
        KindDescription {
            recognition: RecognitionRank {
                priority: 1_000,
                left_for_the_full_scan: true,
                found_by: FoundBy::DebarAlone,
                ..RecognitionRank::default()
            },
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ARCHIVE,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ARCHIVE]),
            }),
            ..matched(false)
        },
    );
    let mark = Pattern {
        before: None,
        elements: MARK
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    for group in [RECOGNITION, GENERIC] {
        builder
            .add_pattern_signature(&PatternSignature {
                group,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &mark,
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: FOUND,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn scanned_reading_the_archive(image: &Image<'_>, carrier: &[u8], steps: usize) -> ScanReport {
    let module = ArchiveReadByteByByte {
        one_byte_reads: steps.checked_mul(ONE_BYTE_READS_IN_A_STEP).unwrap(),
    };
    let modules: &[&dyn FormatModule] = &[&module];
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                longest_added_scan: ScanTime::from_milliseconds(1),
                ..ExtraContentLimits::default()
            },
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    scan_with_modules(
        image,
        &Held(carrier),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

fn limits_named(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|event| event.limit).collect()
}

fn carrying_the_archive(magic: &[u8]) -> Vec<u8> {
    let mut carrier = magic.to_vec();
    carrier.extend_from_slice(&[0; 64]);
    carrier.extend_from_slice(MARK);
    carrier.extend_from_slice(&[0; ARCHIVE_LENGTH]);
    carrier
}

fn named_at_each_step(image: &Image<'_>, carrier: &[u8]) -> Vec<Vec<Limit>> {
    (0..=MOST_STEPS_TRIED)
        .map(|steps| limits_named(&scanned_reading_the_archive(image, carrier, steps)))
        .collect()
}

#[test]
fn an_archive_ending_its_carrier_is_scanned_unless_the_extra_meter_runs_out() {
    let image = image_finding_archives_in_carriers();
    let image = Image::open(&image).unwrap();

    let named = named_at_each_step(&image, &carrying_the_archive(CARRIER_MAGIC));

    assert_eq!(named[0], Vec::<Limit>::new());
    assert_eq!(named[MOST_STEPS_TRIED], [Limit::AddedScanTime]);
    for (steps, limits) in named.iter().enumerate() {
        assert!(
            limits.is_empty() || limits == &[Limit::AddedScanTime],
            "{steps} {limits:?}"
        );
    }
}

#[test]
fn an_archive_ending_a_partition_is_named_whatever_the_extra_meter_leaves() {
    let image = image_finding_archives_in_carriers();
    let image = Image::open(&image).unwrap();

    let named = named_at_each_step(&image, &carrying_the_archive(PARTITION_MAGIC));

    assert_eq!(named[0], [Limit::NotBuilt]);
    assert_eq!(named[MOST_STEPS_TRIED], [Limit::AddedScanTime]);
    for (steps, limits) in named.iter().enumerate() {
        assert!(
            limits == &[Limit::NotBuilt] || limits == &[Limit::AddedScanTime],
            "{steps} {limits:?}"
        );
    }
}
