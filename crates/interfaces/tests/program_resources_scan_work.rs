#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;
#[path = "../../../acceptance/src/windows_executable_hostile.rs"]
#[allow(dead_code)]
mod windows_executable_hostile;

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Category, ExecutableAnchor, Image, ImageBuilder, Indicator, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{ObjectBytes, ScanReport, ScanTime, Unobserved, Verdict, scan};
use windows_executable_hostile::{
    ResourcesWalked, languages_at_every_byte_naming_one_refused_data_entry,
};

const EXECUTABLES: SignatureGroup = SignatureGroup(1);
const BEHIND_THE_RESOURCES: &str = "Behind.The.Resources";
const TEXT_BEHIND: &[u8] = b"A TEXT BEHIND EVERY RESOURCE";
const BYTES_OF_LANGUAGES: usize = 1 << 20;
const UNITS_FOR_A_BYTE: u64 = 8;

type Outcome<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn image_of_signatures(signatures: &[(&str, Placement, &[u8])]) -> Outcome<Vec<u8>> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 5,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    for (name, placement, text) in signatures {
        builder.add_pattern_signature(&PatternSignature {
            group: EXECUTABLES,
            category: Category::Malware,
            placement: *placement,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: text
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            },
        })?;
    }
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            format_name: "a Windows program".to_owned(),
            groups: vec![EXECUTABLES],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: true,
        },
    );
    Ok(builder.finish()?)
}

fn scanned_within(image: &Image, file: &[u8], units: u64) -> Outcome<ScanReport> {
    let milliseconds = units.div_ceil(ScanTime::from_milliseconds(1).work_allowed());
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![("limits.scan-work".to_owned(), format!("{milliseconds}ms"))],
    })?
    .scan_settings();
    Ok(scan(image, &Held(file), &settings, &mut Unobserved))
}

#[test]
fn a_program_naming_one_refused_resource_at_every_byte_is_matched_to_its_end() -> Outcome {
    let image = image_of_signatures(&[
        (
            "In.The.Version.Information",
            Placement::InExecutable {
                anchor: ExecutableAnchor::VersionInformation,
                shift: 0,
            },
            b"no such key",
        ),
        (BEHIND_THE_RESOURCES, Placement::Anywhere, TEXT_BEHIND),
    ])?;
    let image = Image::open(&image)?;
    let program = languages_at_every_byte_naming_one_refused_data_entry(
        ResourcesWalked::Versions,
        BYTES_OF_LANGUAGES,
        TEXT_BEHIND,
    );
    let length = u64::try_from(program.len())?;

    let report = scanned_within(&image, &program, length.saturating_mul(UNITS_FOR_A_BYTE))?;

    let found: Vec<&str> = report
        .reported
        .iter()
        .map(|reported| &*reported.name)
        .collect();
    assert_eq!(
        (report.verdict, found.as_slice()),
        (Verdict::StrongIndicator, &[BEHIND_THE_RESOURCES][..]),
        "{:?}, {} units of work",
        report.limits,
        report.work_spent
    );
    Ok(())
}
