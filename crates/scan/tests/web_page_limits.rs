#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, Limit, Limits, Matching, ObjectBytes, ScanSettings, Unobserved, scan,
};

const PAGES: SignatureGroup = SignatureGroup(3);
const PAGE: &[u8] = b"<html>ALPHA <b>BETA</b> pad pad pad\n";
const WITHOUT_COMMENTS: &str = "Test.WithoutComments";
const WITHOUT_TAGS: &str = "Test.WithoutTags";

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

fn add_body(builder: &mut ImageBuilder, name: &str, body: &[u8]) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: PAGES,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(body),
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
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
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"<html>", ObjectKind::Html);
    builder.describe_object_kind(
        ObjectKind::Html,
        KindDescription {
            format_name: "Html".to_owned(),
            groups: vec![PAGES],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::NotMatched,
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    add_body(&mut builder, WITHOUT_COMMENTS, b"alpha <b>beta");
    add_body(&mut builder, WITHOUT_TAGS, b"alpha beta");
    builder.finish().unwrap()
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

fn scanned_under(limits: &Limits) -> (Vec<String>, Vec<Limit>) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: *limits,
        ..ScanSettings::default()
    };
    let report = scan(&image, &Held(PAGE), &settings, &mut Unobserved);
    let mut limits_reached: Vec<Limit> =
        report.limits.iter().map(|reached| reached.limit).collect();
    limits_reached.dedup();
    let completion_agrees = if limits_reached.is_empty() {
        matches!(report.completion, Completion::Complete)
    } else {
        matches!(report.completion, Completion::LimitReached)
    };
    assert!(completion_agrees, "{:?}", report.completion);
    let mut names: Vec<String> = report
        .reported
        .into_iter()
        .map(|reported| reported.name.to_string())
        .collect();
    names.sort();
    names.dedup();
    (names, limits_reached)
}

fn detections_under(limits: &Limits) -> Vec<String> {
    let (names, limits_reached) = scanned_under(limits);
    assert_eq!(limits_reached, []);
    names
}

fn page_length() -> u64 {
    u64::try_from(PAGE.len()).unwrap()
}

#[test]
fn a_page_within_both_page_limits_is_matched_through_both_views() {
    assert_eq!(
        detections_under(&Limits {
            largest_page_normalised: Some(page_length()),
            largest_page_without_tags: Some(page_length()),
            ..Limits::default()
        }),
        [WITHOUT_COMMENTS, WITHOUT_TAGS]
    );
}

#[test]
fn a_page_larger_than_the_normalised_page_limit_is_not_matched_through_its_views() {
    assert_eq!(
        scanned_under(&Limits {
            largest_page_normalised: Some(page_length() - 1),
            ..Limits::default()
        }),
        (Vec::<String>::new(), vec![Limit::LargestNormalisedPage])
    );
}

#[test]
fn a_page_larger_than_the_page_without_tags_limit_is_matched_only_without_comments() {
    assert_eq!(
        scanned_under(&Limits {
            largest_page_without_tags: Some(page_length() - 1),
            ..Limits::default()
        }),
        (
            vec![WITHOUT_COMMENTS.to_owned()],
            vec![Limit::LargestPageWithoutTags]
        )
    );
}

#[test]
fn unbounded_page_limits_normalise_any_page() {
    assert_eq!(
        detections_under(&Limits {
            largest_page_normalised: None,
            largest_page_without_tags: None,
            ..Limits::default()
        }),
        [WITHOUT_COMMENTS, WITHOUT_TAGS]
    );
}

#[test]
fn the_produced_bytes_bound_never_changes_what_a_page_is_matched_through() {
    for most_produced_bytes_held in [Some(0), Some(page_length()), None] {
        assert_eq!(
            detections_under(&Limits {
                most_produced_bytes_held,
                ..Limits::default()
            }),
            [WITHOUT_COMMENTS, WITHOUT_TAGS],
            "{most_produced_bytes_held:?}"
        );
    }
}
