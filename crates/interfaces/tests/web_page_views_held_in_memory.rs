#![forbid(unsafe_code)]

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_matching::UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL;
use debar_platform::input::InputError;
use debar_scan::{
    Completion, Limit, ObjectBytes, ScanReport, ScanSettings, ScanTime, Unobserved, scan,
};

const PAGE_START: &[u8] = b"<html>";
const PAGE_BYTES: usize = 6 * 1024 * 1024;
const LINE: &[u8] = b"<p class='line'>a line of the page</p>\n";
const AT_THE_END: &[u8] = b"ALPHA <b>BETA</b> the end\n";
const WITHOUT_TAGS_AT_THE_END: &[u8] = b"alpha beta the end";
const FOUND_WITHOUT_TAGS: &str = "Test.FoundWithoutTags";

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn page_image() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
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
    builder.add_type_magic(MagicTable::Files, 0, PAGE_START, ObjectKind::Html);
    for kind in [ObjectKind::Html, ObjectKind::Text, ObjectKind::BinaryData] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: if kind == ObjectKind::Html {
                    OwnBytes::NotMatched
                } else {
                    OwnBytes::Matched {
                        as_kind: None,
                        recognising_types: false,
                    }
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
            elements: WITHOUT_TAGS_AT_THE_END
                .iter()
                .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                .collect(),
            after: None,
        },
        outcome: PatternOutcome::Detection {
            name: FOUND_WITHOUT_TAGS,
            indicator: Indicator::Strong,
        },
    })?;
    Ok(builder.finish()?)
}

fn page() -> Vec<u8> {
    let mut page = PAGE_START.to_vec();
    while page.len() < PAGE_BYTES.saturating_sub(AT_THE_END.len()) {
        page.extend_from_slice(LINE);
    }
    page.extend_from_slice(AT_THE_END);
    page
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

fn scanned_with(
    image: &Image<'_>,
    page: &[u8],
    command_line: Vec<(String, String)>,
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let settings: ScanSettings<'static> = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    })?
    .scan_settings();
    Ok(scan(image, &Held(page), &settings, &mut Unobserved))
}

fn found_without_tags(report: &ScanReport) -> bool {
    report
        .reported
        .iter()
        .any(|reported| reported.name == FOUND_WITHOUT_TAGS)
}

#[test]
fn a_web_page_whose_views_fit_the_produced_bytes_held_is_kept_without_spilling() -> Outcome {
    let image = page_image()?;
    let image = Image::open(&image)?;
    let page = page();

    let report = scanned_with(&image, &page, Vec::new())?;

    let Completion::Complete = report.completion else {
        panic!("{:?}", report.completion);
    };
    assert!(
        found_without_tags(&report),
        "the page's end is matched without its tags"
    );
    assert_eq!(
        report.pages_opened_from_the_spill, 0,
        "a page of {PAGE_BYTES} bytes, whose views fit the default memory.produced-bytes, was spilled"
    );
    Ok(())
}

#[test]
fn a_web_page_whose_views_do_not_fit_the_produced_bytes_held_is_kept_in_the_spill() -> Outcome {
    let image = page_image()?;
    let image = Image::open(&image)?;
    let page = page();

    let report = scanned_with(
        &image,
        &page,
        vec![("memory.produced-bytes".to_owned(), "0B".to_owned())],
    )?;

    let Completion::Complete = report.completion else {
        panic!("{:?}", report.completion);
    };
    assert!(
        found_without_tags(&report),
        "the page's end is matched without its tags"
    );
    assert!(
        report.pages_opened_from_the_spill > 0,
        "a page of {PAGE_BYTES} bytes holding no produced bytes opened no page from the spill"
    );
    Ok(())
}

fn holding_none() -> (String, String) {
    ("memory.produced-bytes".to_owned(), "0B".to_owned())
}

fn within(milliseconds: u64) -> (String, String) {
    ("limits.scan-work".to_owned(), format!("{milliseconds}ms"))
}

fn names_the_scan_time(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .any(|reached| reached.limit == Limit::ScanTime)
}

#[test]
fn a_web_page_whose_later_views_do_not_fit_is_charged_for_normalising_it_again() -> Outcome {
    let image = page_image()?;
    let image = Image::open(&image)?;
    let page = page();

    let held = scanned_with(&image, &page, Vec::new())?;
    let none_held = scanned_with(&image, &page, vec![holding_none()])?;
    let spent_on_the_spill = none_held
        .pages_opened_from_the_spill
        .saturating_mul(UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL);
    let spent_otherwise = none_held.work_spent.saturating_sub(spent_on_the_spill);

    assert!(
        spent_otherwise > held.work_spent,
        "holding none spent {spent_otherwise} units beside the spill, no more than {} holding the views",
        held.work_spent
    );

    let per_millisecond = ScanTime::from_milliseconds(1).work_allowed();
    let milliseconds = held.work_spent.div_ceil(per_millisecond).saturating_add(1);
    assert!(
        none_held.work_spent > ScanTime::from_milliseconds(milliseconds).work_allowed(),
        "holding none spends {} units, within the {milliseconds} ms the views held need",
        none_held.work_spent
    );
    let held_within = scanned_with(&image, &page, vec![within(milliseconds)])?;
    let none_held_within = scanned_with(&image, &page, vec![holding_none(), within(milliseconds)])?;

    let Completion::Complete = held_within.completion else {
        panic!("{:?}", held_within.completion);
    };
    assert!(found_without_tags(&held_within));
    assert!(
        names_the_scan_time(&none_held_within),
        "holding none within {milliseconds} ms names no scan-time: {:?}",
        none_held_within.limits
    );
    Ok(())
}
