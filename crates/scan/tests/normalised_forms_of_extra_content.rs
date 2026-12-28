#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_formats::{FormatModule, HTML_PAGES, PLAIN_TEXT};
use debar_image::{Image, MagicTable, NormalisedTextTrusted, ObjectKind, TextNormalisation};
use debar_scan::{
    ExtraContentLimits, FormatModules, Limit, Limits, Matching, ScanReport, ScanSettings,
    SpillSpace, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, TEST_CONTAINER_MODULE, add_body, describe, test_container_image_builder,
};

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

const NORMALISED: &str = "Test.Normalised";
const MOST_EXTRA_BYTES_HELD: u64 = 512 * 1024;
const WORDS: usize = 200_000;
const MARKER_IN_BASE64: &str = "cGxhbnRlZCBub3JtYWxpc2VkIG1hcmtlcg==";

fn scanned_beyond_the_reference(content: &str, most_extra_bytes_held: u64) -> ScanReport {
    scanned_within(
        content,
        most_extra_bytes_held,
        &ScanSettings::default().limits,
    )
}

fn scanned_within(content: &str, most_extra_bytes_held: u64, limits: &Limits) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: 128 * 1024,
        of_texts_found_to_be_pages: false,
        trusted: NormalisedTextTrusted::ByItsOwnHashToo,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"<html>", ObjectKind::Html);
    describe(&mut builder, ObjectKind::Html, None);
    add_body(&mut builder, NORMALISED, b"planted normalised marker").unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let container = ContainerWriter::new()
        .beyond_the_reference(content.as_bytes())
        .end()
        .finish();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_bytes_held: most_extra_bytes_held,
                ..limits.extra_content
            },
            most_produced_bytes_held: Some(most_extra_bytes_held),
            spill_space: SpillSpace::Bounded(0),
            ..*limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE, &HTML_PAGES, &PLAIN_TEXT];
    scan_with_modules(
        &image,
        &container.as_slice(),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

fn finds_the_marker(report: &ScanReport) -> bool {
    report
        .reported
        .iter()
        .any(|reported| reported.name == NORMALISED)
}

#[test]
fn extra_content_whose_normalised_form_does_not_fit_is_matched_through_it_whole() {
    let words = "Word ".repeat(WORDS);
    let half = "Word ".repeat(WORDS / 2);
    for (name, content) in [
        (
            "a page without comments",
            format!("<html>{words}PLANTED <!-- c -->normalised MARKER{words}"),
        ),
        (
            "a page without tags",
            format!("<html>{words}planted <b>normalised</b> marker{words}"),
        ),
        (
            "a page's scripts",
            format!("<html>{words}<script>a = 'planted ' + 'normalised marker';</script>{words}"),
        ),
        (
            "a script longer than the extra size",
            format!(
                "<html><script>'{half}'; a = 'planted ' + 'normalised marker'; '{half}'</script>"
            ),
        ),
        (
            "a page whose style text does not fit",
            format!(
                "<html><style>{}</style>        planted <!-- c -->normalised marker",
                "a{url(data:image/png;base64,AAAA)} ".repeat(20_000)
            ),
        ),
        (
            "a file in a data URI of a page whose style text does not fit",
            format!(
                "<html><img src=\"data:text/plain,planted%20normalised%20marker\"><style>{}</style>        words",
                "a{url(data:image/png;base64,AAAA)}\u{1}".repeat(14_500)
            ),
        ),
        (
            "a page whose style text alone does not fit",
            format!(
                "<html>planted <!-- c -->normalised marker<style>{}</style>        ",
                "a{url(data:image/png;base64,AAAA)}\u{1}".repeat(14_500)
            ),
        ),
        (
            "a file in a data URI of a page",
            format!(
                "<html>{words}<img src=\"data:text/plain,planted%20normalised%20marker\">{words}"
            ),
        ),
        (
            "an image in a style of a page",
            format!(
                "<html>{words}<style>a{{url(data:image/png;base64,{MARKER_IN_BASE64})}}</style>        {words}"
            ),
        ),
        (
            "a text",
            format!("{words}PLANTED \r\n\t normalised  MARKER{words}"),
        ),
        (
            "the end of a text",
            format!("{words}{words}PLANTED \r\n\t normalised  MARKER"),
        ),
    ] {
        let held_whole = scanned_beyond_the_reference(&content, u64::MAX);
        assert!(finds_the_marker(&held_whole), "{name}: {held_whole:?}");
        let report = scanned_beyond_the_reference(&content, MOST_EXTRA_BYTES_HELD);
        assert!(finds_the_marker(&report), "{name}: {report:?}");
        assert!(report.limits.is_empty(), "{name}: {report:?}");
        assert!(
            report.most_extra_bytes_held <= MOST_EXTRA_BYTES_HELD,
            "{name}: {}",
            report.most_extra_bytes_held
        );
    }
}

#[test]
fn extra_content_whose_places_do_not_fit_either_names_the_spill_space() {
    let words = "Word ".repeat(WORDS);
    for content in [format!("<html>{words}"), words.clone()] {
        let report = scanned_beyond_the_reference(&content, 16);
        assert!(!finds_the_marker(&report));
        assert!(
            report
                .limits
                .iter()
                .any(|event| event.limit == Limit::SpillSpace),
            "{report:?}"
        );
    }
}

#[test]
fn a_script_cut_by_the_decoding_allowance_is_named_when_its_page_does_not_fit_either() {
    let words = "Word ".repeat(WORDS);
    let packed =
        "eval(function(p,a,c,k,e,d){return p}('0 1=2;',10,3,'var|x|hello'.split('|'),0,{}))";
    let content = format!("<html>{words}<script>{packed}</script>");
    let limits = Limits {
        most_decoded_script_bytes: Some(2),
        ..ScanSettings::default().limits
    };
    for most_extra_bytes_held in [MOST_EXTRA_BYTES_HELD, u64::MAX] {
        let report = scanned_within(&content, most_extra_bytes_held, &limits);
        assert!(
            report
                .limits
                .iter()
                .any(|event| event.limit == Limit::MostDecodedScriptBytes),
            "{report:?}"
        );
    }
}

#[test]
fn no_size_setting_of_a_view_leaves_a_page_only_debar_finds_out() {
    let words = "Word ".repeat(WORDS);
    let limits = Limits {
        largest_page_normalised: Some(1),
        largest_page_without_tags: Some(1),
        largest_text_normalised: Some(1),
        ..ScanSettings::default().limits
    };
    for content in [
        format!("<html>{words}planted <b>normalised</b> marker"),
        "<html>planted <b>normalised</b> marker".to_owned(),
        format!("{words}PLANTED \r\n normalised  MARKER"),
    ] {
        let report = scanned_within(&content, MOST_EXTRA_BYTES_HELD, &limits);
        assert!(finds_the_marker(&report), "{report:?}");
        assert!(report.limits.is_empty(), "{report:?}");
    }
}
