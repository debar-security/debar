#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_formats::{FormatModule, HTML_PAGES, PLAIN_TEXT};
use debar_image::{Image, MagicTable, ObjectKind, TextNormalisation};
use debar_scan::{
    ExtraContentLimits, FormatModules, Limit, Limits, Matching, ScanReport, ScanSettings,
    Unobserved, scan_with_modules,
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

fn scanned_beyond_the_reference(content: &str, most_extra_bytes_held: u64) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: 128 * 1024,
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
                ..defaults.limits.extra_content
            },
            ..defaults.limits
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
            "a text",
            format!("{words}PLANTED \r\n\t normalised  MARKER{words}"),
        ),
        (
            "the end of a text",
            format!("{words}{words}PLANTED \r\n\t normalised  MARKER"),
        ),
    ] {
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
fn extra_content_whose_places_do_not_fit_either_names_the_extra_size() {
    let words = "Word ".repeat(WORDS);
    for content in [format!("<html>{words}"), words.clone()] {
        let report = scanned_beyond_the_reference(&content, 16);
        assert!(!finds_the_marker(&report));
        assert!(
            report
                .limits
                .iter()
                .any(|event| event.limit == Limit::ExtraSize),
            "{report:?}"
        );
    }
}
