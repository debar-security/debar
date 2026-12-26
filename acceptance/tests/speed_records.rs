#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::Failure;
use acceptance::speed_records::{
    AgainstRecord, MainsFigure, above_the_ceiling, against_record, lowered_record, mains_figure,
};

#[test]
fn a_measurement_below_its_record_passes_and_names_the_figure_to_record() {
    assert_eq!(
        against_record(900.4, 1000).unwrap(),
        AgainstRecord::Faster {
            figure_to_record: 900
        }
    );
}

#[test]
fn a_measurement_equal_to_its_record_is_within_it() {
    assert_eq!(against_record(1000.0, 1000).unwrap(), AgainstRecord::Within);
}

#[test]
fn a_measurement_above_its_record_by_less_than_the_tolerance_is_within_it() {
    assert_eq!(against_record(1019.9, 1000).unwrap(), AgainstRecord::Within);
}

#[test]
fn a_measurement_above_its_record_by_more_than_the_tolerance_is_slower() {
    assert_eq!(against_record(1020.0, 1000).unwrap(), AgainstRecord::Within);
    assert_eq!(
        against_record(1021.4, 1000).unwrap(),
        AgainstRecord::Slower { figure: 1021 }
    );
    assert!(matches!(
        against_record(1020.1, 1000).unwrap(),
        AgainstRecord::Slower { .. }
    ));
}

#[test]
fn a_measurement_that_is_not_a_count_is_refused() {
    assert!(against_record(f64::NAN, 1000).is_err());
    assert!(against_record(-5.0, 1000).is_err());
}

const RECORD: &str = "{
  \"aarch64\": {
    \"system\": 100,
    \"text\": 200
  },
  \"x86_64\": {
    \"system\": 300,
    \"text\": 400
  }
}
";

fn figures(pairs: &[(&str, u64)]) -> Vec<(String, u64)> {
    pairs
        .iter()
        .map(|(kind, figure)| ((*kind).to_owned(), *figure))
        .collect()
}

#[test]
fn only_the_named_architecture_and_only_lower_figures_are_rewritten() {
    let lowered = lowered_record(
        RECORD,
        "x86_64",
        &figures(&[("system", 250), ("text", 500)]),
    )
    .unwrap();
    assert_eq!(
        lowered.text,
        RECORD.replace("\"system\": 300", "\"system\": 250")
    );
    assert_eq!(lowered.lowerings.len(), 1);
}

#[test]
fn a_record_with_nothing_lower_is_returned_byte_for_byte() {
    let lowered = lowered_record(
        RECORD,
        "aarch64",
        &figures(&[("system", 100), ("text", 201)]),
    )
    .unwrap();
    assert_eq!(lowered.text, RECORD);
    assert!(lowered.lowerings.is_empty());
}

#[test]
fn a_measured_kind_the_record_lacks_is_refused() {
    assert!(lowered_record(RECORD, "aarch64", &figures(&[("pdf", 1)])).is_err());
}

#[test]
fn an_architecture_the_record_lacks_is_refused() {
    assert!(lowered_record(RECORD, "riscv64", &figures(&[("system", 1)])).is_err());
}

const MAINS_SPEED: &str = r#"{
  "commit": "c0ffee",
  "figures": {"acceptance/best-scan-speed.json": {"html": {"measured": 1021, "record": 1000}}}
}"#;

fn html_on_main(text: &str) -> Result<MainsFigure, Failure> {
    mains_figure(text, "acceptance/best-scan-speed.json", "html")
}

#[test]
fn mains_figure_is_read_with_its_commit_and_the_record_main_had() {
    assert_eq!(
        html_on_main(MAINS_SPEED).unwrap(),
        MainsFigure {
            commit: "c0ffee".to_owned(),
            measured: 1021,
            record: 1000
        }
    );
}

#[test]
fn a_missing_figure_of_main_says_why_it_is_missing() {
    let unknown = html_on_main(r#"{"unknown": "no run measured c0ffee"}"#).unwrap_err();
    assert_eq!(unknown.0, "no run measured c0ffee");
}

#[test]
fn no_figure_of_main_is_made_up_from_a_file_that_lacks_one() {
    for text in [
        "",
        "{}",
        "[]",
        r#"{"commit": "c0ffee", "figures": {}}"#,
        &MAINS_SPEED.replace("html", "text"),
        &MAINS_SPEED.replace("scan-speed", "small-object-cost"),
        &MAINS_SPEED.replace("1021", "-1021"),
        &MAINS_SPEED.replace("1021", "\"1021\""),
        &MAINS_SPEED.replace("record", "recorded"),
        &MAINS_SPEED.replace("commit", "committed"),
        &MAINS_SPEED.replace("1000", "0"),
    ] {
        let refused = html_on_main(text).unwrap_err();
        assert!(
            above_the_ceiling(1021, 1000, Err(refused)).is_err(),
            "{text}"
        );
    }
}
