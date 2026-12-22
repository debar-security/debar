#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::speed_records::{AgainstRecord, against_record, lowered_record};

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
