#![forbid(unsafe_code)]

use xtask::cost_search::{CostSearch, Ended, Outcome, instructions_in_a_profile};

const SEARCHED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf","Text"],"counted_in":"Instructions","findings":0}}"#;
const FOUND: &str = r#"{"finding":{"file_bytes":2048,"instructions":7000,"units":50,"scale":64,"recipe":{"assembly":"OneFile","parts":["a secret shape"]}}}"#;

fn asked(arguments: &[&str]) -> Option<CostSearch> {
    let arguments: Vec<String> = arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect();
    CostSearch::from_arguments(&arguments).ok()
}

#[test]
fn a_search_takes_its_length_its_formats_and_the_signatures_it_runs_with() {
    let search = asked(&[
        "--seconds",
        "20",
        "--format",
        "pdf",
        "--format",
        "mail",
        "--official-signatures",
        "--at-once",
        "2",
    ])
    .unwrap();

    assert_eq!(search.seconds_a_format, 20);
    assert_eq!(search.searches_at_once, 2);
    assert_eq!(search.formats, ["pdf", "mail"]);
    assert!(search.official_signatures);
}

#[test]
fn a_search_given_an_option_it_does_not_have_or_no_search_at_once_is_refused() {
    assert_eq!(asked(&["--minutes", "3"]), None);
    assert_eq!(asked(&["--seconds"]), None);
    assert_eq!(asked(&["--at-once", "0"]), None);
}

#[test]
fn a_format_searched_to_the_end_with_nothing_found_is_clean() {
    let outcome = Outcome::from_printed("pdf", SEARCHED, None);

    assert!(outcome.is_clean());
    assert_eq!(
        outcome.to_string(),
        "pdf: 120 tries, 7 behaviours, 2 kinds opened, counted in Instructions, 0 found"
    );
}

#[test]
fn a_finding_is_told_by_its_format_and_figures_and_never_by_its_recipe() {
    let outcome = Outcome::from_printed("pdf", &format!("{FOUND}\n{SEARCHED}\n"), None);

    assert!(!outcome.is_clean());
    let told = outcome.to_string();
    assert!(told.contains("2048 bytes: 7000 instructions for 50 units, 4.0 times the charge"));
    assert!(!told.contains("secret"));
}

#[test]
fn a_search_that_ended_early_is_not_clean_and_keeps_what_it_had_found() {
    let outcome = Outcome::from_printed("pdf", FOUND, Some("one try held it".to_owned()));

    assert!(!outcome.is_clean());
    assert_eq!(outcome.findings.len(), 1);
    assert!(matches!(outcome.ended, Ended::Early { .. }));
    assert!(!Outcome::from_printed("pdf", "", None).is_clean());
}

#[test]
fn a_profile_gives_its_total_instructions() {
    assert_eq!(
        instructions_in_a_profile("events: Ir\nfn=(1)\nsummary: 12345\n"),
        Some(12345)
    );
    assert_eq!(instructions_in_a_profile("events: Ir\n"), None);
}
