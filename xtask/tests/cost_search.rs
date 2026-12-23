#![forbid(unsafe_code)]

use std::process::{Command, Stdio};
use std::time::Duration;

use xtask::cost_search::{
    CostSearch, Counted, Ended, Outcome, Printed, Ran, can_confirm, formats_to_search,
    instructions_in_a_profile, judged, read_lines, told_in_public, waited_for,
};

const SEARCHED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf","Text"],"counted_in":"Instructions","blind_because":null}}"#;
const TIMED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf"],"counted_in":"ProcessorNanoseconds","blind_because":null}}"#;
const BLIND: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf"],"counted_in":"Instructions","blind_because":"the counter read no work over any scan"}}"#;
const NOTHING_KEPT: &str = r#"{"searched":{"tries":120,"behaviours":0,"kinds_opened":["Pdf"],"counted_in":"Instructions","blind_because":null}}"#;
const NOTHING_OPENED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":[],"counted_in":"Instructions","blind_because":null}}"#;
const FOUND: &str = r#"{"finding":{"file_bytes":2048,"scale":64,"times_the_charge":4.04,"recipe":{"assembly":"OneFile","parts":["a secret shape"]}}}"#;
const MEASURING: &str =
    r#"{"measuring":{"recipe":{"parts":["a shape that never ends"]},"scale":8}}"#;

fn asked(arguments: &[&str]) -> Option<CostSearch> {
    let arguments: Vec<String> = arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect();
    CostSearch::from_arguments(&arguments).ok()
}

fn printed(lines: &[&str]) -> Printed {
    read_lines(lines.join("\n").as_bytes())
}

fn outcome(lines: &[&str]) -> Outcome {
    Outcome::from_printed("pdf", &printed(lines), Ran::ToTheEnd)
}

#[test]
fn a_search_takes_its_length_its_formats_and_the_signatures_it_runs_with() {
    let search = asked(&[
        "--seconds",
        "20",
        "--format",
        "pdf",
        "--public-log",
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
    assert!(search.official_signatures && search.public_log);
}

#[test]
fn a_search_given_an_option_it_does_not_have_or_no_search_at_once_is_refused() {
    assert_eq!(asked(&["--minutes", "3"]), None);
    assert_eq!(asked(&["--seconds"]), None);
    assert_eq!(asked(&["--at-once", "0"]), None);
}

#[test]
fn a_format_searched_to_the_end_with_nothing_found_passes() {
    let outcome = outcome(&[SEARCHED]);

    assert!(outcome.is_clean());
    assert_eq!(
        outcome.to_string(),
        "pdf: 120 tries, 7 behaviours, 2 kinds opened"
    );
    assert_eq!(judged(&[outcome]), Ok(()));
}

#[test]
fn a_search_that_could_not_see_fails_and_says_which_format_and_why() {
    for (lines, reason) in [
        (&[BLIND][..], "the counter read no work over any scan"),
        (&[NOTHING_KEPT], "it printed no summary"),
        (&[NOTHING_OPENED], "it printed no summary"),
        (&[], "it printed no summary"),
    ] {
        let outcome = outcome(lines);

        assert!(!outcome.is_clean(), "{reason}");
        assert_eq!(
            outcome.to_string(),
            format!("pdf: COULD NOT BE SEARCHED: {reason}")
        );
        assert!(judged(&[outcome]).is_err(), "{reason}");
    }
}

#[test]
fn a_searcher_that_ends_in_failure_leaves_its_format_not_searched_and_keeps_what_it_found() {
    let outcome = Outcome::from_printed(
        "pdf",
        &printed(&[FOUND]),
        Ran::Failed("exit status: 101".to_owned()),
    );

    assert!(matches!(outcome.ended, Ended::CouldNotBeSearched { .. }));
    assert_eq!(outcome.findings.len(), 1);
}

#[test]
fn no_seeds_and_no_format_searched_are_failures() {
    assert!(formats_to_search(Vec::new(), &[]).is_err());
    assert!(formats_to_search(vec!["pdf".to_owned()], &["odd".to_owned()]).is_err());
    assert!(judged(&[]).is_err());
}

#[test]
fn a_finding_by_processor_time_counts_only_once_callgrind_confirms_it() {
    let mut outcome = outcome(&[FOUND, TIMED]);
    let mut counted = |counted| {
        outcome.findings[0].counted = counted;
        outcome.is_clean()
    };

    assert!(counted(Counted::InProcessorTimeOnly));
    assert!(counted(Counted::AgainByCallgrind {
        tenths_of_the_charge: 19
    }));
    assert!(!counted(Counted::AgainByCallgrind {
        tenths_of_the_charge: 41
    }));
}

#[test]
fn a_finding_in_counted_instructions_counts_as_it_is() {
    let outcome = outcome(&[FOUND, SEARCHED]);

    assert_eq!(outcome.findings[0].counted, Counted::InInstructions);
    assert!(!outcome.is_clean());
}

#[test]
fn a_machine_that_can_confirm_no_finding_is_refused() {
    assert!(can_confirm("ProcessorNanoseconds", false).is_err());
    assert_eq!(can_confirm("ProcessorNanoseconds", true), Ok(()));
    assert_eq!(can_confirm("Instructions", false), Ok(()));
}

#[test]
fn a_public_log_tells_how_many_formats_are_not_clean_and_nothing_of_them() {
    let outcomes = [outcome(&[SEARCHED]), outcome(&[FOUND, SEARCHED])];

    assert_eq!(told_in_public(&outcomes), "1 of 2 formats are not clean");
    let failure = judged(&outcomes).unwrap_err().0;
    assert!(!failure.contains("pdf") && !failure.contains("2048"));
    assert!(!outcomes[1].to_string().contains("secret"));
}

#[test]
fn a_try_that_never_ends_is_stopped_and_its_recipe_is_the_last_measured() {
    let script = format!("echo '{MEASURING}'; exec sleep 600");
    let mut held = Command::new("sh")
        .args(["-c", &script])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = held.stdout.take().unwrap();

    let ran = waited_for(&mut held, Duration::from_secs(1));
    let printed = read_lines(lines);

    assert_eq!(ran, Ran::HeldByATry);
    assert_eq!(printed.last_measured.as_deref(), Some(MEASURING));
    let outcome = Outcome::from_printed("pdf", &printed, ran);
    assert!(!outcome.is_clean());
    assert_eq!(outcome.ended, Ended::HeldByATry);
}

#[test]
fn a_profile_gives_its_total_instructions() {
    assert_eq!(
        instructions_in_a_profile("events: Ir\nfn=(1)\nsummary: 12345\n"),
        Some(12345)
    );
    assert_eq!(instructions_in_a_profile("events: Ir\n"), None);
}
