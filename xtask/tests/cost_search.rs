#![forbid(unsafe_code)]

use std::process::{Command, Stdio};
use std::time::Duration;

use xtask::cost_search::{
    CostSearch, CostSearchError, Counted, Ended, LookingFor, Outcome, Printed, Ran, Replayed,
    can_confirm, counted_at_growing_scales, formats_to_search, instructions_in_a_profile, judged,
    last_line_of, read_lines, told_in_public, waited_for,
};

const SEARCHED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf","Text"],"counted_in":"Instructions","blind_because":null}}"#;
const TIMED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf"],"counted_in":"ProcessorNanoseconds","blind_because":null}}"#;
const BLIND: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":["Pdf"],"counted_in":"Instructions","blind_because":"the counter read no work over any scan"}}"#;
const NOTHING_KEPT: &str = r#"{"searched":{"tries":120,"behaviours":0,"kinds_opened":["Pdf"],"counted_in":"Instructions","blind_because":null}}"#;
const NOTHING_OPENED: &str = r#"{"searched":{"tries":120,"behaviours":7,"kinds_opened":[],"counted_in":"Instructions","blind_because":null}}"#;
const FOUND: &str = r#"{"finding":{"file_bytes":2048,"scale":64,"looking_for":"dear","times_the_charge":4.04,"recipe":{"assembly":"OneFile","parts":["a secret shape"]}}}"#;
const MEASURING: &str =
    r#"{"measuring":{"recipe":{"parts":["a shape that never ends"]},"scale":8}}"#;

fn asked(arguments: &[&str]) -> Option<CostSearch> {
    let arguments: Vec<String> = arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect();
    CostSearch::from_arguments(&arguments, false).ok()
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
        "--looking-for",
        "cheap",
    ])
    .unwrap();

    assert_eq!(search.seconds_a_format, 20);
    assert_eq!(search.searches_at_once, 2);
    assert_eq!(search.looking_for, LookingFor::Cheap);
    assert_eq!(asked(&[]).unwrap().looking_for, LookingFor::Dear);
    assert_eq!(search.formats, ["pdf", "mail"]);
    assert!(search.official_signatures && search.public_log);
}

#[test]
fn a_search_given_an_option_it_does_not_have_or_no_search_at_once_is_refused() {
    assert_eq!(asked(&["--minutes", "3"]), None);
    assert_eq!(asked(&["--seconds"]), None);
    assert_eq!(asked(&["--looking-for", "both"]), None);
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

fn counted_in_processor_time_then(counted: &Counted) -> Outcome {
    looked_for_then(LookingFor::Dear, counted)
}

fn looked_for_then(looking_for: LookingFor, counted: &Counted) -> Outcome {
    let mut outcome = outcome(&[FOUND, TIMED]);
    for found in &mut outcome.findings {
        found.looking_for = looking_for;
        found.counted = counted.clone();
    }
    outcome
}

#[test]
fn a_finding_by_processor_time_is_settled_only_by_callgrind() {
    let within = counted_in_processor_time_then(&Counted::AgainByCallgrind {
        tenths_of_the_charge: 19,
    });
    let past = counted_in_processor_time_then(&Counted::AgainByCallgrind {
        tenths_of_the_charge: 41,
    });
    let not_counted = outcome(&[FOUND, TIMED]);

    assert!(within.is_clean());
    assert!(past.has_a_finding() && !past.is_clean());
    assert!(not_counted.could_not_be_searched() && !not_counted.is_clean());
}

const FOUND_AT: u64 = 4096;

fn charged_as_it_costs(scale: u64) -> Replayed {
    Replayed {
        instructions: scale.saturating_mul(35),
        units: scale,
        instructions_a_unit_stands_for: 35,
    }
}

#[test]
fn a_finding_callgrind_never_counts_leaves_its_format_not_clean() {
    let counted = counted_at_growing_scales(LookingFor::Dear, FOUND_AT, |_| {
        Err(CostSearchError("signal: 11".to_owned()))
    });

    let outcome = counted_in_processor_time_then(&counted);
    assert!(outcome.could_not_be_searched());
    assert!(judged(&[outcome]).is_err());
}

#[test]
fn a_finding_callgrind_counts_only_at_small_scales_leaves_its_format_not_clean() {
    let mut counted_at = 0;
    let counted = counted_at_growing_scales(LookingFor::Dear, FOUND_AT, |scale| {
        if scale > FOUND_AT >> 4 {
            return Err(CostSearchError("it ran past 180 seconds".to_owned()));
        }
        counted_at = scale;
        Ok(charged_as_it_costs(scale))
    });

    assert!(counted_at > 0);
    let outcome = counted_in_processor_time_then(&counted);
    assert!(outcome.could_not_be_searched());
    assert!(judged(&[outcome]).is_err());
}

#[test]
fn a_finding_counted_within_twice_its_charge_at_the_largest_scale_is_none() {
    let mut largest = 0;
    let counted = counted_at_growing_scales(LookingFor::Dear, FOUND_AT, |scale| {
        largest = largest.max(scale);
        Ok(charged_as_it_costs(scale))
    });

    assert_eq!(largest, FOUND_AT >> 1);
    assert!(counted_in_processor_time_then(&counted).is_clean());
}

#[test]
fn a_cheap_file_is_one_charged_more_than_twice_what_callgrind_counts() {
    let a_charge_of = |units_each: u64| {
        move |scale: u64| {
            Ok(Replayed {
                units: scale.saturating_mul(units_each),
                ..charged_as_it_costs(scale.saturating_mul(1_000))
            })
        }
    };
    for (units_each, is_clean) in [(1_000, true), (1_900, true), (3_000, false)] {
        let counted =
            counted_at_growing_scales(LookingFor::Cheap, FOUND_AT, a_charge_of(units_each));

        let outcome = looked_for_then(LookingFor::Cheap, &counted);
        assert_eq!(outcome.is_clean(), is_clean, "{units_each}: {counted:?}");
    }
}

#[test]
fn a_file_cheap_only_while_it_is_small_is_no_finding() {
    let counted = counted_at_growing_scales(LookingFor::Cheap, FOUND_AT, |scale| {
        let work = scale.saturating_mul(100_000);
        Ok(Replayed {
            units: work.min(100_000 * FOUND_AT / 64).saturating_mul(4) + work,
            ..charged_as_it_costs(work)
        })
    });

    assert!(looked_for_then(LookingFor::Cheap, &counted).is_clean());
}

#[test]
fn a_file_that_does_not_grow_is_not_settled_by_the_noise_of_its_count() {
    let counted = counted_at_growing_scales(LookingFor::Dear, FOUND_AT, |scale| {
        Ok(Replayed {
            instructions: 9_000_000_000 + scale * 10,
            units: 100_000_000,
            instructions_a_unit_stands_for: 35,
        })
    });

    assert!(looked_for_then(LookingFor::Dear, &counted).could_not_be_searched());
}

#[test]
fn a_doubling_that_adds_hardly_a_charge_shows_no_cheap_file() {
    let counted = counted_at_growing_scales(LookingFor::Cheap, FOUND_AT, |scale| {
        Ok(Replayed {
            instructions: 1_000_000,
            ..charged_as_it_costs(scale)
        })
    });

    assert!(looked_for_then(LookingFor::Cheap, &counted).could_not_be_searched());
}

#[test]
fn a_cost_that_grows_with_the_square_is_found_at_the_scale_where_it_shows() {
    let counted = counted_at_growing_scales(LookingFor::Dear, FOUND_AT, |scale| {
        Ok(Replayed {
            instructions: scale.saturating_mul(scale) >> 3,
            ..charged_as_it_costs(scale)
        })
    });

    assert!(counted_in_processor_time_then(&counted).has_a_finding());
}

#[test]
fn a_searcher_that_fails_is_recorded_with_the_last_thing_it_said() {
    assert_eq!(
        last_line_of("thread panicked\nat the end\n\n"),
        Some("at the end")
    );
    assert_eq!(last_line_of("\n"), None);
}

#[test]
fn a_search_in_ci_keeps_a_public_log_without_being_asked_to() {
    let public_log = |runs_in_ci| {
        CostSearch::from_arguments(&[], runs_in_ci)
            .unwrap()
            .public_log
    };

    assert!(public_log(true));
    assert!(!public_log(false));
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
fn a_public_log_counts_formats_not_searched_and_with_a_finding_and_tells_nothing_of_them() {
    let outcomes = [
        outcome(&[SEARCHED]),
        outcome(&[FOUND, SEARCHED]),
        outcome(&[BLIND]),
    ];

    assert_eq!(
        told_in_public(&outcomes),
        "of 3 formats, 1 could not be searched and 1 have a finding"
    );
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
