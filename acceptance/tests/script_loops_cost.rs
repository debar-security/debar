#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::program_cost::instructions_per_unit_of;

const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK: f64 = 140.0;
const LOOPS_OVER_SCRIPTS: [&str; 19] = [
    "scripts-of-names",
    "scripts-of-declarations",
    "scripts-of-strings",
    "scripts-of-comments",
    "scripts-of-one-name",
    "scripts-of-short-names",
    "scripts-of-member-names",
    "scripts-of-member-names-beside-a-call-to-decode",
    "scripts-of-backslashes",
    "scripts-of-punctuation",
    "scripts-of-punctuation-beside-a-call-to-decode",
    "scripts-of-calls-to-decode-left-open",
    "scripts-of-calls-to-decode-nothing",
    "scripts-of-escapes",
    "scripts-that-unpack",
    "scripts-of-nothing",
    "scripts-left-open",
    "scripts-read-a-byte-at-a-time",
    "scripts-refused",
];

#[test]
fn a_unit_of_program_work_in_a_loop_over_scripts_costs_no_more_than_it_stands_for() {
    let measured: Vec<(&str, f64)> = LOOPS_OVER_SCRIPTS
        .iter()
        .map(|kind| (*kind, instructions_per_unit_of(kind).unwrap()))
        .collect();
    println!("{measured:#.1?}");
    let dearer: Vec<_> = measured
        .iter()
        .filter(|(_, instructions)| *instructions > MOST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK)
        .collect();
    assert_eq!(dearer, Vec::<&(&str, f64)>::new());
}
