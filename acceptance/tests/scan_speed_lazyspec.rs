#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::program_cost::{
    BEST_PROGRAM_COST_RECORD, REFERENCE_NANOSECONDS_PER_UNIT, best_program_cost,
    measured_program_cost,
};
use acceptance::scan_speed::{
    BEST_MEASURED_RECORD, Calibration, KINDS_NOT_YET_FAST_ENOUGH, TIMES_THE_REFERENCE_REQUIRED,
    as_float, best_measured, measured_scan_speed, this_architecture,
};
use acceptance::small_object_cost::{
    BEST_SMALL_OBJECT_RECORD, best_small_object_cost, measured_small_object_cost,
};
use acceptance::speed_records::{AgainstRecord, against_record};
use acceptance::{official_image, processor_model};

#[test]
fn debar_scans_at_least_twice_as_fast_as_the_reference_scanner() {
    const REQUIREMENT: &str = "Debar Scans At Least Twice As Fast As The Reference Scanner";
    let official = official_image().unwrap();
    let mut failures = Vec::new();
    for measured in measured_scan_speed(&official.image).unwrap() {
        let kind = &measured.kind;
        let per_mebibyte = measured.instructions_per_mebibyte;
        let budget = Calibration::of(kind)
            .unwrap()
            .instructions_per_mebibyte_at(TIMES_THE_REFERENCE_REQUIRED);
        println!(
            "{kind}: {} bytes, {per_mebibyte:.0} instructions per MiB, budget on {} {budget:.0} ({:.0}% of it)",
            measured.bytes,
            this_architecture(),
            100.0 * per_mebibyte / budget
        );
        let fast_enough = per_mebibyte <= budget;
        let excepted = KINDS_NOT_YET_FAST_ENOUGH.contains(&kind.as_str());
        match (fast_enough, excepted) {
            (false, false) => failures.push(format!("{kind}: {per_mebibyte:.0} > {budget:.0}")),
            (true, true) => failures.push(format!(
                "{kind} is fast enough: take it out of KINDS_NOT_YET_FAST_ENOUGH"
            )),
            (true, false) | (false, true) => {}
        }
    }
    assert!(
        failures.is_empty(),
        "{REQUIREMENT}, against the budget for {}, on {}: {failures:?}",
        this_architecture(),
        processor_model()
    );
}

#[test]
fn debar_never_scans_slower_than_its_best_measured_speed() {
    const REQUIREMENT: &str = "Debar Never Scans Slower Than Its Best Measured Speed";
    let official = official_image().unwrap();
    let mut failures = Vec::new();
    for measured in measured_scan_speed(&official.image).unwrap() {
        let kind = &measured.kind;
        let per_mebibyte = measured.instructions_per_mebibyte;
        let best = best_measured(kind).unwrap();
        println!("{kind}: {per_mebibyte:.0} instructions per MiB, best recorded {best}");
        match against_record(per_mebibyte, best).unwrap() {
            AgainstRecord::Slower { ceiling } => failures.push(format!(
                "{kind} scans slower than its best: {per_mebibyte:.0} > {ceiling:.0}"
            )),
            AgainstRecord::Faster { figure_to_record } => println!(
                "{kind} scans faster than its record: set {} {kind} to {figure_to_record} in {BEST_MEASURED_RECORD}",
                this_architecture()
            ),
            AgainstRecord::Within => {}
        }
    }
    assert!(
        failures.is_empty(),
        "{REQUIREMENT}, on {}: {failures:?}",
        processor_model()
    );
}

#[test]
fn debar_never_spends_more_on_a_small_object_than_its_best_measured_cost() {
    const REQUIREMENT: &str =
        "Debar Never Spends More On A Small Object Than Its Best Measured Cost";
    let official = official_image().unwrap();
    let mut failures = Vec::new();
    for measured in measured_small_object_cost(&official.image).unwrap() {
        let kind = &measured.kind;
        let per_object = measured.instructions_per_object;
        let best = best_small_object_cost(kind).unwrap();
        println!(
            "{kind}: {} objects, {per_object:.0} instructions per object, best recorded {best}",
            measured.objects
        );
        match against_record(per_object, best).unwrap() {
            AgainstRecord::Slower { ceiling } => failures.push(format!(
                "{kind} spends more per small object than its best: {per_object:.0} > {ceiling:.0}"
            )),
            AgainstRecord::Faster { figure_to_record } => println!(
                "{kind} spends less per small object than its record: set {} {kind} to {figure_to_record} in {BEST_SMALL_OBJECT_RECORD}",
                this_architecture()
            ),
            AgainstRecord::Within => {}
        }
    }
    assert!(
        failures.is_empty(),
        "{REQUIREMENT}, on {}: {failures:?}",
        processor_model()
    );
}

#[test]
fn a_signature_program_never_spends_more_on_a_unit_of_program_work_than_its_best_measured_cost() {
    const REQUIREMENT: &str = "A Signature Program Never Spends More On A Unit Of Program Work Than Its Best Measured Cost";
    let mut failures = Vec::new();
    for measured in measured_program_cost().unwrap() {
        let kind = measured.kind;
        let instructions = as_float(measured.instructions);
        println!(
            "{kind}: {instructions:.0} instructions for {} units, {:.2} a unit; {:.3} ns a unit on {} (the reference's simple instruction: {REFERENCE_NANOSECONDS_PER_UNIT} ns)",
            measured.units,
            measured.instructions_per_unit(),
            measured.nanoseconds_per_unit,
            processor_model()
        );
        let best = match best_program_cost(kind) {
            Ok(best) => best,
            Err(missing) => {
                failures.push(format!(
                    "{}: set {} {kind} to {instructions:.0} in {BEST_PROGRAM_COST_RECORD}",
                    missing.0,
                    this_architecture()
                ));
                continue;
            }
        };
        match against_record(instructions, best).unwrap() {
            AgainstRecord::Slower { ceiling } => failures.push(format!(
                "{kind} spends more per unit of program work than its best: {instructions:.0} > {ceiling:.0}"
            )),
            AgainstRecord::Faster { figure_to_record } => println!(
                "{kind} spends less per unit of program work than its record: set {} {kind} to {figure_to_record} in {BEST_PROGRAM_COST_RECORD}",
                this_architecture()
            ),
            AgainstRecord::Within => {}
        }
    }
    assert!(
        failures.is_empty(),
        "{REQUIREMENT}, on {}: {failures:?}",
        processor_model()
    );
}
