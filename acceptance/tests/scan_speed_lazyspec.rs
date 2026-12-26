#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::program_cost::{
    BEST_PROGRAM_COST_RECORD, REFERENCE_NANOSECONDS_PER_UNIT, best_program_cost,
    measured_program_cost,
};
use acceptance::scan_speed::{
    BEST_MEASURED_RECORD, Calibration, TIMES_THE_REFERENCE_REQUIRED, as_float, best_measured,
    measured_scan_speed, this_architecture,
};
use acceptance::small_object_cost::{
    BEST_SMALL_OBJECT_RECORD, best_small_object_cost, measured_small_object_cost,
};
use acceptance::speed_records::{
    AgainstRecord, MainsFigure, above_the_ceiling, against_record, mains_figure_here,
};
use acceptance::{Failure, official_image, processor_model};

fn judge(record: &str, kind: &str, measured: f64, best: u64, failures: &mut Vec<String>) {
    match against_record(measured, best).unwrap() {
        AgainstRecord::Slower { figure } => {
            match above_the_ceiling(figure, best, mains_figure_here(record, kind)) {
                Ok(allowed) => println!("{kind}: {allowed}"),
                Err(refused) => failures.push(format!("{kind}: {refused}")),
            }
        }
        AgainstRecord::Faster { figure_to_record } => println!(
            "{kind} costs less than its record: set {} {kind} to {figure_to_record} in {record}",
            this_architecture()
        ),
        AgainstRecord::Within => {}
    }
}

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
        if per_mebibyte > budget {
            failures.push(format!("{kind}: {per_mebibyte:.0} > {budget:.0}"));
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
        judge(
            BEST_MEASURED_RECORD,
            kind,
            per_mebibyte,
            best,
            &mut failures,
        );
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
        judge(
            BEST_SMALL_OBJECT_RECORD,
            kind,
            per_object,
            best,
            &mut failures,
        );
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
        judge(
            BEST_PROGRAM_COST_RECORD,
            kind,
            instructions,
            best,
            &mut failures,
        );
    }
    assert!(
        failures.is_empty(),
        "{REQUIREMENT}, on {}: {failures:?}",
        processor_model()
    );
}

#[test]
fn a_small_addition_may_merge_while_main_already_stands_above_a_record() {
    const REQUIREMENT: &str = "A Small Addition May Merge While Main Already Stands Above A Record";
    const RECORD: u64 = 100_000;
    let on_main = |measured, record| {
        Ok(MainsFigure {
            commit: "c0ffee".to_owned(),
            measured,
            record,
        })
    };
    for (main, now, passes) in [
        (102_001, 102_001, true),
        (102_001, 102_201, true),
        (102_001, 102_202, false),
        (102_001, 104_000, false),
        (102_000, 102_001, false),
        (101_970, 102_020, false),
        (99_000, 102_001, false),
        (102_300, 102_500, true),
        (102_400, 102_501, false),
        (102_500, 102_501, false),
        (102_600, 102_601, false),
        (103_000, 103_000, true),
        (103_000, 102_900, true),
    ] {
        let judged = above_the_ceiling(now, RECORD, on_main(main, RECORD));
        assert_eq!(
            judged.is_ok(),
            passes,
            "{REQUIREMENT}: {main} to {now}: {judged:?}"
        );
    }

    for (main, added, passes) in [
        (1_030_000_000, 999, true),
        (1_030_000_000, 1000, false),
        (1_020_000_000, 0, false),
        (1_020_000_001, 0, true),
        (1_021_000_000, 2_000_000, true),
        (1_021_000_000, 2_000_001, false),
        (1_024_000_000, 1_000_000, true),
        (1_024_000_000, 1_000_001, false),
    ] {
        let judged = above_the_ceiling(main + added, 1_000_000_000, on_main(main, 1_000_000_000));
        assert_eq!(judged.is_ok(), passes, "{REQUIREMENT}: {judged:?}");
    }

    let mut main = 102_001;
    let mut merged = 0;
    while above_the_ceiling(main + 7, RECORD, on_main(main, RECORD)).is_ok() {
        main += 7;
        merged += 1;
    }
    assert_eq!((main, merged), (102_498, 71), "{REQUIREMENT}");

    for mains_record in [RECORD - 1, RECORD + 1] {
        let refused = above_the_ceiling(102_100, RECORD, on_main(102_090, mains_record));
        assert!(
            refused.unwrap_err().contains("alters the record"),
            "{REQUIREMENT}"
        );
    }

    let unknown = above_the_ceiling(
        102_100,
        RECORD,
        Err(Failure("nobody measured it".to_owned())),
    );
    assert!(
        unknown.unwrap_err().contains("nobody measured it"),
        "{REQUIREMENT}"
    );

    let refused = above_the_ceiling(102_400, RECORD, on_main(102_100, RECORD)).unwrap_err();
    for said in [
        "2.400 % above",
        "main already stood 2.100 % above",
        "at c0ffee",
        "adds 0.300 %",
    ] {
        assert!(refused.contains(said), "{REQUIREMENT}: {refused}");
    }
}
