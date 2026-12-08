#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use debar_matching::{ByteWork, WithinAShare, WorkMeter};

const ALLOWED_UNITS: u64 = 10_000;
const KEPT_UNITS: u64 = 4_096;
const PARTS_OF_A_UNIT: u64 = 1024;
const KEPT_PARTS: u64 = KEPT_UNITS * PARTS_OF_A_UNIT;

fn spent_to_its_end(meter: &WorkMeter) -> WithinAShare<()> {
    meter.within_a_share(KEPT_PARTS, || {
        while meter
            .charge_bytes_within_the_budget(ByteWork::Read, 1)
            .is_ok()
        {}
    })
}

fn keeps_exactly_its_reserve(meter: &WorkMeter) {
    assert_eq!(spent_to_its_end(meter), WithinAShare::ShareSpent);
    assert!(!meter.ran_out(), "a spent share never refuses the meter");
    assert!(
        meter
            .charge_bytes_within_the_budget(ByteWork::Read, KEPT_PARTS)
            .is_ok(),
        "the whole reserve is left after the share"
    );
    assert!(
        meter
            .charge_bytes_within_the_budget(ByteWork::Read, 1)
            .is_err(),
        "nothing beyond the reserve is left"
    );
}

#[test]
fn a_share_after_a_fractional_charge_leaves_exactly_the_reserve() {
    let meter = WorkMeter::allowing(ALLOWED_UNITS);
    meter.charge_bytes(ByteWork::Read, 1);
    keeps_exactly_its_reserve(&meter);
}

#[test]
fn a_share_after_a_whole_unit_charge_leaves_exactly_the_reserve() {
    let meter = WorkMeter::allowing(ALLOWED_UNITS);
    meter.charge(1);
    keeps_exactly_its_reserve(&meter);
}

#[test]
fn a_share_that_finishes_keeps_its_result_and_its_work() {
    let meter = WorkMeter::allowing(ALLOWED_UNITS);
    let outcome = meter.within_a_share(KEPT_PARTS, || {
        meter.charge_bytes_within_the_budget(ByteWork::Read, PARTS_OF_A_UNIT)
    });
    assert!(matches!(outcome, WithinAShare::Finished(Ok(()))));
    assert_eq!(meter.spent(), 1);
}

#[test]
fn a_share_with_nothing_beyond_the_reserve_is_spent_at_its_first_charge() {
    let meter = WorkMeter::allowing(KEPT_UNITS);
    assert_eq!(spent_to_its_end(&meter), WithinAShare::ShareSpent);
    assert_eq!(meter.spent(), 0);
}

#[test]
fn an_unlimited_meter_always_finishes_the_share() {
    let meter = WorkMeter::unlimited();
    assert_eq!(
        meter.within_a_share(KEPT_PARTS, || 7),
        WithinAShare::Finished(7)
    );
}
