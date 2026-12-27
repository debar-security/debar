#![allow(clippy::arithmetic_side_effects)]

use debar_formats::ModuleError;
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

const BUDGETS_IN_THE_WHOLE_ENTRY: u64 = 8;
const MOST_UNITS_PAST_THE_BUDGET: u64 = 2048;

pub struct Walk {
    pub parts: usize,
    pub ended: Result<(), ModuleError>,
}

pub fn assert_the_work_budget_stops_inside_the_entry(
    name: &str,
    walk: impl Fn(&WorkMeter) -> Walk,
) {
    let unlimited = WorkMeter::unlimited();
    let whole = walk(&unlimited);
    assert!(whole.ended.is_ok(), "{name}: {:?}", whole.ended);
    assert_eq!(whole.parts, 1, "{name}: the whole entry is one part");
    let budget = unlimited.spent() / BUDGETS_IN_THE_WHOLE_ENTRY;
    assert!(
        unlimited.spent() > 2 * (budget + MOST_UNITS_PAST_THE_BUDGET),
        "{name}: an entry of {} units is too small to tell where it stopped",
        unlimited.spent()
    );

    let limited = WorkMeter::allowing(budget);
    let stopped = walk(&limited);
    assert!(
        matches!(
            stopped.ended,
            Err(ModuleError::Input(InputError::WorkSpent))
        ),
        "{name}: {:?}",
        stopped.ended
    );
    assert_eq!(stopped.parts, 0, "{name}: no part is handed on");
    assert!(
        limited.spent() <= budget + MOST_UNITS_PAST_THE_BUDGET,
        "{name}: {} units were spent of a budget of {budget}",
        limited.spent()
    );
}
