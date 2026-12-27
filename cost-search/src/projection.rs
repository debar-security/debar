use debar_scan::{DEFAULT_LARGEST_FILE, DEFAULT_LONGEST_SCAN};

use crate::scan_cost::{Cost, INSTRUCTIONS_A_UNIT_STANDS_FOR};

pub const MOST_TIMES_MISCHARGED: f64 = 2.0;
pub const LEAST_SHARE_OF_THE_LIMIT_WORTH_REPORTING: f64 = 0.1;
const LEAST_INSTRUCTIONS_ABOVE_THE_NOISE: f64 = 20_000.0;
const LEAST_GROWTH: f64 = 0.25;
const MOST_GROWTH: f64 = 8.0;
const SHARE_OF_AN_UNUSUAL_GROWTH_BELIEVED: f64 = 0.8;
const LEAST_RATIO_SCORED: f64 = 1.0 / 16.0;
const MOST_RATIO_SCORED: f64 = 8.0;
const MOST_DOUBLINGS: u32 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sought {
    Dear,
    Cheap,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Projection {
    pub sought: Sought,
    pub times_the_charge: f64,
    pub times_the_limit: f64,
    pub growth_of_the_work: f64,
    pub growth_of_the_charge: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Belief {
    WhileSearching,
    WhenProving,
}

#[must_use]
pub fn units_allowed() -> f64 {
    as_float(DEFAULT_LONGEST_SCAN.work_allowed())
}

#[must_use]
pub fn as_float(count: u64) -> f64 {
    let [low, high] = [count & u64::from(u32::MAX), count >> 32]
        .map(|half| f64::from(u32::try_from(half).unwrap_or(u32::MAX)));
    high * 4_294_967_296.0 + low
}

impl Projection {
    #[must_use]
    pub fn from_doublings(costs: &[Cost; 3], belief: Belief, sought: Sought) -> Self {
        let [first, second, third] = costs;
        let steps = |read: fn(&Cost) -> f64| {
            (
                (read(second) - read(first)).max(1.0),
                (read(third) - read(second)).max(1.0),
            )
        };
        let (work_before, mut work_step) = steps(|cost| as_float(cost.instructions));
        let (charge_before, mut charge_step) = steps(|cost| as_float(cost.units));
        let growth_of_the_work = if work_before < LEAST_INSTRUCTIONS_ABOVE_THE_NOISE {
            2.0
        } else {
            believed(work_step / work_before, belief)
        };
        let growth_of_the_charge = believed(charge_step / charge_before, belief);
        let instructions_a_unit = as_float(INSTRUCTIONS_A_UNIT_STANDS_FOR);
        let mut work = as_float(third.instructions);
        let mut charge = as_float(third.units);
        let mut length = length_of(third);
        for _ in 0..MOST_DOUBLINGS {
            if length * 2.0 > as_float(DEFAULT_LARGEST_FILE) || charge >= units_allowed() {
                break;
            }
            work_step *= growth_of_the_work;
            charge_step *= growth_of_the_charge;
            work += work_step;
            charge += charge_step;
            length *= 2.0;
        }
        let times_the_charge = work / (charge.max(1.0) * instructions_a_unit);
        let times_the_limit = match sought {
            Sought::Dear => {
                let work_before_the_limit = work * (units_allowed() / charge.max(1.0)).min(1.0);
                work_before_the_limit / (units_allowed() * instructions_a_unit)
            }
            Sought::Cheap => (charge / units_allowed()).min(1.0),
        };
        Self {
            sought,
            times_the_charge,
            times_the_limit,
            growth_of_the_work,
            growth_of_the_charge,
        }
    }

    fn times_mischarged(self) -> f64 {
        match self.sought {
            Sought::Dear => self.times_the_charge,
            Sought::Cheap => self.times_the_charge.max(f64::MIN_POSITIVE).recip(),
        }
    }

    #[must_use]
    pub fn score(self) -> f64 {
        self.times_the_limit.max(f64::MIN_POSITIVE).log2()
            + self
                .times_mischarged()
                .clamp(LEAST_RATIO_SCORED, MOST_RATIO_SCORED)
                .log2()
    }

    #[must_use]
    pub fn passes_what_is_allowed(self) -> bool {
        self.times_mischarged() > MOST_TIMES_MISCHARGED
            && self.times_the_limit > LEAST_SHARE_OF_THE_LIMIT_WORTH_REPORTING
    }
}

fn length_of(cost: &Cost) -> f64 {
    as_float(u64::try_from(cost.written.max(cost.file_bytes)).unwrap_or(u64::MAX)).max(1.0)
}

fn believed(growth: f64, belief: Belief) -> f64 {
    let growth = growth.clamp(LEAST_GROWTH, MOST_GROWTH);
    match belief {
        Belief::WhileSearching => 2.0 * (growth / 2.0).powf(SHARE_OF_AN_UNUSUAL_GROWTH_BELIEVED),
        Belief::WhenProving => growth,
    }
}

#[must_use]
pub fn times_the_charge(cost: &Cost, small: &Cost) -> f64 {
    let work = as_float(cost.instructions.saturating_sub(small.instructions));
    let charge = as_float(cost.units.saturating_sub(small.units)).max(1.0);
    work / (charge * as_float(INSTRUCTIONS_A_UNIT_STANDS_FOR))
}
