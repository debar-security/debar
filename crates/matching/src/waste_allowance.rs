use crate::work_meter::PARTS_OF_A_LAZY_STEP;

const PARTS_GONE_WITHOUT_FOR_A_PART_WASTED: u64 = 4;
const PARTS_SAVED_FOR_A_PART_GONE_WITHOUT: u64 = 4;

pub(crate) struct WasteAllowance {
    parts_allowed: u64,
    parts_wasted: u64,
    reached: usize,
    parts_counted: u64,
    parts_a_byte_saves: u64,
    parts_that_may_be_saved: u64,
    parts_saved_by_the_last_step: u64,
    is_measured_since_it_went_on: bool,
}

impl WasteAllowance {
    pub(crate) const fn of(parts_at_first: u64) -> Self {
        Self {
            parts_allowed: parts_at_first,
            parts_wasted: 0,
            reached: 0,
            parts_counted: 0,
            parts_a_byte_saves: PARTS_OF_A_LAZY_STEP,
            parts_that_may_be_saved: 0,
            parts_saved_by_the_last_step: 0,
            is_measured_since_it_went_on: false,
        }
    }

    pub(crate) fn reach(&mut self, at: usize) {
        self.parts_saved_by_the_last_step = self
            .further_to(at)
            .saturating_mul(self.parts_a_byte_saves.saturating_sub(PARTS_OF_A_LAZY_STEP))
            .min(self.parts_that_may_be_saved);
        self.pass(at);
    }

    fn pass(&mut self, at: usize) {
        self.allow(self.further_to(at).saturating_mul(PARTS_OF_A_LAZY_STEP));
        self.reached = self.reached.max(at);
    }

    fn further_to(&self, at: usize) -> u64 {
        u64::try_from(at.saturating_sub(self.reached)).unwrap_or(u64::MAX)
    }

    pub(crate) const fn went_without_for(&mut self, parts: u64) {
        self.allow(parts / PARTS_GONE_WITHOUT_FOR_A_PART_WASTED);
        self.parts_that_may_be_saved = self
            .parts_that_may_be_saved
            .saturating_add(parts.saturating_mul(PARTS_SAVED_FOR_A_PART_GONE_WITHOUT));
    }

    pub(crate) fn a_byte_without_costs(&mut self, parts: u64) {
        self.parts_a_byte_saves = if self.is_measured_since_it_went_on {
            self.parts_a_byte_saves.min(parts)
        } else {
            parts
        };
        self.is_measured_since_it_went_on = true;
    }

    const fn allow(&mut self, parts: u64) {
        self.parts_allowed = self.parts_allowed.saturating_add(parts);
    }

    pub(crate) fn goes_on_at(&mut self, from: usize, parts_of_the_search: u64) {
        self.pass(from);
        self.is_measured_since_it_went_on = false;
        self.parts_saved_by_the_last_step = 0;
        self.parts_counted = parts_of_the_search;
    }

    pub(crate) const fn wasted_up_to(&mut self, parts_of_the_search: u64) {
        let parts = parts_of_the_search.saturating_sub(self.parts_counted);
        let saved = if parts < self.parts_saved_by_the_last_step {
            parts
        } else {
            self.parts_saved_by_the_last_step
        };
        self.parts_saved_by_the_last_step = self.parts_saved_by_the_last_step.saturating_sub(saved);
        self.parts_that_may_be_saved = self.parts_that_may_be_saved.saturating_sub(saved);
        self.parts_wasted = self
            .parts_wasted
            .saturating_add(parts.saturating_sub(saved));
        self.parts_counted = parts_of_the_search;
    }

    pub(crate) const fn is_spent_at(&self) -> u64 {
        self.parts_counted
            .saturating_add(self.parts_left())
            .saturating_add(self.parts_saved_by_the_last_step)
    }

    pub(crate) const fn parts_left(&self) -> u64 {
        self.parts_allowed.saturating_sub(self.parts_wasted)
    }

    pub(crate) const fn is_spent(&self) -> bool {
        self.parts_wasted >= self.parts_allowed
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::{
        PARTS_GONE_WITHOUT_FOR_A_PART_WASTED, PARTS_SAVED_FOR_A_PART_GONE_WITHOUT, WasteAllowance,
    };
    use crate::work_meter::PARTS_OF_A_LAZY_STEP;

    #[test]
    fn a_step_may_be_wasted_for_each_byte_reached_for_the_first_time() {
        let mut allowance = WasteAllowance::of(5_000);
        allowance.wasted_up_to(2_000);
        allowance.wasted_up_to(4_999);
        assert!(!allowance.is_spent());
        assert_eq!(allowance.is_spent_at(), 5_000);
        allowance.wasted_up_to(5_000);
        assert!(allowance.is_spent());

        allowance.goes_on_at(0, 0);
        allowance.reach(10);
        assert_eq!(allowance.is_spent_at(), 10 * PARTS_OF_A_LAZY_STEP);
        allowance.reach(10);
        allowance.wasted_up_to(10 * PARTS_OF_A_LAZY_STEP);
        assert!(allowance.is_spent());
    }

    #[test]
    fn a_byte_reached_pays_for_reaching_it_as_much_as_the_cheapest_stretch_without_costs() {
        let mut allowance = WasteAllowance::of(0);
        allowance.went_without_for(400);
        allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 50);
        allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 20);
        allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 90);
        allowance.goes_on_at(0, 0);
        allowance.reach(3);
        let steps = 3 * PARTS_OF_A_LAZY_STEP;
        assert_eq!(allowance.is_spent_at(), 100 + steps + 60);
        allowance.wasted_up_to(70);
        assert_eq!(allowance.parts_left(), 100 + steps - 10);
    }

    #[test]
    fn what_a_byte_saves_is_not_kept_for_the_bytes_after_it() {
        let mut allowance = WasteAllowance::of(0);
        allowance.went_without_for(400);
        allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 50);
        allowance.goes_on_at(0, 0);
        allowance.reach(10);
        allowance.wasted_up_to(1);
        allowance.reach(11);
        assert_eq!(
            allowance.is_spent_at(),
            1 + 100 + 11 * PARTS_OF_A_LAZY_STEP + 50
        );
    }

    #[test]
    fn no_more_is_saved_than_a_few_times_what_going_without_has_cost() {
        let mut allowance = WasteAllowance::of(0);
        allowance.went_without_for(400);
        allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 50);
        allowance.goes_on_at(0, 0);
        let most_saved = 400 * PARTS_SAVED_FOR_A_PART_GONE_WITHOUT;
        let steps = 1_000 * PARTS_OF_A_LAZY_STEP;
        allowance.reach(1_000);
        assert_eq!(allowance.is_spent_at(), 100 + steps + most_saved);
        allowance.wasted_up_to(most_saved);
        allowance.reach(2_000);
        assert_eq!(allowance.is_spent_at(), most_saved + 100 + 2 * steps);
    }

    #[test]
    fn a_byte_reached_saves_once_and_only_in_the_try_that_reached_it() {
        let after_reaching_ten = || {
            let mut allowance = WasteAllowance::of(0);
            allowance.went_without_for(400);
            allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 50);
            allowance.goes_on_at(0, 0);
            allowance.reach(10);
            allowance
        };
        let steps = 10 * PARTS_OF_A_LAZY_STEP;

        let mut spent_in_two_parts = after_reaching_ten();
        spent_in_two_parts.wasted_up_to(500);
        spent_in_two_parts.wasted_up_to(510);
        assert_eq!(spent_in_two_parts.parts_left(), 100 + steps - 10);

        let mut in_another_try = after_reaching_ten();
        in_another_try.goes_on_at(0, 0);
        assert_eq!(in_another_try.is_spent_at(), 100 + steps);
    }

    #[test]
    fn a_byte_the_whole_search_passed_saves_a_step_alone() {
        let mut allowance = WasteAllowance::of(0);
        allowance.went_without_for(400);
        allowance.a_byte_without_costs(PARTS_OF_A_LAZY_STEP + 50);
        allowance.goes_on_at(10, 0);
        assert_eq!(allowance.parts_left(), 100 + 10 * PARTS_OF_A_LAZY_STEP);
    }

    #[test]
    fn what_was_wasted_beyond_the_allowance_is_owed_until_going_without_has_cost_more() {
        let mut allowance = WasteAllowance::of(100);
        allowance.wasted_up_to(1_100);
        allowance.went_without_for(1_000 * PARTS_GONE_WITHOUT_FOR_A_PART_WASTED);
        assert!(allowance.is_spent());

        allowance.went_without_for(PARTS_GONE_WITHOUT_FOR_A_PART_WASTED);
        assert!(!allowance.is_spent());
    }
}
