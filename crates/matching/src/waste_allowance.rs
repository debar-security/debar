use crate::work_meter::PARTS_OF_A_LAZY_STEP;

const PARTS_GONE_WITHOUT_FOR_A_PART_WASTED: u64 = 4;

pub(crate) struct WasteAllowance {
    parts_allowed: u64,
    parts_wasted: u64,
    reached: usize,
    parts_counted: u64,
}

impl WasteAllowance {
    pub(crate) const fn of(parts_at_first: u64) -> Self {
        Self {
            parts_allowed: parts_at_first,
            parts_wasted: 0,
            reached: 0,
            parts_counted: 0,
        }
    }

    pub(crate) fn reach(&mut self, at: usize) {
        let further = u64::try_from(at.saturating_sub(self.reached)).unwrap_or(u64::MAX);
        self.allow(further.saturating_mul(PARTS_OF_A_LAZY_STEP));
        self.reached = self.reached.max(at);
    }

    pub(crate) const fn went_without_for(&mut self, parts: u64) {
        self.allow(parts / PARTS_GONE_WITHOUT_FOR_A_PART_WASTED);
    }

    const fn allow(&mut self, parts: u64) {
        self.parts_allowed = self.parts_allowed.saturating_add(parts);
    }

    pub(crate) const fn goes_on_after(&mut self, parts_of_the_search: u64) {
        self.parts_counted = parts_of_the_search;
    }

    pub(crate) const fn wasted_up_to(&mut self, parts_of_the_search: u64) {
        let parts = parts_of_the_search.saturating_sub(self.parts_counted);
        self.parts_wasted = self.parts_wasted.saturating_add(parts);
        self.parts_counted = parts_of_the_search;
    }

    pub(crate) const fn is_spent_at(&self) -> u64 {
        self.parts_counted.saturating_add(self.parts_left())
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
    use super::{PARTS_GONE_WITHOUT_FOR_A_PART_WASTED, WasteAllowance};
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

        allowance.goes_on_after(0);
        allowance.reach(10);
        assert_eq!(allowance.is_spent_at(), 10 * PARTS_OF_A_LAZY_STEP);
        allowance.reach(10);
        allowance.wasted_up_to(10 * PARTS_OF_A_LAZY_STEP);
        assert!(allowance.is_spent());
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
