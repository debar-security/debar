const PARTS_GONE_WITHOUT_FOR_A_PART_WASTED: u64 = 2;

pub(crate) struct WasteAllowance {
    parts_allowed: u64,
    parts_wasted: u64,
    parts_for_a_byte_reached: u64,
    reached: usize,
    parts_counted: u64,
}

impl WasteAllowance {
    pub(crate) const fn of(parts_at_first: u64, parts_for_a_byte_reached: u64) -> Self {
        Self {
            parts_allowed: parts_at_first,
            parts_wasted: 0,
            parts_for_a_byte_reached,
            reached: 0,
            parts_counted: 0,
        }
    }

    pub(crate) fn reach(&mut self, at: usize) {
        let further = u64::try_from(at.saturating_sub(self.reached)).unwrap_or(u64::MAX);
        self.allow(further.saturating_mul(self.parts_for_a_byte_reached));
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

    pub(crate) const fn is_spent(&self) -> bool {
        self.parts_wasted >= self.parts_allowed
    }
}

#[cfg(test)]
mod tests {
    use super::WasteAllowance;

    #[test]
    fn what_may_be_wasted_grows_with_bytes_reached_for_the_first_time() {
        let mut allowance = WasteAllowance::of(5_000, 2);
        allowance.wasted_up_to(2_000);
        allowance.wasted_up_to(4_999);
        assert!(!allowance.is_spent());
        allowance.wasted_up_to(5_000);
        assert!(allowance.is_spent());

        allowance.goes_on_after(0);
        allowance.reach(10);
        allowance.wasted_up_to(19);
        assert!(!allowance.is_spent());

        allowance.reach(10);
        allowance.wasted_up_to(20);
        assert!(allowance.is_spent());
    }

    #[test]
    fn what_was_wasted_beyond_the_allowance_is_owed_until_going_without_has_cost_twice_as_much() {
        let mut allowance = WasteAllowance::of(100, 0);
        allowance.wasted_up_to(1_100);
        allowance.went_without_for(2_000);
        assert!(allowance.is_spent());

        allowance.went_without_for(2);
        assert!(!allowance.is_spent());
    }
}
