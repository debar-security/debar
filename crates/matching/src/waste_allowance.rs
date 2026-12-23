pub(crate) struct WasteAllowance {
    parts_left: u64,
    parts_for_a_byte_reached: u64,
    reached: usize,
    parts_counted: u64,
}

impl WasteAllowance {
    pub(crate) const fn of(parts_at_first: u64, parts_for_a_byte_reached: u64) -> Self {
        Self {
            parts_left: parts_at_first,
            parts_for_a_byte_reached,
            reached: 0,
            parts_counted: 0,
        }
    }

    pub(crate) fn reach(&mut self, at: usize) {
        let further = u64::try_from(at.saturating_sub(self.reached)).unwrap_or(u64::MAX);
        self.parts_left = self
            .parts_left
            .saturating_add(further.saturating_mul(self.parts_for_a_byte_reached));
        self.reached = self.reached.max(at);
    }

    pub(crate) const fn allow_what_going_without_cost(&mut self, parts: u64) {
        self.parts_left = self.parts_left.saturating_add(parts);
    }

    pub(crate) const fn goes_on_after(&mut self, parts_of_the_search: u64) {
        self.parts_counted = parts_of_the_search;
    }

    pub(crate) const fn wasted_up_to(&mut self, parts_of_the_search: u64) {
        let parts = parts_of_the_search.saturating_sub(self.parts_counted);
        self.parts_left = self.parts_left.saturating_sub(parts);
        self.parts_counted = parts_of_the_search;
    }

    pub(crate) const fn is_spent(&self) -> bool {
        self.parts_left == 0
    }
}

#[cfg(test)]
mod tests {
    use super::WasteAllowance;

    #[test]
    fn what_may_be_wasted_grows_with_bytes_reached_for_the_first_time_and_with_what_going_without_cost()
     {
        let mut allowance = WasteAllowance::of(5_000, 2);
        allowance.wasted_up_to(2_000);
        allowance.wasted_up_to(5_000);
        assert!(allowance.is_spent());

        allowance.goes_on_after(0);
        allowance.reach(10);
        allowance.wasted_up_to(19);
        assert!(!allowance.is_spent());

        allowance.reach(10);
        allowance.wasted_up_to(20);
        assert!(allowance.is_spent());

        allowance.allow_what_going_without_cost(5);
        allowance.wasted_up_to(24);
        assert!(!allowance.is_spent());

        allowance.wasted_up_to(25);
        assert!(allowance.is_spent());
    }
}
