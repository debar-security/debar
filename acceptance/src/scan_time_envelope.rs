pub const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
pub const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;

#[must_use]
pub fn most_instructions_for(units_charged: u64) -> u64 {
    units_charged
        .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
        .saturating_mul(MOST_WORK_DONE_FOR_THE_WORK_CHARGED)
}

#[cfg(test)]
mod tests {
    use super::most_instructions_for;

    #[test]
    fn the_bound_is_twice_the_instructions_charged() {
        assert_eq!(most_instructions_for(10), 700);
    }
}
