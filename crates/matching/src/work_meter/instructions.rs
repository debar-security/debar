pub(crate) const PARTS_OF_A_UNIT: u64 = 1024;
pub const INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS: u64 = 35;

#[inline]
pub(super) const fn parts_for_instructions(instructions: u64) -> u64 {
    instructions
        .saturating_mul(PARTS_OF_A_UNIT)
        .div_ceil(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS)
}

pub(super) fn all_of(counted: &[(u64, u64)]) -> u64 {
    counted
        .iter()
        .map(|(count, instructions)| count.saturating_mul(*instructions))
        .fold(0, u64::saturating_add)
}

pub(super) fn each(count: usize, instructions: u64) -> u64 {
    as_count(count).saturating_mul(instructions)
}

#[inline]
pub(super) fn as_count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
