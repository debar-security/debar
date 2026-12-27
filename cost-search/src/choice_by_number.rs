#[must_use]
pub fn choice_of<T: Copy>(choices: &[T], number: usize, otherwise: T) -> T {
    number
        .checked_rem(choices.len())
        .and_then(|at| choices.get(at))
        .copied()
        .unwrap_or(otherwise)
}
