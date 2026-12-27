pub(crate) const HELD_BESIDE_EACH_ALLOCATION: usize = 16;
pub(crate) const ROOM_A_GROWN_LIST_TAKES: usize = 2;

#[expect(
    clippy::as_conversions,
    reason = "a usize is never wider than a u64, as the assertion proves"
)]
pub(crate) const fn widened(bytes: usize) -> u64 {
    const { assert!(usize::BITS <= u64::BITS) };
    bytes as u64
}

pub(crate) fn list_bytes<T>(list: &Vec<T>) -> u64 {
    widened(list.capacity().saturating_mul(size_of::<T>()))
}
