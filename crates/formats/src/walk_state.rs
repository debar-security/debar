pub const WALK_STATE_HELD_PER_LEVEL_BYTES: usize = larger(
    crate::pdf::WALK_STATE_HELD_BYTES,
    larger(
        crate::cabinet::WALK_STATE_HELD_BYTES,
        crate::seven_zip::WALK_STATE_HELD_BYTES,
    ),
);

const fn larger(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
}
