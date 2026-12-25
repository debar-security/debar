pub const WALK_STATE_HELD_PER_LEVEL_BYTES: usize = larger(
    larger(
        crate::cabinet::WALK_STATE_HELD_BYTES,
        crate::seven_zip::WALK_STATE_HELD_BYTES,
    ),
    crate::help_file::WALK_STATE_HELD_BYTES,
);

const fn larger(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
}
