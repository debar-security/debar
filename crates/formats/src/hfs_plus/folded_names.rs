use std::cmp::Ordering;

struct FoldedUnits {
    first: u16,
    last: u16,
    step: u16,
    up_by: u16,
}

const fn folded(first: u16, last: u16, step: u16, up_by: u16) -> FoldedUnits {
    FoldedUnits {
        first,
        last,
        step,
        up_by,
    }
}

const FOLDED: [FoldedUnits; 68] = [
    folded(0x41, 0x5a, 1, 32),
    folded(0xc6, 0xc6, 1, 32),
    folded(0xd0, 0xd0, 1, 32),
    folded(0xd8, 0xd8, 1, 32),
    folded(0xde, 0xde, 1, 32),
    folded(0x110, 0x110, 1, 1),
    folded(0x126, 0x126, 1, 1),
    folded(0x132, 0x132, 1, 1),
    folded(0x13f, 0x141, 2, 1),
    folded(0x14a, 0x14a, 1, 1),
    folded(0x152, 0x152, 1, 1),
    folded(0x166, 0x166, 1, 1),
    folded(0x181, 0x181, 1, 210),
    folded(0x182, 0x184, 2, 1),
    folded(0x186, 0x186, 1, 206),
    folded(0x187, 0x187, 1, 1),
    folded(0x189, 0x18a, 1, 205),
    folded(0x18b, 0x18b, 1, 1),
    folded(0x18e, 0x18e, 1, 79),
    folded(0x18f, 0x18f, 1, 202),
    folded(0x190, 0x190, 1, 203),
    folded(0x191, 0x191, 1, 1),
    folded(0x193, 0x193, 1, 205),
    folded(0x194, 0x194, 1, 207),
    folded(0x196, 0x196, 1, 211),
    folded(0x197, 0x197, 1, 209),
    folded(0x198, 0x198, 1, 1),
    folded(0x19c, 0x19c, 1, 211),
    folded(0x19d, 0x19d, 1, 213),
    folded(0x19f, 0x19f, 1, 214),
    folded(0x1a2, 0x1a4, 2, 1),
    folded(0x1a7, 0x1a7, 1, 1),
    folded(0x1a9, 0x1a9, 1, 218),
    folded(0x1ac, 0x1ac, 1, 1),
    folded(0x1ae, 0x1ae, 1, 218),
    folded(0x1b1, 0x1b2, 1, 217),
    folded(0x1b3, 0x1b5, 2, 1),
    folded(0x1b7, 0x1b7, 1, 219),
    folded(0x1b8, 0x1b8, 1, 1),
    folded(0x1bc, 0x1bc, 1, 1),
    folded(0x1c4, 0x1c4, 1, 2),
    folded(0x1c5, 0x1c5, 1, 1),
    folded(0x1c7, 0x1c7, 1, 2),
    folded(0x1c8, 0x1c8, 1, 1),
    folded(0x1ca, 0x1ca, 1, 2),
    folded(0x1cb, 0x1cb, 1, 1),
    folded(0x1e4, 0x1e4, 1, 1),
    folded(0x1f1, 0x1f1, 1, 2),
    folded(0x1f2, 0x1f2, 1, 1),
    folded(0x391, 0x3a1, 1, 32),
    folded(0x3a3, 0x3a9, 1, 32),
    folded(0x3e2, 0x3ee, 2, 1),
    folded(0x402, 0x404, 2, 80),
    folded(0x405, 0x406, 1, 80),
    folded(0x408, 0x40b, 1, 80),
    folded(0x40f, 0x40f, 1, 80),
    folded(0x410, 0x418, 1, 32),
    folded(0x41a, 0x42f, 1, 32),
    folded(0x460, 0x474, 2, 1),
    folded(0x478, 0x480, 2, 1),
    folded(0x490, 0x4be, 2, 1),
    folded(0x4c3, 0x4c3, 1, 1),
    folded(0x4c7, 0x4c7, 1, 1),
    folded(0x4cb, 0x4cb, 1, 1),
    folded(0x531, 0x556, 1, 48),
    folded(0x10a0, 0x10c5, 1, 48),
    folded(0x2160, 0x216f, 1, 16),
    folded(0xff21, 0xff3a, 1, 32),
];

const PASSED_OVER: [std::ops::RangeInclusive<u16>; 4] = [
    0x200c..=0x200f,
    0x202a..=0x202e,
    0x206a..=0x206f,
    0xfeff..=0xfeff,
];

const LAST_OF_ALL: u16 = u16::MAX;

fn units(name: &[u8]) -> impl Iterator<Item = u16> {
    name.as_chunks().0.iter().copied().map(u16::from_be_bytes)
}

fn folded_unit(unit: u16) -> u16 {
    if unit == 0 {
        return LAST_OF_ALL;
    }
    let after = FOLDED.partition_point(|range| range.first <= unit);
    after
        .checked_sub(1)
        .and_then(|at| FOLDED.get(at))
        .filter(|range| {
            unit <= range.last && unit.saturating_sub(range.first).is_multiple_of(range.step)
        })
        .map_or(unit, |range| unit.saturating_add(range.up_by))
}

pub fn compared_without_regard_to_case(one: &[u8], other: &[u8]) -> Ordering {
    let ranked = |name| {
        units(name)
            .filter(|unit| !PASSED_OVER.iter().any(|range| range.contains(unit)))
            .map(folded_unit)
    };
    ranked(one).cmp(ranked(other))
}

pub fn compared_by_units(one: &[u8], other: &[u8]) -> Ordering {
    units(one).cmp(units(other))
}
