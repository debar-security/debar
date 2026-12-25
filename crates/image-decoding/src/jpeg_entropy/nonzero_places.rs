#[cfg(test)]
use crate::jpeg_entropy::CoefficientBlock;
use crate::jpeg_entropy::{BLOCK_SAMPLES, Block, LAST_COEFFICIENT, natural_index};

const FIRST: u64 = 1;
const IN_THE_LAST_FOUR_ROWS: u64 = places_whose_natural_index_has(0b10_0000);
const IN_THE_LAST_FOUR_COLUMNS: u64 = places_whose_natural_index_has(0b00_0100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NonzeroPlaces(u64);

impl NonzeroPlaces {
    pub(crate) const NONE: Self = Self(0);

    #[cfg(test)]
    pub(crate) fn of(block: &CoefficientBlock) -> Self {
        Self::where_true(|natural| block.get(natural).is_some_and(|value| *value != 0))
    }

    pub(crate) fn of_a_quantisation(table: &Block) -> Self {
        Self::where_true(|natural| table.get(natural).is_some_and(|value| *value != 0))
    }

    fn where_true(is_nonzero: impl Fn(usize) -> bool) -> Self {
        Self(
            (0..BLOCK_SAMPLES)
                .filter(|position| is_nonzero(natural_index(*position)))
                .fold(0, |places, position| places | bit_of(position)),
        )
    }

    #[inline]
    pub(crate) fn mark(&mut self, position: usize, value: i16) {
        let bit = bit_of(position);
        self.0 = (self.0 & !bit) | if value == 0 { 0 } else { bit };
    }

    pub(crate) const fn are_only_the_first(self) -> bool {
        self.0 & !FIRST == 0
    }

    pub(crate) const fn lie_in_the_first_four_rows(self) -> bool {
        self.0 & IN_THE_LAST_FOUR_ROWS == 0
    }

    pub(crate) const fn lie_in_the_first_four_columns(self) -> bool {
        self.0 & IN_THE_LAST_FOUR_COLUMNS == 0
    }

    pub(crate) const fn also_in(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub(crate) const fn positions(self) -> Positions {
        Positions(self.0)
    }

    #[inline]
    pub(crate) fn between(self, from: usize, to: usize) -> Self {
        Self(self.0 & all_between(from, to))
    }

    #[inline]
    pub(crate) fn zero_after_skipping(self, zeros: usize, from: usize, to: usize) -> Option<usize> {
        let mut zero_places = !self.0 & all_between(from, to);
        for _ in 0..zeros {
            zero_places &= zero_places.wrapping_sub(1);
        }
        Self(zero_places).positions().next()
    }
}

pub(crate) struct Positions(u64);

impl Iterator for Positions {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        if self.0 == 0 {
            return None;
        }
        let position = usize::try_from(self.0.trailing_zeros()).ok()?;
        self.0 &= self.0.wrapping_sub(1);
        Some(position)
    }
}

#[inline]
fn bit_of(position: usize) -> u64 {
    FIRST.wrapping_shl(u32::try_from(position & LAST_COEFFICIENT).unwrap_or(0))
}

#[inline]
fn all_between(from: usize, to: usize) -> u64 {
    if from > to {
        return 0;
    }
    let up_to = bit_of(to);
    up_to | up_to.wrapping_sub(bit_of(from))
}

const fn places_whose_natural_index_has(bit: usize) -> u64 {
    let mut places = 0;
    let mut position = 0_u32;
    let mut naturals = crate::jpeg_segments::ZIGZAG_TO_NATURAL.as_slice();
    while let [natural, rest @ ..] = naturals {
        if position < u64::BITS && *natural & bit != 0 {
            places |= FIRST.wrapping_shl(position);
        }
        position = position.wrapping_add(1);
        naturals = rest;
    }
    places
}
