use debar_platform::input::InputError;

use crate::rar::headers::Rar5Distances;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar5_blocks::{EXTENDED_DISTANCE_SYMBOLS, LENGTH_SYMBOLS, Tables};

const LENGTHS: [Interval; LENGTH_SYMBOLS] = adjoining_from(2, 8, 4);
const DISTANCES: [Interval; EXTENDED_DISTANCE_SYMBOLS] = adjoining_from(1, 4, 2);
const LOW_DISTANCE_BITS: u32 = 4;
const LAST_ORDINARY_PLACE: u64 = 0xffff_ffff;
pub const LONGEST_MATCH: u64 = lengthened_for(u64::MAX, end_of_the_last(&LENGTHS));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Interval {
    first: u64,
    place_bits: u32,
}

const fn adjoining_from<const SYMBOLS: usize>(
    smallest: u64,
    symbols_of_one_value: usize,
    symbols_of_each_width: usize,
) -> [Interval; SYMBOLS] {
    let mut intervals = [Interval {
        first: smallest,
        place_bits: 0,
    }; SYMBOLS];
    let mut unset = intervals.as_mut_slice();
    let mut first = smallest;
    let mut place_bits = 0u32;
    let mut width = 1u64;
    let mut left_of_this_width = symbols_of_one_value;
    while let [interval, rest @ ..] = unset {
        if left_of_this_width == 0 {
            place_bits = place_bits.saturating_add(1);
            width = width.saturating_mul(2);
            left_of_this_width = symbols_of_each_width;
        }
        *interval = Interval { first, place_bits };
        first = first.saturating_add(width);
        left_of_this_width = left_of_this_width.saturating_sub(1);
        unset = rest;
    }
    intervals
}

const fn end_of_the_last(intervals: &[Interval]) -> u64 {
    match intervals {
        [.., last] => last
            .first
            .saturating_add(1u64.wrapping_shl(last.place_bits))
            .saturating_sub(1),
        [] => 0,
    }
}

const fn lengthened_for(distance: u64, length: u64) -> u64 {
    length.saturating_add(match distance {
        0..=0x100 => 0,
        0x101..=0x2000 => 1,
        0x2001..=0x4_0000 => 2,
        0x4_0001.. => 3,
    })
}

fn interval_of(symbol: u16, intervals: &[Interval]) -> Option<Interval> {
    intervals.get(usize::from(symbol)).copied()
}

pub fn length_of(symbol: u16, bits: &mut PackedBits<'_>) -> Result<u64, InputError> {
    let Some(lengths) = interval_of(symbol, &LENGTHS) else {
        return Ok(0);
    };
    let place = bits.bits(lengths.place_bits)?;
    Ok(lengths.first.saturating_add(u64::from(place)))
}

pub fn distance_of(
    tables: &Tables,
    distances: Rar5Distances,
    bits: &mut PackedBits<'_>,
) -> Result<u64, InputError> {
    let symbol = tables.distance.read_from(bits)?;
    let Some(interval) = interval_of(symbol, &DISTANCES) else {
        return Ok(0);
    };
    let place = match interval.place_bits.checked_sub(LOW_DISTANCE_BITS) {
        None => u64::from(bits.bits(interval.place_bits)?),
        Some(high_bits) => {
            let sixteens = bits.wide_bits(high_bits)?;
            let ones = tables.low_distance.read_from(bits)?;
            sixteens.saturating_mul(16).saturating_add(u64::from(ones))
        }
    };
    let distance = interval.first.saturating_add(place);
    Ok(match distances {
        Rar5Distances::Base => distance & LAST_ORDINARY_PLACE,
        Rar5Distances::Extended => distance,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub distance: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recency {
    Latest,
    OneBefore,
    TwoBefore,
    ThreeBefore,
}

#[derive(Default)]
pub struct RecentMatches {
    distances: [u64; 4],
    length: u64,
}

impl RecentMatches {
    pub fn latest(&self) -> Option<Match> {
        let [distance, ..] = self.distances;
        (self.length > 0).then_some(Match {
            distance,
            length: self.length,
        })
    }

    pub const fn matched_at(&mut self, distance: u64, length: u64) -> Match {
        let [latest, one_before, two_before, _] = self.distances;
        self.distances = [distance, latest, one_before, two_before];
        self.length = lengthened_for(distance, length);
        Match {
            distance,
            length: self.length,
        }
    }

    pub const fn matched_again_at(&mut self, recency: Recency, length: u64) -> Match {
        let [latest, one, two, three] = self.distances;
        let (distance, others) = match recency {
            Recency::Latest => (latest, [one, two, three]),
            Recency::OneBefore => (one, [latest, two, three]),
            Recency::TwoBefore => (two, [latest, one, three]),
            Recency::ThreeBefore => (three, [latest, one, two]),
        };
        let [second, third, fourth] = others;
        self.distances = [distance, second, third, fourth];
        self.length = length;
        Match { distance, length }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;
    use crate::object::Object;
    use crate::rar::rar_codes::RarCode;
    use crate::rar::rar5_blocks::LOW_DISTANCE_SYMBOLS;

    fn intervals_at(symbols: &[u16], intervals: &[Interval]) -> Vec<Option<(u64, u32)>> {
        symbols
            .iter()
            .map(|symbol| interval_of(*symbol, intervals))
            .map(|found| found.map(|interval| (interval.first, interval.place_bits)))
            .collect()
    }

    #[test]
    fn the_length_symbols_cut_2_to_4097_into_adjoining_intervals() {
        assert_eq!(
            intervals_at(&[0, 7, 8, 11, 12, 43, 44], &LENGTHS),
            [
                Some((2, 0)),
                Some((9, 0)),
                Some((10, 1)),
                Some((16, 1)),
                Some((18, 2)),
                Some((3_586, 9)),
                None,
            ]
        );
        assert_eq!(end_of_the_last(&LENGTHS), 4_097);
        assert_eq!(LONGEST_MATCH, 4_100);
    }

    #[test]
    fn the_distance_symbols_cut_the_distances_from_1_into_halves_of_each_doubling() {
        assert_eq!(
            intervals_at(&[0, 3, 4, 5, 6, 63], &DISTANCES),
            [
                Some((1, 0)),
                Some((4, 0)),
                Some((5, 1)),
                Some((7, 1)),
                Some((9, 2)),
                Some((0xc000_0001, 30)),
            ]
        );
        assert_eq!(end_of_the_last(&DISTANCES), 1 << 40);
    }

    #[test]
    fn the_last_extended_distance_is_read_from_all_its_bits() {
        let packed = Object::held(
            vec![0b0111_1111, 0xff, 0xff, 0xff, 0xff],
            WorkMeter::unlimited(),
        );
        let code_of_the_last = |symbols: usize| {
            let mut lengths = vec![0; symbols];
            *lengths.last_mut().unwrap() = 1;
            RarCode::of(&lengths, &packed).unwrap()
        };
        let tables = Tables {
            main: code_of_the_last(1),
            distance: code_of_the_last(EXTENDED_DISTANCE_SYMBOLS),
            low_distance: code_of_the_last(LOW_DISTANCE_SYMBOLS),
            length: code_of_the_last(LENGTH_SYMBOLS),
        };
        let mut bits = PackedBits::new(packed.clone());
        assert_eq!(
            distance_of(&tables, Rar5Distances::Extended, &mut bits).unwrap(),
            1 << 40
        );
    }

    #[test]
    fn a_match_grows_by_one_for_each_distance_it_lies_beyond() {
        for (distance, length) in [
            (0x100, 5),
            (0x101, 6),
            (0x2000, 6),
            (0x2001, 7),
            (0x4_0000, 7),
            (0x4_0001, 8),
        ] {
            let mut recent = RecentMatches::default();
            let new = recent.matched_at(distance, 5);
            assert_eq!(new, Match { distance, length });
            assert_eq!(recent.latest(), Some(new));
        }
    }

    #[test]
    fn a_distance_used_again_comes_first_and_the_others_keep_their_order() {
        let mut recent = RecentMatches::default();
        assert_eq!(recent.latest(), None);
        for distance in [1, 2, 3, 4, 5] {
            recent.matched_at(distance, 9);
        }
        for (recency, distance) in [
            (Recency::ThreeBefore, 2),
            (Recency::TwoBefore, 4),
            (Recency::OneBefore, 2),
            (Recency::Latest, 2),
            (Recency::ThreeBefore, 3),
        ] {
            assert_eq!(
                recent.matched_again_at(recency, 6),
                Match {
                    distance,
                    length: 6
                }
            );
        }
    }
}
