use std::collections::VecDeque;

use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::prefix_codes::Decoded;

const BITS_OF_A_PLACE: u32 = 32;
const UNITS_FOR_A_CODE: u64 = 4;

pub struct CodesByPlace {
    forks: Vec<Fork>,
}

#[derive(Debug, Clone, Copy)]
struct Fork {
    on_a_set_bit: Branch,
    on_a_clear_bit: Branch,
}

#[derive(Debug, Clone, Copy)]
enum Branch {
    ToAFork(usize),
    ToASymbol(u16),
}

#[derive(Debug, Clone, Copy)]
struct PlacedSymbol {
    place: u32,
    symbol: u16,
}

impl CodesByPlace {
    pub fn of(lengths: &[u8], work: &WorkMeter) -> Result<Option<Self>, InputError> {
        work.charge_setup_within_the_budget(SetupWork::CanonicalCodeTable {
            lengths: lengths.len(),
        })?;
        let symbols = u64::try_from(lengths.len()).unwrap_or(u64::MAX);
        work.charge_within_the_budget(symbols.saturating_mul(UNITS_FOR_A_CODE))?;
        let placed = placed_symbols(lengths);
        let two_share_a_place = placed
            .array_windows()
            .any(|[before, next]| before.place == next.place);
        if two_share_a_place || placed.len() < 2 {
            return Ok(None);
        }
        Ok(Some(Self {
            forks: forks_between(&placed),
        }))
    }

    pub fn decode(
        &self,
        mut next_bit: impl FnMut() -> Result<Option<bool>, InputError>,
    ) -> Result<Decoded, InputError> {
        let mut at = 0usize;
        while let Some(fork) = self.forks.get(at) {
            let Some(bit) = next_bit()? else {
                return Ok(Decoded::InputEnded);
            };
            let branch = if bit {
                fork.on_a_set_bit
            } else {
                fork.on_a_clear_bit
            };
            match branch {
                Branch::ToAFork(next) => at = next,
                Branch::ToASymbol(symbol) => return Ok(Decoded::Symbol(symbol)),
            }
        }
        Ok(Decoded::NoSuchCode)
    }
}

fn placed_symbols(lengths: &[u8]) -> Vec<PlacedSymbol> {
    let mut longest_first: Vec<(u8, u16)> = lengths.iter().copied().zip(0..).collect();
    longest_first.sort_unstable_by(|one, other| other.cmp(one));
    let mut place = 0u32;
    let mut placed: Vec<PlacedSymbol> = longest_first
        .into_iter()
        .map(|(length, symbol)| {
            let taken = PlacedSymbol { place, symbol };
            place = place.wrapping_add(places_covered_by(length));
            taken
        })
        .collect();
    placed.sort_unstable_by_key(|symbol| symbol.place);
    placed
}

fn places_covered_by(length: u8) -> u32 {
    1u32.checked_shl(BITS_OF_A_PLACE.saturating_sub(u32::from(length)))
        .unwrap_or(0)
}

fn forks_between<'p>(placed: &'p [PlacedSymbol]) -> Vec<Fork> {
    let mut forks: Vec<Fork> = Vec::with_capacity(placed.len());
    let mut groups: VecDeque<&'p [PlacedSymbol]> = VecDeque::from([placed]);
    while let Some(group) = groups.pop_front() {
        let (before, after) = group.split_at(where_the_first_differing_bit_is_set(group));
        let popped = forks.len();
        let mut branch_to = |group: &'p [PlacedSymbol]| match group {
            [only] => Branch::ToASymbol(only.symbol),
            several => {
                groups.push_back(several);
                Branch::ToAFork(popped.saturating_add(groups.len()))
            }
        };
        let on_a_set_bit = branch_to(before);
        let on_a_clear_bit = branch_to(after);
        forks.push(Fork {
            on_a_set_bit,
            on_a_clear_bit,
        });
    }
    forks
}

fn where_the_first_differing_bit_is_set(group: &[PlacedSymbol]) -> usize {
    let first = group.first().map_or(0, |symbol| symbol.place);
    let last = group.last().map_or(0, |symbol| symbol.place);
    let differing = first ^ last;
    group.partition_point(|symbol| {
        (symbol.place ^ first).leading_zeros() > differing.leading_zeros()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::prefix_codes::PrefixCode;

    fn decoded(lengths: &[u8], bits: &str) -> Vec<u16> {
        let codes = CodesByPlace::of(lengths, &WorkMeter::unlimited())
            .unwrap()
            .expect("no two symbols share a place");
        let mut bits = bits.chars().map(|bit| bit == '1');
        let mut symbols = Vec::new();
        while let Decoded::Symbol(symbol) = codes.decode(|| Ok(bits.next())).unwrap() {
            symbols.push(symbol);
        }
        symbols
    }

    #[test]
    fn a_full_table_is_read_as_the_canonical_codes_are() {
        let lengths = [2, 3, 3, 2, 4, 4, 3];
        let bits = "0010001011101111100111000010111101010110";
        let canonical = PrefixCode::canonical(&lengths, &WorkMeter::unlimited()).unwrap();
        let mut left = bits.chars().map(|bit| bit == '1');
        let mut expected = Vec::new();
        while let Decoded::Symbol(symbol) = canonical.decode(|| Ok(left.next())).unwrap() {
            expected.push(symbol);
        }
        assert!(expected.len() > 10);
        assert_eq!(decoded(&lengths, bits), expected);
    }

    #[test]
    fn a_code_is_read_only_as_far_as_it_differs_from_the_others() {
        assert_eq!(decoded(&[3, 3, 3], "0101100"), [0, 1, 2, 0, 0]);
        assert_eq!(decoded(&[20, 20, 20], "0101100"), [0, 1, 2, 0, 0]);
    }

    #[test]
    fn a_table_with_too_many_codes_is_read_unless_two_share_a_place() {
        let read = |lengths: &[u8]| {
            CodesByPlace::of(lengths, &WorkMeter::unlimited())
                .unwrap()
                .is_some()
        };
        assert!(read(&[3, 1, 1]));
        assert!(!read(&[1, 1, 1]));
        assert!(!read(&[1, 1, 1, 1]));
    }
}
