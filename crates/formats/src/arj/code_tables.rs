use std::ops::Range;

use crate::arj::bit_window::BITS_SHOWN;

const LONGEST_CODE: usize = 16;
const EVERY_CODE_USED: u16 = 0;
pub const BRANCHES: usize = 1019;
const MOST_BRANCHES_FOLLOWED: usize = BRANCHES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSuchTable;

pub struct Branches {
    zero: Vec<u16>,
    one: Vec<u16>,
}

impl Branches {
    pub fn none_taken() -> Self {
        Self {
            zero: vec![0; BRANCHES],
            one: vec![0; BRANCHES],
        }
    }
}

pub struct CodeTable {
    first_bits: u32,
    by_first_bits: Vec<u16>,
}

#[derive(Clone, Copy)]
enum Place {
    ByFirstBits(usize),
    AfterAZero(usize),
    AfterAOne(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    Symbol(u16),
    NoSymbol,
}

impl CodeTable {
    pub fn empty(first_bits: u32) -> Self {
        let places = 1usize.checked_shl(first_bits).unwrap_or(0);
        Self {
            first_bits,
            by_first_bits: vec![0; places],
        }
    }

    pub fn every_code_is(&mut self, symbol: u16) {
        self.by_first_bits.fill(symbol);
    }

    pub fn symbol_of(&self, shown: u16, symbols: u16, branches: &Branches) -> Found {
        let first = u32::from(shown)
            .checked_shr(BITS_SHOWN.saturating_sub(self.first_bits))
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| self.by_first_bits.get(at))
            .copied()
            .unwrap_or(0);
        if first < symbols {
            return Found::Symbol(first);
        }
        let mut reached = first;
        let mut bit = 1u16
            .checked_shl(self.bits_after_the_first().saturating_sub(1))
            .unwrap_or(0);
        for _ in 0..MOST_BRANCHES_FOLLOWED {
            let side = if shown & bit == 0 {
                &branches.zero
            } else {
                &branches.one
            };
            let Some(next) = side.get(usize::from(reached)) else {
                return Found::NoSymbol;
            };
            reached = *next;
            bit >>= 1;
            if reached < symbols {
                return Found::Symbol(reached);
            }
        }
        Found::NoSymbol
    }

    const fn bits_after_the_first(&self) -> u32 {
        BITS_SHOWN.saturating_sub(self.first_bits)
    }

    pub fn filled_from(
        &mut self,
        lengths: &[u8],
        branches: &mut Branches,
    ) -> Result<(), NoSuchTable> {
        let mut starts = starts_by_length(lengths)?;
        let after_the_first = self.bits_after_the_first();
        let used_by_short_codes = usize::try_from(self.first_bits)
            .ok()
            .and_then(|bits| starts.get(bits.saturating_add(1)))
            .copied()
            .unwrap_or(0);
        if used_by_short_codes != EVERY_CODE_USED {
            let from = usize::from(
                used_by_short_codes
                    .checked_shr(after_the_first)
                    .unwrap_or(0),
            );
            if let Some(unused) = self.by_first_bits.get_mut(from..) {
                unused.fill(0);
            }
        }
        for (length, start) in (0u32..).zip(&mut starts) {
            if length <= self.first_bits {
                *start = start.checked_shr(after_the_first).unwrap_or(0);
            }
        }
        let mut next_branch = u16::try_from(lengths.len()).map_err(|_| NoSuchTable)?;
        for (symbol, length) in (0u16..).zip(lengths) {
            let length = u32::from(*length);
            if length == 0 {
                continue;
            }
            let Some(start) = usize::try_from(length)
                .ok()
                .and_then(|length| starts.get_mut(length))
            else {
                return Err(NoSuchTable);
            };
            let code = *start;
            if length <= self.first_bits {
                let places = space_of_a_code(self.first_bits, length);
                *start = code.saturating_add(places);
                self.give_a_short_code(symbol, code..*start)?;
            } else {
                *start = code.wrapping_add(space_of_a_code(BITS_SHOWN, length));
                self.give_a_long_code(symbol, code, length, &mut next_branch, branches)?;
            }
        }
        Ok(())
    }

    fn give_a_short_code(&mut self, symbol: u16, places: Range<u16>) -> Result<(), NoSuchTable> {
        self.by_first_bits
            .get_mut(usize::from(places.start)..usize::from(places.end))
            .ok_or(NoSuchTable)?
            .fill(symbol);
        Ok(())
    }

    fn give_a_long_code(
        &mut self,
        symbol: u16,
        code: u16,
        length: u32,
        next_branch: &mut u16,
        branches: &mut Branches,
    ) -> Result<(), NoSuchTable> {
        let after_the_first = self.bits_after_the_first();
        let mut place =
            Place::ByFirstBits(usize::from(code.checked_shr(after_the_first).unwrap_or(0)));
        let mut bit = 1u16
            .checked_shl(after_the_first.saturating_sub(1))
            .unwrap_or(0);
        for _ in self.first_bits..length {
            let mut branch = self.at(place, branches);
            if branch == 0 {
                let taken = usize::from(*next_branch);
                *branches.zero.get_mut(taken).ok_or(NoSuchTable)? = 0;
                *branches.one.get_mut(taken).ok_or(NoSuchTable)? = 0;
                branch = *next_branch;
                self.put(place, branch, branches);
                *next_branch = next_branch.saturating_add(1);
            }
            let branch = usize::from(branch);
            if branch >= BRANCHES {
                return Err(NoSuchTable);
            }
            place = if code & bit == 0 {
                Place::AfterAZero(branch)
            } else {
                Place::AfterAOne(branch)
            };
            bit >>= 1;
        }
        self.put(place, symbol, branches);
        Ok(())
    }

    fn at(&self, place: Place, branches: &Branches) -> u16 {
        match place {
            Place::ByFirstBits(at) => self.by_first_bits.get(at),
            Place::AfterAZero(branch) => branches.zero.get(branch),
            Place::AfterAOne(branch) => branches.one.get(branch),
        }
        .copied()
        .unwrap_or(0)
    }

    fn put(&mut self, place: Place, value: u16, branches: &mut Branches) {
        let slot = match place {
            Place::ByFirstBits(at) => self.by_first_bits.get_mut(at),
            Place::AfterAZero(branch) => branches.zero.get_mut(branch),
            Place::AfterAOne(branch) => branches.one.get_mut(branch),
        };
        if let Some(slot) = slot {
            *slot = value;
        }
    }
}

fn space_of_a_code(bits: u32, length: u32) -> u16 {
    1u16.checked_shl(bits.saturating_sub(length)).unwrap_or(0)
}

fn starts_by_length(lengths: &[u8]) -> Result<[u16; LONGEST_CODE + 2], NoSuchTable> {
    let mut counts = [0u16; LONGEST_CODE + 1];
    for length in lengths {
        let count = counts.get_mut(usize::from(*length)).ok_or(NoSuchTable)?;
        *count = count.saturating_add(1);
    }
    let mut starts = [0u16; LONGEST_CODE + 2];
    let mut start = 0u16;
    for (length, count) in (0u32..).zip(counts).skip(1) {
        start = start.wrapping_add(count.wrapping_mul(space_of_a_code(BITS_SHOWN, length)));
        if let Some(next) = usize::try_from(length)
            .ok()
            .and_then(|length| starts.get_mut(length.saturating_add(1)))
        {
            *next = start;
        }
    }
    if start == EVERY_CODE_USED {
        Ok(starts)
    } else {
        Err(NoSuchTable)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn table(first_bits: u32, lengths: &[u8]) -> (Result<(), NoSuchTable>, CodeTable, Branches) {
        let mut branches = Branches::none_taken();
        let mut table = CodeTable::empty(first_bits);
        let filled = table.filled_from(lengths, &mut branches);
        (filled, table, branches)
    }

    #[test]
    fn codes_are_given_shortest_first_and_in_symbol_order_within_a_length() {
        let lengths = [2, 0, 1, 4, 4, 3];
        for first_bits in [2, 3, 4, 8] {
            let (filled, table, branches) = table(first_bits, &lengths);
            assert_eq!(filled, Ok(()));
            for (shown, symbol) in [
                (0b0111_1111_1111_1111, 2),
                (0b1000_0000_0000_0000, 0),
                (0b1100_0000_0000_0000, 5),
                (0b1110_0000_0000_0000, 3),
                (0b1111_0000_0000_0000, 4),
            ] {
                assert_eq!(
                    table.symbol_of(shown, 6, &branches),
                    Found::Symbol(symbol),
                    "{first_bits} {shown:b}"
                );
            }
        }
    }

    #[test]
    fn lengths_that_leave_codes_unused_or_give_one_past_the_table_make_no_table() {
        for lengths in [&[1u8, 2][..], &[1], &[17, 1, 1], &[1, 1, 1, 1], &[1, 1, 1]] {
            assert_eq!(table(8, lengths).0, Err(NoSuchTable), "{lengths:?}");
        }
        assert_eq!(table(8, &[0, 0, 0]).0, Ok(()));
        assert_eq!(table(8, &[1, 1, 2, 2, 2, 2]).0, Ok(()));
    }

    #[test]
    fn branches_that_lead_to_themselves_are_followed_no_further_than_there_are_branches() {
        let mut branches = Branches::none_taken();
        *branches.zero.get_mut(20).unwrap() = 20;
        let mut table = CodeTable::empty(8);
        table.every_code_is(20);
        assert_eq!(table.symbol_of(0, 19, &branches), Found::NoSymbol);
        table.every_code_is(2000);
        assert_eq!(table.symbol_of(0, 19, &branches), Found::NoSymbol);
    }
}
