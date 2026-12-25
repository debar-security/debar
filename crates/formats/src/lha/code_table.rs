use crate::lha::bit_input::{BITS_SHOWN, BitInput};
use crate::lha::stopped::Stopped;

const LONGEST_CODE: usize = 32;
const LENGTHS: usize = LONGEST_CODE + 1;
const EVERY_CODE: u64 = 1 << 32;

pub struct CodeTable {
    first_bits: u32,
    by_first_bits: Vec<Short>,
    longer: Vec<Longer>,
    symbols: Vec<u16>,
    only: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Short {
    symbol: u16,
    bits: u16,
}

#[derive(Debug, Clone, Copy)]
struct Longer {
    bits: u32,
    codes_end_at: u64,
    first_code: u64,
    first_place: usize,
}

impl CodeTable {
    pub fn looking_up(first_bits: u32) -> Self {
        let places = 1usize.checked_shl(first_bits).unwrap_or(0);
        Self {
            first_bits,
            by_first_bits: vec![Short::default(); places],
            longer: Vec::new(),
            symbols: Vec::new(),
            only: Some(0),
        }
    }

    pub const fn gives_only(&mut self, symbol: u16) {
        self.only = Some(symbol);
    }

    pub fn gives_nothing(&mut self) {
        self.only = None;
        self.longer.clear();
        self.by_first_bits.fill(Short::default());
    }

    pub fn gives_by(&mut self, lengths: &[u8]) -> Result<(), Stopped> {
        let mut counts = [0u32; LENGTHS];
        for length in lengths {
            let count = counts
                .get_mut(usize::from(*length))
                .ok_or(Stopped::AtDamage)?;
            *count = count.saturating_add(1);
        }
        let taken = (1u32..)
            .zip(counts.iter().skip(1))
            .fold(0u64, |taken, (length, count)| {
                taken.saturating_add(u64::from(*count).saturating_mul(space_of(length)))
            });
        if taken != EVERY_CODE {
            return Err(Stopped::AtDamage);
        }
        self.only = None;
        self.symbols_in_code_order(lengths, &counts);
        self.codes_given(&counts);
        Ok(())
    }

    fn symbols_in_code_order(&mut self, lengths: &[u8], counts: &[u32; LENGTHS]) {
        let mut places = [0usize; LENGTHS];
        let mut next = 0usize;
        for (place, count) in places.iter_mut().zip(counts).skip(1) {
            *place = next;
            next = next.saturating_add(usize::try_from(*count).unwrap_or(0));
        }
        self.symbols.clear();
        self.symbols.resize(next, 0);
        for (symbol, length) in (0u16..).zip(lengths) {
            if *length > 0
                && let Some(place) = places.get_mut(usize::from(*length))
            {
                if let Some(slot) = self.symbols.get_mut(*place) {
                    *slot = symbol;
                }
                *place = place.saturating_add(1);
            }
        }
    }

    fn codes_given(&mut self, counts: &[u32; LENGTHS]) {
        self.longer.clear();
        let mut starts_at = 0u64;
        let mut place = 0usize;
        for (length, count) in (1u32..).zip(counts.iter().skip(1)) {
            let count = usize::try_from(*count).unwrap_or(0);
            if count == 0 {
                continue;
            }
            let next = place.saturating_add(count);
            let ends_at = u64::try_from(count)
                .unwrap_or(0)
                .saturating_mul(space_of(length))
                .saturating_add(starts_at);
            if length <= self.first_bits {
                self.short_codes_given(length, starts_at, place..next);
            } else {
                self.longer.push(Longer {
                    bits: length,
                    codes_end_at: ends_at,
                    first_code: starts_at,
                    first_place: place,
                });
            }
            place = next;
            starts_at = ends_at;
        }
        if let Some(from) = self
            .longer
            .first()
            .map(|first| self.place_by_first_bits(first.first_code))
            && let Some(unknown) = self.by_first_bits.get_mut(from..)
        {
            unknown.fill(Short::default());
        }
    }

    fn short_codes_given(&mut self, length: u32, starts_at: u64, places: std::ops::Range<usize>) {
        let first = self.place_by_first_bits(starts_at);
        let each = 1usize
            .checked_shl(self.first_bits.saturating_sub(length))
            .unwrap_or(1);
        let symbols = self.symbols.get(places).unwrap_or_default();
        let slots = self.by_first_bits.get_mut(first..).unwrap_or_default();
        for (symbol, slots) in symbols.iter().zip(slots.chunks_mut(each)) {
            slots.fill(Short {
                symbol: *symbol,
                bits: u16::try_from(length).unwrap_or(0),
            });
        }
    }

    fn place_by_first_bits(&self, code: u64) -> usize {
        code.checked_shr(BITS_SHOWN.saturating_sub(self.first_bits))
            .and_then(|place| usize::try_from(place).ok())
            .unwrap_or(usize::MAX)
    }

    pub fn symbol(&self, input: &mut BitInput<'_>) -> Result<u16, Stopped> {
        if let Some(only) = self.only {
            return Ok(only);
        }
        let shown = input.shown()?;
        let short = shown
            .checked_shr(BITS_SHOWN.saturating_sub(self.first_bits))
            .and_then(|place| usize::try_from(place).ok())
            .and_then(|place| self.by_first_bits.get(place))
            .copied()
            .unwrap_or_default();
        if short.bits > 0 {
            input.move_on_by(u32::from(short.bits))?;
            return Ok(short.symbol);
        }
        let shown = u64::from(shown);
        let longer = self
            .longer
            .iter()
            .find(|longer| shown < longer.codes_end_at)
            .ok_or(Stopped::AtDamage)?;
        let place = shown
            .saturating_sub(longer.first_code)
            .checked_shr(BITS_SHOWN.saturating_sub(longer.bits))
            .and_then(|within| usize::try_from(within).ok())
            .and_then(|within| within.checked_add(longer.first_place))
            .ok_or(Stopped::AtDamage)?;
        input.move_on_by(longer.bits)?;
        self.symbols.get(place).copied().ok_or(Stopped::AtDamage)
    }
}

fn space_of(length: u32) -> u64 {
    EVERY_CODE.checked_shr(length).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::lha::bit_input::PastTheEnd;
    use crate::object::Object;

    fn symbols(table: &CodeTable, bytes: &[u8], count: usize) -> Vec<u16> {
        let packed = Object::held(bytes.to_vec(), WorkMeter::unlimited());
        let mut input = BitInput::over(packed, PastTheEnd::Nothing);
        (0..count)
            .map(|_| table.symbol(&mut input).unwrap())
            .collect()
    }

    #[test]
    fn codes_are_given_shortest_first_and_in_symbol_order_within_a_length() {
        for first_bits in [1, 2, 3, 9] {
            let mut table = CodeTable::looking_up(first_bits);
            table.gives_by(&[2, 0, 1, 4, 4, 3]).unwrap();
            assert_eq!(
                symbols(&table, &[0b0101_1011, 0b1011_1100], 5),
                [2, 0, 5, 3, 4],
                "{first_bits}"
            );
            table.gives_by(&[1, 1]).unwrap();
            assert_eq!(symbols(&table, &[0b0110_0000], 4), [0, 1, 1, 0]);
        }
    }

    #[test]
    fn lengths_that_leave_a_code_unused_or_give_one_twice_make_no_table() {
        for lengths in [&[1u8, 2][..], &[1], &[33, 1, 1], &[1, 1, 1], &[0, 0], &[]] {
            assert!(
                matches!(
                    CodeTable::looking_up(9).gives_by(lengths),
                    Err(Stopped::AtDamage)
                ),
                "{lengths:?}"
            );
        }
    }

    #[test]
    fn a_table_of_one_symbol_takes_no_bits() {
        let mut table = CodeTable::looking_up(9);
        table.gives_only(300);
        assert_eq!(symbols(&table, &[], 3), [300, 300, 300]);
    }
}
