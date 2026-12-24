use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::decoding_tally::DecodingTally;

pub const LONGEST_CODE_BITS: u32 = 16;
const CODE_LENGTHS: usize = 17;
const TABLE_BITS: u32 = 10;
const TABLE_ENTRIES: usize = 1 << TABLE_BITS;
const NO_ENTRY: u16 = u16::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol {
    pub value: u16,
    pub bits: u32,
}

pub struct LzxCode {
    table: Vec<(u16, u8)>,
    first_code: [u32; CODE_LENGTHS],
    counts: [u32; CODE_LENGTHS],
    first_index: [u32; CODE_LENGTHS],
    sorted: Vec<u16>,
}

impl LzxCode {
    pub fn complete(
        lengths: &[u8],
        bits_looked_up_at_once: u32,
        work: &WorkMeter,
    ) -> Result<Option<Self>, InputError> {
        work.charge_setup_within_the_budget(SetupWork::CodeLookupTable {
            lengths: lengths.len(),
            entries: TABLE_ENTRIES,
        })?;
        Ok(Self::built(lengths, bits_looked_up_at_once))
    }

    fn built(lengths: &[u8], bits_looked_up_at_once: u32) -> Option<Self> {
        let mut counts = [0u32; CODE_LENGTHS];
        for length in lengths {
            if let Some(slot) = counts.get_mut(usize::from(*length)) {
                *slot = slot.saturating_add(1);
            }
        }
        if let Some(no_code) = counts.first_mut() {
            *no_code = 0;
        }
        let mut room = 1u64;
        let mut longest = LONGEST_CODE_BITS;
        for (bits, count) in (0u32..).zip(counts.iter()).skip(1) {
            room = room.checked_mul(2)?.checked_sub(u64::from(*count))?;
            if room == 0 && bits == bits_looked_up_at_once {
                longest = bits;
                break;
            }
        }
        if room != 0 {
            return None;
        }
        let mut first_code = [0u32; CODE_LENGTHS];
        let mut first_index = [0u32; CODE_LENGTHS];
        let mut code = 0u32;
        let mut index = 0u32;
        for bits in 1..=usize::try_from(longest).ok()? {
            let count = counts.get(bits).copied().unwrap_or(0);
            if let (Some(first), Some(at)) = (first_code.get_mut(bits), first_index.get_mut(bits)) {
                *first = code;
                *at = index;
            }
            code = code.saturating_add(count).saturating_mul(2);
            index = index.saturating_add(count);
        }
        let mut sorted = vec![NO_ENTRY; usize::try_from(index).ok()?];
        let mut placed = first_index;
        for (value, length) in lengths.iter().enumerate() {
            if *length == 0 || u32::from(*length) > longest {
                continue;
            }
            let Some(at) = placed.get_mut(usize::from(*length)) else {
                continue;
            };
            *sorted.get_mut(usize::try_from(*at).ok()?)? = u16::try_from(value).ok()?;
            *at = at.saturating_add(1);
        }
        let mut table = vec![(NO_ENTRY, 0u8); TABLE_ENTRIES];
        for bits in 1..=longest.min(TABLE_BITS) {
            let of_these_bits = usize::try_from(bits).ok()?;
            let spread = TABLE_BITS.saturating_sub(bits);
            let first = usize::try_from(*first_index.get(of_these_bits)?).ok()?;
            let count = usize::try_from(*counts.get(of_these_bits)?).ok()?;
            let values = sorted.get(first..first.checked_add(count)?)?;
            for (code, value) in (*first_code.get(of_these_bits)?..).zip(values) {
                let start = usize::try_from(code << spread).ok()?;
                let end = start.saturating_add(1usize << spread);
                table
                    .get_mut(start..end)?
                    .fill((*value, u8::try_from(bits).ok()?));
            }
        }
        Some(Self {
            table,
            first_code,
            counts,
            first_index,
            sorted,
        })
    }

    pub fn symbol(
        &self,
        next_sixteen_bits: u32,
        tally: &mut DecodingTally,
    ) -> Result<Option<Symbol>, InputError> {
        let symbol = self.found(next_sixteen_bits);
        let bits = symbol.map_or(LONGEST_CODE_BITS, |symbol| symbol.bits);
        tally.symbol_read(bits.saturating_sub(TABLE_BITS))?;
        Ok(symbol)
    }

    fn found(&self, next_sixteen_bits: u32) -> Option<Symbol> {
        let top = usize::try_from(next_sixteen_bits >> (LONGEST_CODE_BITS - TABLE_BITS)).ok()?;
        let (value, bits) = self.table.get(top).copied()?;
        if value != NO_ENTRY {
            return Some(Symbol {
                value,
                bits: u32::from(bits),
            });
        }
        for bits in TABLE_BITS.saturating_add(1)..=LONGEST_CODE_BITS {
            let code = next_sixteen_bits
                .checked_shr(LONGEST_CODE_BITS.saturating_sub(bits))
                .unwrap_or(0);
            let index = usize::try_from(bits).ok()?;
            let first = self.first_code.get(index).copied()?;
            let count = self.counts.get(index).copied()?;
            let within = code.wrapping_sub(first);
            if code >= first && within < count {
                let at = self.first_index.get(index)?.saturating_add(within);
                let value = *self.sorted.get(usize::try_from(at).ok()?)?;
                return Some(Symbol { value, bits });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{Codec, WorkMeter};

    use super::{LzxCode, Symbol};
    use crate::decoding_tally::DecodingTally;

    const LOOKED_UP_AT_ONCE: u32 = 6;

    #[test]
    fn codes_longer_than_one_lookup_are_nothing_once_the_shorter_ones_leave_no_room() {
        let code = LzxCode::built(&[1, 1, 7, 16], LOOKED_UP_AT_ONCE);
        let second = code.and_then(|code| code.found(0xffff));
        assert_eq!(second, Some(Symbol { value: 1, bits: 1 }));
    }

    #[test]
    fn codes_that_leave_room_or_take_too_much_are_no_code() {
        for lengths in [
            &[1, 1, 6][..],
            &[1, 2],
            &[1, 2, 7],
            &[2, 2, 2, 7, 7, 1],
            &[],
        ] {
            assert!(
                LzxCode::built(lengths, LOOKED_UP_AT_ONCE).is_none(),
                "{lengths:?}"
            );
        }
        let with_long_codes = [&[1; 1][..], &[7; 64]].concat();
        assert!(LzxCode::built(&with_long_codes, LOOKED_UP_AT_ONCE).is_some());
    }

    #[test]
    fn a_symbol_read_is_tallied_with_the_bits_walked_past_the_lookup_table() {
        let mut lengths: Vec<u8> = (1..=16).collect();
        lengths.push(16);
        let code = LzxCode::complete(&lengths, 12, &WorkMeter::unlimited())
            .unwrap()
            .unwrap();
        for (name, next_sixteen_bits, walked) in [
            ("a code of 1 bit", 0x0000, 0),
            ("a code of 10 bits", 0xff80, 0),
            ("a code of 12 bits", 0xffe0, 2),
            ("a code of 16 bits", 0xffff, 6),
        ] {
            let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Lzx);
            code.symbol(next_sixteen_bits, &mut tally).unwrap();
            let tallied = tally.uncharged();
            assert_eq!(
                (tallied.symbols, tallied.code_bits_walked),
                (1, walked),
                "{name}"
            );
        }
    }
}
