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
    pub fn complete(lengths: &[u8], work: &WorkMeter) -> Result<Option<Self>, InputError> {
        work.charge_setup_within_the_budget(SetupWork::CodeLookupTable {
            lengths: lengths.len(),
            entries: TABLE_ENTRIES,
        })?;
        Ok(Self::built(lengths))
    }

    fn built(lengths: &[u8]) -> Option<Self> {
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
        for count in counts.iter().skip(1) {
            room = room.checked_mul(2)?.checked_sub(u64::from(*count))?;
        }
        if room != 0 {
            return None;
        }
        let mut first_code = [0u32; CODE_LENGTHS];
        let mut first_index = [0u32; CODE_LENGTHS];
        let mut code = 0u32;
        let mut index = 0u32;
        for bits in 1..CODE_LENGTHS {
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
            if *length == 0 {
                continue;
            }
            let Some(at) = placed.get_mut(usize::from(*length)) else {
                continue;
            };
            *sorted.get_mut(usize::try_from(*at).ok()?)? = u16::try_from(value).ok()?;
            *at = at.saturating_add(1);
        }
        let mut table = vec![(NO_ENTRY, 0u8); TABLE_ENTRIES];
        let mut next = [0u32; CODE_LENGTHS];
        next.copy_from_slice(&first_code);
        for (value, length) in lengths.iter().enumerate() {
            let bits = u32::from(*length);
            if bits == 0 || bits > TABLE_BITS {
                continue;
            }
            let slot = next.get_mut(usize::from(*length))?;
            let code = *slot;
            *slot = code.saturating_add(1);
            let spread = TABLE_BITS.saturating_sub(bits);
            let start = usize::try_from(code << spread).ok()?;
            let end = start.saturating_add(1usize << spread);
            for entry in table.get_mut(start..end)? {
                *entry = (u16::try_from(value).ok()?, *length);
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

    use super::LzxCode;
    use crate::decoding_tally::DecodingTally;

    #[test]
    fn a_symbol_read_is_tallied_with_the_bits_walked_past_the_lookup_table() {
        let mut lengths: Vec<u8> = (1..=16).collect();
        lengths.push(16);
        let code = LzxCode::complete(&lengths, &WorkMeter::unlimited())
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
