use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::decoding_tally::DecodingTally;
use crate::prefix_codes::{Decoded, PrefixCode, Shape};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol {
    pub value: u16,
    pub bits: u32,
}

pub struct MszipCode(PrefixCode);

impl MszipCode {
    pub fn full(
        lengths: &[u8],
        read_at_one_look: usize,
        work: &WorkMeter,
    ) -> Result<Option<Self>, InputError> {
        let code = PrefixCode::canonical(lengths, work)?;
        let full = code.shape() == Shape::Complete
            || Some(code.space_used_in_codes_of(read_at_one_look))
                == u32::try_from(read_at_one_look)
                    .ok()
                    .and_then(|bits| 1u64.checked_shl(bits));
        Ok(full.then_some(Self(code)))
    }

    pub fn symbol(
        &self,
        next_bits: u64,
        tally: &mut DecodingTally,
    ) -> Result<Option<Symbol>, InputError> {
        let mut bits = 0u32;
        let decoded = self.0.decode(|| {
            let bit = (next_bits >> bits) & 1 == 1;
            bits = bits.saturating_add(1);
            Ok(Some(bit))
        })?;
        tally.symbol_read(bits)?;
        Ok(match decoded {
            Decoded::Symbol(value) => Some(Symbol { value, bits }),
            Decoded::NoSuchCode | Decoded::InputEnded => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{Codec, WorkMeter};

    use super::MszipCode;
    use crate::decoding_tally::DecodingTally;

    #[test]
    fn a_symbol_read_is_tallied_with_every_bit_of_its_code() {
        let mut lengths: Vec<u8> = (1..=15).collect();
        lengths.push(15);
        let code = MszipCode::full(&lengths, 9, &WorkMeter::unlimited())
            .unwrap()
            .unwrap();
        for (next_bits, walked) in [(0, 1), (0x0001, 2), (0x7fff, 15)] {
            let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Mszip);
            code.symbol(next_bits, &mut tally).unwrap();
            let tallied = tally.uncharged();
            assert_eq!(
                (tallied.symbols, tallied.code_bits_walked),
                (1, walked),
                "{next_bits:#x}"
            );
        }
    }
}
