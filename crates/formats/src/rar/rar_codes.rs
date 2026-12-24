use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::object::Object;
use crate::prefix_codes::{Decoded as Found, PrefixCode};
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};

pub const LONGEST_CODE_BITS: u32 = 15;
const LENGTH_BITS_KEPT: u8 = 0x0f;
const WALKS_OF_AN_UNCOVERED_PREFIX: u32 = 2;
const CACHED_BITS: u32 = 9;
const CACHED_PREFIXES: usize = 1 << CACHED_BITS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Decoded {
    symbol: u16,
    bits: u32,
}

pub struct RarCode {
    code: PrefixCode,
    alphabet: usize,
    first_canonical: u16,
    cached: Vec<Option<Decoded>>,
}

impl RarCode {
    pub fn of(lengths: &[u8], packed: &Object<'_>) -> Result<Self, InputError> {
        let work = packed.work();
        work.charge_setup_within_the_budget(SetupWork::PrefixCache {
            prefixes: CACHED_PREFIXES,
        })?;
        let kept: Vec<u8> = lengths
            .iter()
            .map(|length| length & LENGTH_BITS_KEPT)
            .collect();
        let code = PrefixCode::canonical(&kept, &work)?;
        let first_canonical = kept
            .iter()
            .enumerate()
            .filter(|(_, length)| **length != 0)
            .min_by_key(|(symbol, length)| (**length, *symbol))
            .map_or(0, |(symbol, _)| u16::try_from(symbol).unwrap_or(0));
        let mut decoder = Self {
            code,
            alphabet: kept.len(),
            first_canonical,
            cached: Vec::with_capacity(CACHED_PREFIXES),
        };
        decoder.cached = (0..1u32 << CACHED_BITS)
            .map(|prefix| decoder.within(prefix, CACHED_BITS))
            .collect();
        Ok(decoder)
    }

    pub fn read_from(&self, bits: &mut PackedBits<'_>) -> Result<u16, InputError> {
        let next_sixteen_bits = bits.peek(PEEKED_BITS)?;
        let (decoded, code_bits_walked) = self.decoded(next_sixteen_bits);
        bits.skip(decoded.bits);
        bits.tally().symbol_read(code_bits_walked)?;
        Ok(decoded.symbol)
    }

    fn decoded(&self, next_sixteen_bits: u32) -> (Decoded, u32) {
        let prefix = next_sixteen_bits >> (PEEKED_BITS - CACHED_BITS);
        if let Some(Some(decoded)) = usize::try_from(prefix)
            .ok()
            .and_then(|prefix| self.cached.get(prefix))
        {
            return (*decoded, 0);
        }
        match self.within(next_sixteen_bits, PEEKED_BITS) {
            Some(decoded) => (decoded, decoded.bits),
            None => (
                self.uncovered(next_sixteen_bits),
                PEEKED_BITS.saturating_mul(WALKS_OF_AN_UNCOVERED_PREFIX),
            ),
        }
    }

    fn within(&self, bits: u32, available: u32) -> Option<Decoded> {
        let mut taken = 0u32;
        let found = self.code.decode(|| {
            if taken >= available {
                return Ok(None);
            }
            taken = taken.saturating_add(1);
            Ok(Some(
                bits.checked_shr(available.saturating_sub(taken))
                    .unwrap_or(0)
                    & 1
                    == 1,
            ))
        });
        match found {
            Ok(Found::Symbol(symbol)) => Some(Decoded {
                symbol,
                bits: taken,
            }),
            Ok(Found::NoSuchCode | Found::InputEnded) | Err(_) => None,
        }
    }

    fn uncovered(&self, next_sixteen_bits: u32) -> Decoded {
        let fifteen = u64::from(next_sixteen_bits >> (PEEKED_BITS - LONGEST_CODE_BITS));
        let used = self
            .code
            .space_used_in_codes_of(usize::try_from(LONGEST_CODE_BITS).unwrap_or(0));
        let position = u64::try_from(self.code.codes())
            .unwrap_or(u64::MAX)
            .saturating_add(fifteen.saturating_sub(used));
        let within_the_alphabet = usize::try_from(position).is_ok_and(|at| at < self.alphabet);
        Decoded {
            symbol: if within_the_alphabet {
                0
            } else {
                self.first_canonical
            },
            bits: LONGEST_CODE_BITS,
        }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn code(lengths: &[u8]) -> RarCode {
        RarCode::of(lengths, &Object::held(Vec::new(), WorkMeter::unlimited())).unwrap()
    }

    fn decoded(code: &RarCode, next_sixteen_bits: u32) -> Decoded {
        code.decoded(next_sixteen_bits).0
    }

    const fn found(symbol: u16, bits: u32) -> Decoded {
        Decoded { symbol, bits }
    }

    #[test]
    fn a_symbol_read_is_tallied_with_the_bits_walked_to_find_it() {
        let mut long = vec![1u8];
        long.extend([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 15]);
        for (name, lengths, packed, walked) in [
            ("a cached code", &long[..], [0x00, 0x00], 0),
            ("a code past the cache", &long[..], [0xff, 0xc0], 11),
            ("a prefix no code covers", &[0, 0, 1, 2], [0xc0, 0x00], 32),
        ] {
            let mut bits = PackedBits::new(Object::held(packed.to_vec(), WorkMeter::unlimited()));
            code(lengths).read_from(&mut bits).unwrap();
            let tallied = bits.tally().uncharged();
            assert_eq!(
                (tallied.symbols, tallied.code_bits_walked),
                (1, walked),
                "{name}"
            );
        }
    }

    #[test]
    fn a_complete_code_is_decoded_canonically_shortest_codes_first() {
        let code = code(&[2, 1, 3, 3]);
        assert_eq!(decoded(&code, 0x0000), found(1, 1));
        assert_eq!(decoded(&code, 0x8000), found(0, 2));
        assert_eq!(decoded(&code, 0xc000), found(2, 3));
        assert_eq!(decoded(&code, 0xe000), found(3, 3));
    }

    #[test]
    fn a_long_code_is_decoded_past_the_cached_prefixes() {
        let mut lengths = vec![1u8];
        lengths.extend([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 15]);
        let code = code(&lengths);
        assert_eq!(decoded(&code, 0xfffc), found(14, 15));
        assert_eq!(decoded(&code, 0xfffe), found(15, 15));
        assert_eq!(decoded(&code, 0xffc0), found(10, 11));
    }

    #[test]
    fn an_uncovered_prefix_takes_fifteen_bits_and_gives_0_within_the_alphabet() {
        let code = code(&[0, 0, 1, 2]);
        assert_eq!(decoded(&code, 0xc000), found(0, 15));
    }

    #[test]
    fn an_uncovered_prefix_past_the_alphabet_gives_the_first_canonical_symbol() {
        let code = code(&[0, 0, 1, 2]);
        assert_eq!(decoded(&code, 0xc000 | (1000 << 1)), found(2, 15));
        assert_eq!(decoded(&self::code(&[0; 4]), 0x1234), found(0, 15));
    }

    #[test]
    fn of_an_oversubscribed_code_the_codes_that_fit_are_decoded() {
        let code = code(&[1, 1, 1]);
        assert_eq!(decoded(&code, 0x0000), found(0, 1));
        assert_eq!(decoded(&code, 0x8000), found(1, 1));
    }
}
