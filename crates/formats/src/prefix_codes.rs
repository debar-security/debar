use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

pub const LONGEST_CODE: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Complete,
    Incomplete,
    Oversubscribed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded {
    Symbol(u16),
    NoSuchCode,
    InputEnded,
}

pub struct PrefixCode {
    counts: [u32; LONGEST_CODE + 1],
    symbols: Vec<u16>,
    shape: Shape,
    codes: usize,
    longest: usize,
}

impl PrefixCode {
    pub fn canonical(lengths: &[u8], work: &WorkMeter) -> Result<Self, InputError> {
        work.charge_setup_within_the_budget(SetupWork::CanonicalCodeTable {
            lengths: lengths.len(),
        })?;
        let mut counts = [0u32; LONGEST_CODE + 1];
        for length in lengths {
            if let Some(count) = counts.get_mut(usize::from(*length)) {
                *count = count.saturating_add(1);
            }
        }
        if let Some(unused) = counts.first_mut() {
            *unused = 0;
        }
        let mut left = 1i64;
        let mut shape = Shape::Complete;
        for count in counts.iter().skip(1) {
            left = left.saturating_mul(2).saturating_sub(i64::from(*count));
            if left < 0 {
                shape = Shape::Oversubscribed;
                break;
            }
        }
        if shape == Shape::Complete && left > 0 {
            shape = Shape::Incomplete;
        }
        let symbols = symbols_by_length(lengths, &counts);
        let codes = symbols.len();
        let longest = counts.iter().rposition(|count| *count > 0).unwrap_or(0);
        Ok(Self {
            counts,
            symbols,
            shape,
            codes,
            longest,
        })
    }

    pub const fn shape(&self) -> Shape {
        self.shape
    }

    pub const fn codes(&self) -> usize {
        self.codes
    }

    pub const fn longest(&self) -> usize {
        self.longest
    }

    pub fn space_used_in_codes_of(&self, bits: usize) -> u64 {
        self.counts
            .iter()
            .enumerate()
            .skip(1)
            .take(bits)
            .fold(0u64, |used, (length, count)| {
                let units = u64::from(*count)
                    .checked_shl(u32::try_from(bits.saturating_sub(length)).unwrap_or(u32::MAX))
                    .unwrap_or(u64::MAX);
                used.saturating_add(units)
            })
    }

    pub fn decode(
        &self,
        mut next_bit: impl FnMut() -> Result<Option<bool>, InputError>,
    ) -> Result<Decoded, InputError> {
        let mut code = 0i64;
        let mut first = 0i64;
        let mut index = 0i64;
        for count in self.counts.iter().skip(1).take(self.longest) {
            let Some(bit) = next_bit()? else {
                return Ok(Decoded::InputEnded);
            };
            code |= i64::from(bit);
            let count = i64::from(*count);
            if code.saturating_sub(count) < first {
                let at = index.saturating_add(code.saturating_sub(first));
                return Ok(usize::try_from(at)
                    .ok()
                    .and_then(|at| self.symbols.get(at))
                    .map_or(Decoded::NoSuchCode, |symbol| Decoded::Symbol(*symbol)));
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).saturating_mul(2);
            code = code.saturating_mul(2);
        }
        Ok(Decoded::NoSuchCode)
    }
}

fn symbols_by_length(lengths: &[u8], counts: &[u32; LONGEST_CODE + 1]) -> Vec<u16> {
    let mut next_place = [0usize; LONGEST_CODE + 1];
    let mut coded = 0usize;
    for (place, count) in next_place.iter_mut().zip(counts).skip(1) {
        *place = coded;
        coded = coded.saturating_add(usize::try_from(*count).unwrap_or(usize::MAX));
    }
    let mut symbols = vec![0u16; coded];
    for (symbol, length) in lengths.iter().enumerate() {
        if *length == 0 {
            continue;
        }
        let Some(place) = next_place.get_mut(usize::from(*length)) else {
            continue;
        };
        if let Some(slot) = symbols.get_mut(*place) {
            *slot = u16::try_from(symbol).unwrap_or(u16::MAX);
        }
        *place = place.saturating_add(1);
    }
    symbols
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;

    use super::{LONGEST_CODE, PrefixCode};

    #[test]
    fn codes_are_given_to_symbols_shortest_first_and_in_symbol_order_within_a_length() {
        let mut state = 0x00c0_ffeeu64;
        for case in 0..200 {
            let count = 1 + case * 3;
            let lengths: Vec<u8> = (0..count)
                .map(|_| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    u8::try_from((state >> 33) % u64::try_from(LONGEST_CODE + 3).unwrap()).unwrap()
                })
                .collect();
            let mut expected: Vec<(u8, u16)> = lengths
                .iter()
                .enumerate()
                .filter(|(_, length)| (1..=LONGEST_CODE).contains(&usize::from(**length)))
                .map(|(symbol, length)| (*length, u16::try_from(symbol).unwrap()))
                .collect();
            expected.sort_unstable();

            let code = PrefixCode::canonical(&lengths, &WorkMeter::unlimited()).unwrap();

            assert_eq!(code.codes(), expected.len(), "case {case}");
            assert_eq!(
                code.symbols,
                expected
                    .iter()
                    .map(|(_, symbol)| *symbol)
                    .collect::<Vec<_>>(),
                "case {case}"
            );
        }
    }
}
