use crate::jpeg_clear_stretch::Step;

pub(crate) const LOOKAHEAD_BITS: u8 = 9;
pub(crate) const LONGEST_CODE: usize = 16;
pub(crate) const PAST_THE_LONGEST_CODE: usize = LONGEST_CODE + 1;
pub(crate) const MOST_SYMBOLS: usize = 256;

const LOOKAHEAD_ENTRIES: usize = 1 << LOOKAHEAD_BITS;
const FIRST_LENGTH_PAST_THE_LOOKAHEAD: i32 = 10;
const LARGEST_DC_SYMBOL: u8 = 15;
const BOUND_OF_EVERY_LONGER_CODE: i32 = 0x000F_FFFF;
const NO_CODE_OF_THIS_LENGTH: i32 = -1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableClass {
    Dc,
    Ac,
}

#[derive(Clone)]
pub(crate) struct HuffmanTable {
    bounds: [i32; PAST_THE_LONGEST_CODE + 1],
    offsets: [i32; PAST_THE_LONGEST_CODE + 1],
    symbols: [u8; MOST_SYMBOLS],
    steps: [Step; LOOKAHEAD_ENTRIES],
}

impl HuffmanTable {
    pub(crate) fn derived(
        counts: &[u8; PAST_THE_LONGEST_CODE],
        symbols: [u8; MOST_SYMBOLS],
        class: TableClass,
    ) -> Option<Self> {
        let mut table = Self {
            bounds: [0; PAST_THE_LONGEST_CODE + 1],
            offsets: [0; PAST_THE_LONGEST_CODE + 1],
            symbols,
            steps: [Step::LONGER_THAN_THE_LOOKAHEAD; LOOKAHEAD_ENTRIES],
        };
        let lengths = code_lengths(counts)?;
        let codes = table.assign_codes(&lengths)?;
        table.set_offsets(counts, &codes);
        table.set_steps(counts, &codes);
        let symbol_count = lengths.iter().take_while(|length| **length != 0).count();
        let dc_symbols_fit = table
            .symbols
            .iter()
            .take(symbol_count)
            .all(|symbol| *symbol <= LARGEST_DC_SYMBOL);
        (class == TableClass::Ac || dc_symbols_fit).then_some(table)
    }

    #[inline]
    pub(crate) fn step(&self, peeked: usize) -> Step {
        self.steps
            .get(peeked % LOOKAHEAD_ENTRIES)
            .copied()
            .unwrap_or(Step::LONGER_THAN_THE_LOOKAHEAD)
    }

    #[cold]
    pub(crate) fn long_step(&self, peeked: usize) -> Option<Step> {
        let (length, symbol) =
            self.long_code(i32::try_from(peeked).ok()?, FIRST_LENGTH_PAST_THE_LOOKAHEAD)?;
        Some(Step::of(length, symbol))
    }

    fn long_code(&self, peeked: i32, from_length: i32) -> Option<(u8, u8)> {
        let longest = i32::try_from(LONGEST_CODE).unwrap_or(i32::MAX);
        let length = (from_length..=longest).find(|length| {
            let bound = usize::try_from(*length)
                .ok()
                .and_then(|length| self.bounds.get(length));
            bound.is_some_and(|bound| peeked < *bound)
        })?;
        let code = peeked.wrapping_shr(u32::try_from(16_i32.wrapping_sub(length)).unwrap_or(0));
        let offset = usize::try_from(length)
            .ok()
            .and_then(|length| self.offsets.get(length))
            .copied()
            .unwrap_or(0);
        let index = usize::try_from(code.wrapping_add(offset) & 0xff).unwrap_or(0);
        let symbol = self.symbols.get(index).copied().unwrap_or(0);
        Some((u8::try_from(length).ok()?, symbol))
    }

    fn assign_codes(
        &mut self,
        lengths: &[u8; MOST_SYMBOLS + 1],
    ) -> Option<[u32; MOST_SYMBOLS + 1]> {
        let mut codes = [0_u32; MOST_SYMBOLS + 1];
        let mut code = 0_u32;
        let mut length = u32::from(lengths[0]);
        let mut symbol = 0_usize;
        while lengths.get(symbol).is_some_and(|size| *size != 0) {
            while lengths
                .get(symbol)
                .is_some_and(|size| u32::from(*size) == length)
            {
                *codes.get_mut(symbol)? = code;
                code = code.wrapping_add(1);
                symbol = symbol.wrapping_add(1);
            }
            let bound = code.wrapping_shl(16_u32.wrapping_sub(length));
            *self.bounds.get_mut(usize::try_from(length).ok()?)? =
                i32::try_from(bound).unwrap_or(i32::MAX);
            if code >= 1_u32.checked_shl(length)? {
                return None;
            }
            code = code.wrapping_shl(1);
            length = length.wrapping_add(1);
        }
        Some(codes)
    }

    fn set_offsets(
        &mut self,
        counts: &[u8; PAST_THE_LONGEST_CODE],
        codes: &[u32; MOST_SYMBOLS + 1],
    ) {
        let mut symbol = 0_usize;
        for (length, count) in counts.iter().enumerate() {
            if *count == 0 {
                if let Some(bound) = self.bounds.get_mut(length) {
                    *bound = NO_CODE_OF_THIS_LENGTH;
                }
            } else {
                let first_code = codes.get(symbol).copied().unwrap_or(0);
                if let Some(offset) = self.offsets.get_mut(length) {
                    *offset = i32::try_from(symbol)
                        .unwrap_or(i32::MAX)
                        .wrapping_sub(i32::try_from(first_code).unwrap_or(i32::MAX));
                }
                symbol = symbol.wrapping_add(usize::from(*count));
            }
        }
        if let Some(offset) = self.offsets.get_mut(PAST_THE_LONGEST_CODE) {
            *offset = 0;
        }
        if let Some(bound) = self.bounds.get_mut(PAST_THE_LONGEST_CODE) {
            *bound = BOUND_OF_EVERY_LONGER_CODE;
        }
    }

    fn set_steps(&mut self, counts: &[u8; PAST_THE_LONGEST_CODE], codes: &[u32; MOST_SYMBOLS + 1]) {
        let mut symbol = 0_usize;
        for length in 1..=LOOKAHEAD_BITS {
            let count = counts.get(usize::from(length)).copied().unwrap_or(0);
            for _ in 0..count {
                let spare_bits = LOOKAHEAD_BITS.wrapping_sub(length);
                let first = codes
                    .get(symbol)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_shl(u32::from(spare_bits));
                let value = self.symbols.get(symbol).copied().unwrap_or(0);
                for index in first..first.wrapping_add(1_u32.wrapping_shl(u32::from(spare_bits))) {
                    if let Some(slot) = usize::try_from(index)
                        .ok()
                        .and_then(|index| self.steps.get_mut(index))
                    {
                        *slot = Step::of(length, value);
                    }
                }
                symbol = symbol.wrapping_add(1);
            }
        }
    }
}

fn code_lengths(counts: &[u8; PAST_THE_LONGEST_CODE]) -> Option<[u8; MOST_SYMBOLS + 1]> {
    let mut lengths = [0_u8; MOST_SYMBOLS + 1];
    let mut symbol = 0_usize;
    for (length, count) in counts.iter().enumerate().skip(1) {
        for _ in 0..*count {
            *lengths.get_mut(symbol)? = u8::try_from(length).ok()?;
            symbol = symbol.checked_add(1)?;
        }
    }
    (symbol <= MOST_SYMBOLS).then_some(lengths)
}
