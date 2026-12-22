pub(crate) const LOOKAHEAD_BITS: u8 = 9;
pub(crate) const LONGEST_CODE: usize = 16;
pub(crate) const PAST_THE_LONGEST_CODE: usize = LONGEST_CODE + 1;
pub(crate) const MOST_SYMBOLS: usize = 256;

const LOOKAHEAD_ENTRIES: usize = 1 << LOOKAHEAD_BITS;
const LOOKAHEAD_MASK: u32 = (1 << LOOKAHEAD_BITS) - 1;
const FIRST_LENGTH_PAST_THE_LOOKAHEAD: i32 = 10;
const LONGER_THAN_THE_LOOKAHEAD: i32 = FIRST_LENGTH_PAST_THE_LOOKAHEAD << LOOKAHEAD_BITS;
const NO_SHORT_CODE: i16 = 255;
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
    pub(crate) bounds: [i32; PAST_THE_LONGEST_CODE + 1],
    pub(crate) offsets: [i32; PAST_THE_LONGEST_CODE + 1],
    pub(crate) short_codes: [i32; LOOKAHEAD_ENTRIES],
    pub(crate) short_coefficients: [i16; LOOKAHEAD_ENTRIES],
    pub(crate) symbols: [u8; MOST_SYMBOLS],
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
            short_codes: [LONGER_THAN_THE_LOOKAHEAD; LOOKAHEAD_ENTRIES],
            short_coefficients: [0; LOOKAHEAD_ENTRIES],
            symbols,
        };
        let lengths = code_lengths(counts)?;
        let codes = table.assign_codes(&lengths)?;
        table.set_offsets(counts, &codes);
        table.set_short_codes(counts, &codes);
        if class == TableClass::Ac {
            table.set_short_coefficients(&lengths, &codes);
        }
        let symbol_count = lengths.iter().take_while(|length| **length != 0).count();
        let dc_symbols_fit = table
            .symbols
            .iter()
            .take(symbol_count)
            .all(|symbol| *symbol <= LARGEST_DC_SYMBOL);
        (class == TableClass::Ac || dc_symbols_fit).then_some(table)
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

    fn set_short_codes(
        &mut self,
        counts: &[u8; PAST_THE_LONGEST_CODE],
        codes: &[u32; MOST_SYMBOLS + 1],
    ) {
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
                let entry = (i32::from(length) << LOOKAHEAD_BITS) | i32::from(value);
                for index in first..first.wrapping_add(1_u32.wrapping_shl(u32::from(spare_bits))) {
                    if let Some(slot) = usize::try_from(index)
                        .ok()
                        .and_then(|index| self.short_codes.get_mut(index))
                    {
                        *slot = entry;
                    }
                }
                symbol = symbol.wrapping_add(1);
            }
        }
    }

    fn set_short_coefficients(
        &mut self,
        lengths: &[u8; MOST_SYMBOLS + 1],
        codes: &[u32; MOST_SYMBOLS + 1],
    ) {
        let mut shortest_symbol = [NO_SHORT_CODE; LOOKAHEAD_ENTRIES];
        let symbol_count = lengths.iter().take_while(|length| **length != 0).count();
        for (symbol, (length, code)) in lengths.iter().zip(codes).take(symbol_count).enumerate() {
            if *length <= LOOKAHEAD_BITS {
                let spare_bits = u32::from(LOOKAHEAD_BITS.wrapping_sub(*length));
                let first = code.wrapping_shl(spare_bits);
                for index in first..first.wrapping_add(1_u32.wrapping_shl(spare_bits)) {
                    if let Some(slot) = usize::try_from(index)
                        .ok()
                        .and_then(|index| shortest_symbol.get_mut(index))
                    {
                        *slot = i16::try_from(symbol).unwrap_or(NO_SHORT_CODE);
                    }
                }
            }
        }
        for (peeked, (symbol, slot)) in shortest_symbol
            .iter()
            .zip(self.short_coefficients.iter_mut())
            .enumerate()
        {
            let Some(symbol) = usize::try_from(*symbol)
                .ok()
                .filter(|_| *symbol < NO_SHORT_CODE)
            else {
                continue;
            };
            let run_and_size = self.symbols.get(symbol).copied().unwrap_or(0);
            let run = i16::from(run_and_size >> 4);
            let magnitude_bits = run_and_size & 15;
            let length = lengths.get(symbol).copied().unwrap_or(0);
            let total = length.wrapping_add(magnitude_bits);
            if magnitude_bits == 0 || total > LOOKAHEAD_BITS {
                continue;
            }
            let peeked = u32::try_from(peeked).unwrap_or(0);
            let following = (peeked.wrapping_shl(u32::from(length)) & LOOKAHEAD_MASK)
                .wrapping_shr(u32::from(LOOKAHEAD_BITS.wrapping_sub(magnitude_bits)));
            let mut value = i16::try_from(following).unwrap_or(0);
            if value < 1_i16.wrapping_shl(u32::from(magnitude_bits).wrapping_sub(1)) {
                value = value
                    .wrapping_add((-1_i16).wrapping_shl(u32::from(magnitude_bits)))
                    .wrapping_add(1);
            }
            if (-128..=127).contains(&value) {
                *slot = value
                    .wrapping_shl(8)
                    .wrapping_add(run.wrapping_shl(4))
                    .wrapping_add(i16::from(total));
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
