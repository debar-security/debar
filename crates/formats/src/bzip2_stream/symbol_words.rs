use crate::compressed_bits::HighBitsFirst;

const WORD_BYTES: u64 = 8;
const BITS_IN_A_BYTE: u64 = 8;
const BITS_A_WORD_HOLDS_FROM_ANY_START: u64 = 57;

pub trait SymbolsFollowed {
    fn behind_a_symbol(&mut self, bits: &HighBitsFirst<'_>);
    fn words_reach(&self) -> u64;
}

pub struct NotFollowed;

impl SymbolsFollowed for NotFollowed {
    fn behind_a_symbol(&mut self, _bits: &HighBitsFirst<'_>) {}

    fn words_reach(&self) -> u64 {
        0
    }
}

pub struct SymbolWords {
    word_starts_at_bit: u64,
    next_symbol_at_bit: u64,
}

impl SymbolWords {
    pub const fn starting_at(bit: u64) -> Self {
        Self {
            word_starts_at_bit: bit,
            next_symbol_at_bit: bit,
        }
    }

    const fn hold_a_symbol_to(&mut self, ends_at_bit: u64) {
        let held = ends_at_bit.saturating_sub(self.word_starts_at_bit);
        if held > BITS_A_WORD_HOLDS_FROM_ANY_START {
            self.word_starts_at_bit = self.next_symbol_at_bit;
        }
        self.next_symbol_at_bit = ends_at_bit;
    }
}

impl SymbolsFollowed for SymbolWords {
    fn behind_a_symbol(&mut self, bits: &HighBitsFirst<'_>) {
        self.hold_a_symbol_to(bits.bits_taken());
    }

    fn words_reach(&self) -> u64 {
        (self.word_starts_at_bit / BITS_IN_A_BYTE).saturating_add(WORD_BYTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbols_that_fit_the_first_word_reach_no_further_than_it() {
        let mut words = SymbolWords::starting_at(12);
        words.hold_a_symbol_to(40);
        words.hold_a_symbol_to(69);
        assert_eq!(words.words_reach(), 9);
    }

    #[test]
    fn a_symbol_past_what_a_word_holds_starts_the_next_word() {
        let mut words = SymbolWords::starting_at(12);
        words.hold_a_symbol_to(65);
        words.hold_a_symbol_to(70);
        assert_eq!(words.words_reach(), 16);
    }
}
