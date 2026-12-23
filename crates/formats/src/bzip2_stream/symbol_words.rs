const WORD_BYTES: u64 = 8;
const BITS_IN_A_BYTE: u64 = 8;
const BITS_A_WORD_HOLDS_FROM_ANY_START: u64 = 57;

pub struct SymbolWords {
    starts_at_bit: u64,
    reach: u64,
}

impl SymbolWords {
    pub const fn starting_at(bit: u64) -> Self {
        Self {
            starts_at_bit: bit,
            reach: (bit / BITS_IN_A_BYTE).saturating_add(WORD_BYTES),
        }
    }

    pub const fn hold_a_symbol(&mut self, begins_at_bit: u64, ends_at_bit: u64) {
        let held = ends_at_bit.saturating_sub(self.starts_at_bit);
        if held > BITS_A_WORD_HOLDS_FROM_ANY_START {
            *self = Self::starting_at(begins_at_bit);
        }
    }

    pub const fn reach(&self) -> u64 {
        self.reach
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbols_that_fit_the_first_word_reach_no_further_than_it() {
        let mut words = SymbolWords::starting_at(12);
        words.hold_a_symbol(12, 40);
        words.hold_a_symbol(40, 69);
        assert_eq!(words.reach(), 9);
    }

    #[test]
    fn a_symbol_past_what_a_word_holds_starts_the_next_word() {
        let mut words = SymbolWords::starting_at(12);
        words.hold_a_symbol(65, 70);
        assert_eq!(words.reach(), 16);
    }
}
