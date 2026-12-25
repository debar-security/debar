use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::bzip2_stream::SYMBOLS_PER_GROUP;
use crate::bzip2_stream::symbol_words::SymbolWords;
use crate::compressed_bits::HighBitsFirst;

const UNITS_FOR_A_SYMBOLS_BIT: u64 = 1;
pub const UNITS_FOR_A_SORTED_BYTE: u64 = 3;

pub trait SymbolsFollowed {
    fn before_a_group(&mut self) -> Result<(), InputError>;
    fn behind_a_symbol(&mut self, bits: &HighBitsFirst<'_>);
    fn before_a_run(&self, length: u32) -> Result<(), InputError>;
    fn words_reach(&self) -> u64;
}

pub struct PaidWithTheBytesScanned;

impl SymbolsFollowed for PaidWithTheBytesScanned {
    fn before_a_group(&mut self) -> Result<(), InputError> {
        Ok(())
    }

    fn behind_a_symbol(&mut self, _bits: &HighBitsFirst<'_>) {}

    fn before_a_run(&self, _length: u32) -> Result<(), InputError> {
        Ok(())
    }

    fn words_reach(&self) -> u64 {
        0
    }
}

pub struct PaidAsTheyAreDecoded {
    work: WorkMeter,
    words: SymbolWords,
    next_begins_at: u64,
    paid_up_to: u64,
}

impl PaidAsTheyAreDecoded {
    pub fn starting_at(bit: u64, work: &WorkMeter) -> Self {
        Self {
            work: work.clone(),
            words: SymbolWords::starting_at(bit),
            next_begins_at: bit,
            paid_up_to: bit,
        }
    }
}

impl SymbolsFollowed for PaidAsTheyAreDecoded {
    fn before_a_group(&mut self) -> Result<(), InputError> {
        let bits = self.next_begins_at.saturating_sub(self.paid_up_to);
        self.paid_up_to = self.next_begins_at;
        self.work
            .charge_within_the_budget(units_for(bits, SYMBOLS_PER_GROUP))
    }

    fn behind_a_symbol(&mut self, bits: &HighBitsFirst<'_>) {
        let ends_at = bits.bits_taken();
        self.words.hold_a_symbol(self.next_begins_at, ends_at);
        self.next_begins_at = ends_at;
    }

    fn before_a_run(&self, length: u32) -> Result<(), InputError> {
        self.work.charge_within_the_budget(units_for(0, length))
    }

    fn words_reach(&self) -> u64 {
        self.words.reach()
    }
}

pub fn units_for(bits: u64, sorted_bytes: u32) -> u64 {
    bits.saturating_mul(UNITS_FOR_A_SYMBOLS_BIT)
        .saturating_add(u64::from(sorted_bytes).saturating_mul(UNITS_FOR_A_SORTED_BYTE))
}
