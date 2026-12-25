use debar_matching::WorkMeter;
use debar_platform::input::InputError;

const UNITS_FOR_A_SYMBOL: u64 = 6;
const UNITS_FOR_A_BYTE_CONSUMED: u64 = 3;
const BYTES_COPIED_FOR_A_UNIT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaWork {
    pub symbols: u64,
    pub consumed: usize,
    pub made: usize,
}

impl LzmaWork {
    pub fn charged_to(self, work: &WorkMeter) -> Result<(), InputError> {
        let consumed = u64::try_from(self.consumed).unwrap_or(u64::MAX);
        let copied = self.made.div_ceil(BYTES_COPIED_FOR_A_UNIT);
        work.charge_within_the_budget(
            self.symbols
                .saturating_mul(UNITS_FOR_A_SYMBOL)
                .saturating_add(consumed.saturating_mul(UNITS_FOR_A_BYTE_CONSUMED))
                .saturating_add(u64::try_from(copied).unwrap_or(u64::MAX)),
        )
    }
}
