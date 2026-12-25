use debar_platform::input::InputError;

use crate::object::Object;

const UNITS_PAID_FOR_AT_ONCE: u64 = 64;
const UNITS_FOR_A_COPY: u64 = 6;
const COPIED_BYTES_FOR_A_UNIT: u64 = 2;
pub const UNITS_FOR_A_SYMBOL: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    WhereDeclared,
    Broken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoding {
    pub ended: Ended,
    pub packed_bytes_taken: u64,
}

pub struct PaidFor {
    units: u64,
}

impl PaidFor {
    pub const fn nothing() -> Self {
        Self { units: 0 }
    }

    #[inline]
    pub fn spend(&mut self, units: u64, archive: &Object<'_>) -> Result<(), InputError> {
        if let Some(left) = self.units.checked_sub(units) {
            self.units = left;
            return Ok(());
        }
        let bought = units.max(UNITS_PAID_FOR_AT_ONCE);
        archive.work().charge_within_the_budget(bought)?;
        self.units = self.units.saturating_add(bought).saturating_sub(units);
        Ok(())
    }
}

pub fn units_to_copy(length: u16) -> u64 {
    UNITS_FOR_A_COPY.saturating_add(u64::from(length).div_ceil(COPIED_BYTES_FOR_A_UNIT))
}
