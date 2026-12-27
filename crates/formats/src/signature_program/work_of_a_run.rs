use debar_platform::input::InputError;

use super::{ProgramLimit, RunStop, ScanTimeCharge};

const PROGRAM_WORK_BETWEEN_CHARGES: u64 = 8_192;

#[derive(Debug, Clone, Copy)]
pub enum ByteWork {
    Fill,
    Copy,
    Compare,
    BufferReached,
    ObjectRead,
    ObjectSearch,
    ReadingThrough,
    NeedlePrepared,
    NumberParse,
    TableWrite,
    PlacesLookedThrough,
    KeyMix,
}

impl ByteWork {
    pub const fn bytes_per_unit(self) -> u64 {
        match self {
            Self::Fill => 293,
            Self::Copy => 235,
            Self::Compare | Self::BufferReached => 159,
            Self::ObjectRead => 123,
            Self::ObjectSearch => 93,
            Self::ReadingThrough | Self::KeyMix => 4,
            Self::NumberParse => 3,
            Self::NeedlePrepared => 2,
            Self::TableWrite => 128,
            Self::PlacesLookedThrough => 64,
        }
    }

    pub const fn units_for(self, bytes: u64) -> u64 {
        bytes.div_ceil(self.bytes_per_unit())
    }

    pub const fn whole_units_in(self, bytes: u64) -> u64 {
        match bytes.checked_div(self.bytes_per_unit()) {
            Some(units) => units,
            None => 0,
        }
    }
}

pub struct WorkOfARun<'r> {
    left: u64,
    beyond_the_segment: u64,
    most: u64,
    charge: ScanTimeCharge<'r>,
    units_charged: u64,
}

impl<'r> WorkOfARun<'r> {
    pub fn bounded_by(most: u64, charge: ScanTimeCharge<'r>) -> Self {
        let first_segment = most.min(PROGRAM_WORK_BETWEEN_CHARGES);
        Self {
            left: first_segment,
            beyond_the_segment: most.saturating_sub(first_segment),
            most,
            charge,
            units_charged: 0,
        }
    }

    #[inline]
    pub fn charge(&mut self, units: u64) -> Result<(), RunStop> {
        if self.charged_within_the_segment(units) {
            Ok(())
        } else {
            self.begin_another_segment(units)
        }
    }

    #[inline]
    pub fn charged_within_the_segment(&mut self, units: u64) -> bool {
        match self.left.checked_sub(units) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }

    pub fn charge_bytes(&mut self, kind: ByteWork, bytes: u64) -> Result<(), RunStop> {
        self.charge(kind.units_for(bytes))
    }

    #[cold]
    #[inline(never)]
    pub fn begin_another_segment(&mut self, units: u64) -> Result<(), RunStop> {
        let left = self.left.saturating_add(self.beyond_the_segment);
        let Some(left_after) = left.checked_sub(units) else {
            return Err(RunStop::Limit(ProgramLimit::Work));
        };
        self.charge_what_is_left()?;
        let segment = left_after.min(PROGRAM_WORK_BETWEEN_CHARGES);
        self.left = segment;
        self.beyond_the_segment = left_after.saturating_sub(segment);
        Ok(())
    }

    pub const fn left(&self) -> u64 {
        self.left.saturating_add(self.beyond_the_segment)
    }

    pub fn done(&self) -> u64 {
        self.most.saturating_sub(self.left())
    }

    pub fn charge_what_is_left(&mut self) -> Result<(), InputError> {
        let owed = self
            .done()
            .saturating_mul(self.charge.units_for_program_work)
            .saturating_sub(self.units_charged);
        self.units_charged = self.units_charged.saturating_add(owed);
        self.charge.meter.charge_within_the_budget(owed)
    }
}
