use std::cell::Cell;

use debar_platform::input::InputError;

use super::{ProgramLimit, RunStop, ScanTimeCharge};

const PROGRAM_WORK_BETWEEN_CHARGES: u64 = 8_192;

#[derive(Debug, Clone, Copy)]
pub enum ByteWork {
    Fill,
    Copy,
    Compare,
    StoreReached,
    PagesMade,
    ObjectRead,
    ObjectSearch,
    ReadingThrough,
    NeedlePrepared,
    NumberParse,
    CountByValue,
    TextWalk,
    PlacesLookedThrough,
    KeyMix,
}

impl ByteWork {
    pub const fn bytes_per_unit(self) -> u64 {
        match self {
            Self::Fill => 293,
            Self::Copy => 235,
            Self::Compare | Self::StoreReached => 159,
            Self::ObjectRead => 123,
            Self::ObjectSearch => 93,
            Self::PagesMade => 80,
            Self::PlacesLookedThrough => 64,
            Self::CountByValue => 10,
            Self::ReadingThrough | Self::TextWalk | Self::KeyMix => 4,
            Self::NumberParse => 3,
            Self::NeedlePrepared => 2,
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
    left: Cell<u64>,
    beyond_the_segment: Cell<u64>,
    owed: Cell<u64>,
    most: u64,
    charge: ScanTimeCharge<'r>,
    units_charged: Cell<u64>,
}

impl<'r> WorkOfARun<'r> {
    pub fn bounded_by(most: u64, charge: ScanTimeCharge<'r>) -> Self {
        let first_segment = most.min(PROGRAM_WORK_BETWEEN_CHARGES);
        Self {
            left: Cell::new(first_segment),
            beyond_the_segment: Cell::new(most.saturating_sub(first_segment)),
            owed: Cell::new(0),
            most,
            charge,
            units_charged: Cell::new(0),
        }
    }

    #[inline]
    pub fn charge(&self, units: u64) -> Result<(), RunStop> {
        match self.left.get().checked_sub(units) {
            Some(left) => {
                self.left.set(left);
                Ok(())
            }
            None => self.begin_another_segment(units),
        }
    }

    pub fn charge_bytes(&self, kind: ByteWork, bytes: u64) -> Result<(), RunStop> {
        self.charge(kind.units_for(bytes))
    }

    #[inline]
    pub fn owe(&self, units: u64) {
        self.owed.set(self.owed.get().saturating_add(units));
    }

    #[cold]
    #[inline(never)]
    fn begin_another_segment(&self, units: u64) -> Result<(), RunStop> {
        let owed = self.owed.take();
        let left = self
            .left
            .get()
            .saturating_add(self.beyond_the_segment.get());
        let Some(left_after) = left.checked_sub(units.saturating_add(owed)) else {
            self.leave(left.saturating_sub(owed));
            return Err(RunStop::Limit(ProgramLimit::Work));
        };
        self.charge_what_is_left()?;
        self.leave(left_after);
        Ok(())
    }

    fn leave(&self, units: u64) {
        let segment = units.min(PROGRAM_WORK_BETWEEN_CHARGES);
        self.left.set(segment);
        self.beyond_the_segment.set(units.saturating_sub(segment));
    }

    pub fn settle_what_is_owed(&self) -> Result<(), RunStop> {
        match self.left.get().checked_sub(self.owed.get()) {
            Some(left) => {
                self.left.set(left);
                self.owed.set(0);
                Ok(())
            }
            None => self.begin_another_segment(0),
        }
    }

    pub fn done(&self) -> u64 {
        self.most.saturating_sub(
            self.left
                .get()
                .saturating_add(self.beyond_the_segment.get()),
        )
    }

    pub fn charge_what_is_left(&self) -> Result<(), InputError> {
        let charged = self.units_charged.get();
        let owed = self
            .done()
            .saturating_mul(self.charge.units_for_program_work)
            .saturating_sub(charged);
        self.units_charged.set(charged.saturating_add(owed));
        self.charge.meter.charge_within_the_budget(owed)
    }
}
