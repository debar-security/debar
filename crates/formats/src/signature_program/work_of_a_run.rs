use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use super::{ProgramLimit, RunStop, ScanTimeCharge};

const PROGRAM_WORK_BETWEEN_CHARGES: u64 = 8_192;
const UNITS_OF_SCAN_WORK_IN_ONE_OF_PROGRAM_WORK: u64 = 2;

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

pub struct CountedAsScanWork {
    pub meter: WorkMeter,
    settled: u64,
}

const fn scan_work_for(program_work: u64) -> u64 {
    program_work.saturating_mul(UNITS_OF_SCAN_WORK_IN_ONE_OF_PROGRAM_WORK)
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
        let left = self.left();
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

    pub fn counted_as_scan_work(&self) -> CountedAsScanWork {
        CountedAsScanWork {
            meter: self
                .charge
                .meter
                .beside_it_allowing(scan_work_for(self.left())),
            settled: 0,
        }
    }

    pub fn allow_what_is_left(&self, counted: &mut CountedAsScanWork) {
        let done_elsewhere = counted
            .meter
            .left()
            .unwrap_or(0)
            .saturating_sub(scan_work_for(self.left()));
        counted.meter.charge(done_elsewhere);
        counted.settled = counted.settled.saturating_add(done_elsewhere);
    }

    pub fn settle(&mut self, counted: &mut CountedAsScanWork) -> Result<(), RunStop> {
        let spent = counted.meter.spent();
        let owed = spent
            .saturating_sub(counted.settled)
            .div_ceil(UNITS_OF_SCAN_WORK_IN_ONE_OF_PROGRAM_WORK);
        counted.settled = spent;
        if !counted.meter.ran_out() && owed <= self.left() {
            return self.charge(owed);
        }
        if counted.meter.stopped_for().is_some() {
            self.charge.meter.stopped_as(&counted.meter);
            return Err(RunStop::from(InputError::WorkSpent));
        }
        self.charge(self.left())?;
        Err(RunStop::Limit(ProgramLimit::Work))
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

#[cfg(test)]
mod tests {
    use debar_matching::{ScanStop, StopReason};

    use super::*;

    const MOST: u64 = 100;

    fn charging(meter: &WorkMeter) -> WorkOfARun<'_> {
        let charge = ScanTimeCharge {
            meter,
            units_for_program_work: 2,
        };
        WorkOfARun::bounded_by(MOST, charge)
    }

    #[test]
    fn work_done_elsewhere_between_two_calls_is_not_allowed_to_the_second() {
        let meter = WorkMeter::unlimited();
        let mut work = charging(&meter);
        let mut counted = work.counted_as_scan_work();
        counted.meter.charge(20);
        assert!(work.settle(&mut counted).is_ok());
        assert!(work.charge(60).is_ok());

        work.allow_what_is_left(&mut counted);

        assert_eq!(work.left(), 30);
        assert_eq!(counted.meter.left(), Some(60));
        counted.meter.charge(10);
        assert!(work.settle(&mut counted).is_ok());
        assert_eq!(work.left(), 25);
    }

    #[test]
    fn a_scan_stopped_inside_a_script_ends_the_run_as_stopped_and_not_for_its_work() {
        const PAST_THE_NEXT_LOOK_AT_THE_STOP: u64 = 8_192;
        let stop = ScanStop::new();
        let meter = WorkMeter::stopped_by(None, Some(stop.clone()));
        let mut work = charging(&meter);
        let mut counted = work.counted_as_scan_work();
        stop.request(StopReason::ShuttingDown);
        assert!(
            counted
                .meter
                .charge_within_the_budget(PAST_THE_NEXT_LOOK_AT_THE_STOP)
                .is_err()
        );

        let settled = work.settle(&mut counted);

        assert!(matches!(settled, Err(RunStop::Input(_))));
        assert_eq!(meter.stopped_for(), Some(StopReason::ShuttingDown));
    }
}
