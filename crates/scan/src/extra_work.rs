use std::cell::OnceCell;

use debar_formats::WorkBeyondTheReference;
use debar_matching::{ScanStop, StopReason, WorkMeter};

use crate::report::ScanFailure;
use crate::scan_time::{ScanTime, work_meter_for};

pub(crate) struct ExtraWork {
    meter: OnceCell<WorkMeter>,
    of_looks_past_it: OnceCell<WorkMeter>,
    longest: ScanTime,
    longest_of_looks_past_it: Option<ScanTime>,
    stop: Option<ScanStop>,
}

impl ExtraWork {
    pub(crate) const fn allowing(
        longest: ScanTime,
        longest_of_looks_past_it: Option<ScanTime>,
        stop: Option<ScanStop>,
    ) -> Self {
        Self {
            meter: OnceCell::new(),
            of_looks_past_it: OnceCell::new(),
            longest,
            longest_of_looks_past_it,
            stop,
        }
    }

    pub(crate) fn spent(&self) -> u64 {
        let spent = |meter: &OnceCell<WorkMeter>| meter.get().map_or(0, WorkMeter::spent);
        spent(&self.meter).saturating_add(spent(&self.of_looks_past_it))
    }

    pub(crate) fn of_a_look<T>(
        &self,
        look: impl Fn(WorkMeter) -> Result<T, ScanFailure>,
    ) -> Result<T, ScanFailure> {
        let meter = self.meter();
        let left = WorkMeter::stopped_by(meter.left(), self.stop.clone());
        let seen = look(left.clone());
        meter.charge(left.spent());
        meter.stopped_as(&left);
        if left.stopped_for().is_some() || !left.ran_out() {
            return seen;
        }
        let past_it = self
            .of_looks_past_it
            .get_or_init(|| work_meter_for(self.longest_of_looks_past_it, self.stop.as_ref()));
        let seen = look(past_it.clone());
        meter.stopped_as(past_it);
        seen
    }

    pub(crate) fn refused_some_work(&self) -> bool {
        self.meter.get().is_some_and(WorkMeter::refused_some_work)
    }

    pub(crate) fn looks_past_it_ran_out(&self) -> bool {
        self.of_looks_past_it
            .get()
            .is_some_and(|looks| looks.stopped_for().is_none() && looks.ran_out())
    }

    pub(crate) fn stopped_for(&self) -> Option<StopReason> {
        self.meter.get().and_then(WorkMeter::stopped_for)
    }
}

impl WorkBeyondTheReference for ExtraWork {
    fn meter(&self) -> WorkMeter {
        self.meter
            .get_or_init(|| work_meter_for(Some(self.longest), self.stop.as_ref()))
            .clone()
    }
}
