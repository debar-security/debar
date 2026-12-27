use std::cell::OnceCell;

use debar_formats::WorkBeyondTheReference;
use debar_matching::{ScanStop, StopReason, WorkMeter};

use crate::scan_time::{ScanTime, work_meter_for};

pub(crate) struct ExtraWork {
    meter: OnceCell<WorkMeter>,
    longest: ScanTime,
    stop: Option<ScanStop>,
}

impl ExtraWork {
    pub(crate) const fn allowing(longest: ScanTime, stop: Option<ScanStop>) -> Self {
        Self {
            meter: OnceCell::new(),
            longest,
            stop,
        }
    }

    pub(crate) fn spent(&self) -> u64 {
        self.meter.get().map_or(0, WorkMeter::spent)
    }

    pub(crate) fn ran_out(&self) -> bool {
        self.meter.get().is_some_and(WorkMeter::ran_out)
    }

    pub(crate) fn refused_some_work(&self) -> bool {
        self.meter.get().is_some_and(WorkMeter::refused_some_work)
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
