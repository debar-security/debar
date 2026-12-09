use debar_formats::{Limit, Room};
use debar_matching::{ScanStop, StopReason, WorkMeter};

use crate::scan_time::{ScanTime, work_meter_for};
use crate::settings::Limits;

#[derive(Clone)]
pub(crate) struct Ledger {
    limits: Limits,
    files: u64,
    scanned_bytes: u64,
    work: WorkMeter,
    stop: Option<ScanStop>,
    charged: ChargedWork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChargedWork {
    TheScans,
    SignatureTrusts { ended: bool },
}

impl Ledger {
    pub(crate) fn new(limits: &Limits, stop: Option<&ScanStop>) -> Self {
        Self {
            limits: *limits,
            files: 0,
            scanned_bytes: 0,
            work: work_meter_for(limits.longest_scan, stop),
            stop: stop.cloned(),
            charged: ChargedWork::TheScans,
        }
    }

    pub(crate) fn meter_stopped_with_the_scan(&self, longest: Option<ScanTime>) -> WorkMeter {
        work_meter_for(longest, self.stop.as_ref())
    }

    pub(crate) fn stopped_for(&self) -> Option<StopReason> {
        self.work.stopped_for()
    }

    pub(crate) fn asked_to_stop(&self) -> bool {
        self.work.asked_to_stop()
    }

    pub(crate) fn admits_a_level_below(&self, depth: u32) -> Result<(), Limit> {
        if depth >= self.limits.deepest_level.level() {
            return Err(Limit::DeepestLevel);
        }
        Ok(())
    }

    pub(crate) fn count(&mut self, length: u64) -> Result<(), Limit> {
        self.admit(length)?;
        self.files = self.files.saturating_add(1);
        self.scanned_bytes = self.scanned_bytes.saturating_add(length);
        Ok(())
    }

    pub(crate) fn admit(&self, needed: u64) -> Result<(), Limit> {
        self.room().admit(needed)
    }

    pub(crate) const fn work(&mut self) -> &mut WorkMeter {
        &mut self.work
    }

    pub(crate) fn shared_work(&self) -> WorkMeter {
        self.work.clone()
    }

    pub(crate) fn charging_trust_instead(&mut self, trust_work: WorkMeter) -> Self {
        let the_scans = self.clone();
        self.work = trust_work;
        self.charged = ChargedWork::SignatureTrusts { ended: false };
        the_scans
    }

    pub(crate) const fn charges_signature_trust(&self) -> bool {
        matches!(self.charged, ChargedWork::SignatureTrusts { .. })
    }

    pub(crate) fn end_signature_trusts_work(&mut self) {
        if self.charges_signature_trust() {
            self.charged = ChargedWork::SignatureTrusts { ended: true };
        }
    }

    pub(crate) fn signature_trusts_work_ended(&self) -> bool {
        self.charged == ChargedWork::SignatureTrusts { ended: true } || self.work.ran_out()
    }

    pub(crate) fn scan_time_spent(&self) -> bool {
        self.work.ran_out()
    }

    pub(crate) fn work_spent(&self) -> u64 {
        self.work.spent()
    }

    pub(crate) fn room(&self) -> Room {
        Room {
            scan_time_spent: self.scan_time_spent(),
            largest_file: self.limits.largest_file,
            scan_bytes_left: self
                .limits
                .largest_scan
                .map(|largest| largest.saturating_sub(self.scanned_bytes)),
            files_left: self
                .limits
                .most_files
                .map(|most| most.saturating_sub(self.files)),
        }
    }
}
