use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_formats::{LARGEST_WRITE_PAST_A_LIMIT, Limit, Room, ScanRoom};
use debar_matching::{ScanStop, StopReason, WorkMeter, WorkSetAside};

use crate::program_runs::ProgramWork;
use crate::scan_time::{ScanTime, work_meter_for};
use crate::settings::Limits;

pub(crate) struct Ledger {
    limits: Limits,
    counts: Rc<Counts>,
    work: WorkMeter,
    program_work: ProgramWork,
    stop: Option<ScanStop>,
    charged: ChargedWork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChargedWork {
    TheScans,
    WhatIsMatchedAlone,
    SignatureTrusts { ended: bool },
}

#[derive(Default)]
struct Counts {
    files: Cell<u64>,
    scanned_bytes: Cell<u64>,
    held_for_objects_not_yet_handed_on: Cell<u64>,
    kept_beyond_handed_on_parts: Cell<u64>,
}

impl Counts {
    const fn admitted(&self) -> Admitted {
        Admitted {
            files: self.files.get(),
            scanned_bytes: self.scanned_bytes.get(),
        }
    }

    fn copied(&self) -> Self {
        Self {
            files: Cell::new(self.files.get()),
            scanned_bytes: Cell::new(self.scanned_bytes.get()),
            held_for_objects_not_yet_handed_on: Cell::new(
                self.held_for_objects_not_yet_handed_on.get(),
            ),
            kept_beyond_handed_on_parts: Cell::new(self.kept_beyond_handed_on_parts.get()),
        }
    }
}

pub(crate) struct RoomOfAModuleRun {
    limits: Limits,
    counts: Rc<Counts>,
    work: WorkMeter,
    held_by_this_run: Cell<u64>,
    kept_beyond_by_this_run: Cell<u64>,
    set_aside: RefCell<Option<SetAsideForLaterViews>>,
    admitted_as_of: Cell<Option<Admitted>>,
}

struct SetAsideForLaterViews {
    work: Option<WorkSetAside>,
    admitted: Admitted,
}

#[derive(Debug, Clone, Copy)]
struct Admitted {
    files: u64,
    scanned_bytes: u64,
}

impl Ledger {
    pub(crate) fn new(limits: &Limits, stop: Option<&ScanStop>) -> Self {
        Self {
            limits: *limits,
            counts: Rc::new(Counts::default()),
            work: work_meter_for(limits.longest_scan, stop),
            program_work: ProgramWork::with_a_reserve_behind(
                limits.longest_program_time.map(ScanTime::work_allowed),
                stop,
            ),
            stop: stop.cloned(),
            charged: ChargedWork::TheScans,
        }
    }

    pub(crate) fn for_what_is_matched_alone(limits: &Limits, stop: Option<&ScanStop>) -> Self {
        let its_share = |allowed: Option<ScanTime>| allowed.map(ScanTime::share_for_macros);
        Self {
            charged: ChargedWork::WhatIsMatchedAlone,
            ..Self::new(
                &Limits {
                    longest_scan: its_share(limits.longest_scan),
                    longest_program_time: its_share(limits.longest_program_time),
                    ..*limits
                },
                stop,
            )
        }
    }

    pub(crate) const fn is_of_what_is_matched_alone(&self) -> bool {
        matches!(self.charged, ChargedWork::WhatIsMatchedAlone)
    }

    pub(crate) fn for_extra_content(&self, work: WorkMeter) -> Self {
        let extra = self.limits.extra_content;
        Self {
            limits: Limits {
                longest_scan: Some(extra.longest_added_scan),
                largest_scan: None,
                most_files: Some(extra.most_files),
                ..self.limits
            },
            counts: Rc::new(Counts::default()),
            work,
            program_work: self.program_work.clone(),
            stop: self.stop.clone(),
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
        let counts = &self.counts;
        counts.files.set(counts.files.get().saturating_add(1));
        counts
            .scanned_bytes
            .set(counts.scanned_bytes.get().saturating_add(length));
        Ok(())
    }

    pub(crate) fn admit(&self, needed: u64) -> Result<(), Limit> {
        self.room().admit(needed)
    }

    pub(crate) fn files_counted(&self) -> u64 {
        self.counts.files.get()
    }

    pub(crate) const fn work(&mut self) -> &mut WorkMeter {
        &mut self.work
    }

    pub(crate) fn shared_work(&self) -> WorkMeter {
        self.work.clone()
    }

    pub(crate) fn charging_trust_instead(&mut self, trust_work: WorkMeter) -> Self {
        let the_scans = Self {
            limits: self.limits,
            counts: Rc::clone(&self.counts),
            work: self.work.clone(),
            program_work: self.program_work.clone(),
            stop: self.stop.clone(),
            charged: self.charged,
        };
        self.counts = Rc::new(self.counts.copied());
        self.program_work = ProgramWork::on(trust_work.clone());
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

    pub(crate) fn program_work(&self) -> ProgramWork {
        self.program_work.clone()
    }

    pub(crate) fn work_spent(&self) -> u64 {
        self.work.spent()
    }

    pub(crate) fn program_work_spent(&self) -> u64 {
        self.program_work.meter().spent()
    }

    pub(crate) const fn most_files(&self) -> Option<u64> {
        self.limits.most_files
    }

    pub(crate) fn room(&self) -> Room {
        room_from(
            &self.limits,
            self.counts.admitted(),
            &self.counts,
            &self.work,
        )
    }

    pub(crate) fn room_of_a_module_run(&self) -> RoomOfAModuleRun {
        RoomOfAModuleRun {
            limits: self.limits,
            counts: Rc::clone(&self.counts),
            work: self.work.clone(),
            held_by_this_run: Cell::new(0),
            kept_beyond_by_this_run: Cell::new(0),
            set_aside: RefCell::new(None),
            admitted_as_of: Cell::new(None),
        }
    }
}

impl RoomOfAModuleRun {
    pub(crate) fn only_what_is_set_aside_is_left(&self) -> bool {
        self.set_aside
            .borrow()
            .as_ref()
            .and_then(|set_aside| set_aside.work.as_ref())
            .is_some_and(WorkSetAside::is_all_that_is_left)
    }

    fn admitted(&self) -> Admitted {
        self.admitted_as_of
            .get()
            .unwrap_or_else(|| self.counts.admitted())
    }
}

impl ScanRoom for RoomOfAModuleRun {
    fn room(&self) -> Room {
        room_from(&self.limits, self.admitted(), &self.counts, &self.work)
    }

    fn room_to_hold(&self) -> Option<u64> {
        self.limits.largest_scan.map(|largest| {
            largest
                .saturating_sub(self.admitted().scanned_bytes)
                .saturating_add(LARGEST_WRITE_PAST_A_LIMIT)
                .saturating_sub(self.counts.held_for_objects_not_yet_handed_on.get())
                .saturating_sub(self.counts.kept_beyond_handed_on_parts.get())
        })
    }

    fn hold(&self, bytes: u64) {
        let held = &self.counts.held_for_objects_not_yet_handed_on;
        held.set(
            held.get()
                .saturating_sub(self.held_by_this_run.get())
                .saturating_add(bytes),
        );
        self.held_by_this_run.set(bytes);
    }

    fn keep_beyond_a_handed_on_part(&self, bytes: u64) {
        let kept = &self.counts.kept_beyond_handed_on_parts;
        kept.set(
            kept.get()
                .saturating_sub(self.kept_beyond_by_this_run.get())
                .saturating_add(bytes),
        );
        self.kept_beyond_by_this_run.set(bytes);
    }

    fn set_aside_for_later_views(&self, units: u64) {
        *self.set_aside.borrow_mut() = Some(SetAsideForLaterViews {
            work: self.work.set_aside(units),
            admitted: self.admitted(),
        });
    }

    fn take_up_what_was_set_aside(&self) {
        if let Some(SetAsideForLaterViews { work, admitted }) = self.set_aside.take() {
            drop(work);
            self.admitted_as_of.set(Some(admitted));
        }
    }
}

impl Drop for RoomOfAModuleRun {
    fn drop(&mut self) {
        self.hold(0);
        self.keep_beyond_a_handed_on_part(0);
    }
}

fn room_from(limits: &Limits, admitted: Admitted, counts: &Counts, work: &WorkMeter) -> Room {
    Room {
        scan_time_spent: work.ran_out(),
        largest_file: limits.largest_file,
        scan_bytes_left: limits.largest_scan.map(|largest| {
            largest
                .saturating_sub(admitted.scanned_bytes)
                .saturating_sub(counts.held_for_objects_not_yet_handed_on.get())
        }),
        files_left: limits
            .most_files
            .map(|most| most.saturating_sub(admitted.files)),
    }
}

#[cfg(test)]
mod tests {
    use debar_image::SignatureProgramId;
    use debar_matching::WorkMeter;

    use super::Ledger;
    use crate::settings::Limits;

    #[test]
    fn programs_run_for_a_signature_trust_have_its_work_alone_and_no_reserve() {
        let mut ledger = Ledger::new(&Limits::default(), None);
        let trust_work = WorkMeter::allowing(1000);
        let the_scans = ledger.charging_trust_instead(trust_work.clone());

        let program_work = ledger.program_work();
        assert_eq!(
            program_work.most_for_a_run_of(SignatureProgramId(0)),
            Some(1000)
        );
        program_work.meter().charge(100);
        assert_eq!(trust_work.spent(), 100);
        assert_eq!(the_scans.program_work_spent(), 0);
    }
}
