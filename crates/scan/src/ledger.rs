use std::cell::Cell;
use std::rc::Rc;

use debar_formats::{LARGEST_WRITE_PAST_A_LIMIT, Limit, Room, ScanRoom};
use debar_matching::{ScanStop, StopReason, WorkMeter};

use crate::scan_time::work_meter_for;
use crate::settings::Limits;

pub(crate) struct Ledger {
    limits: Limits,
    counts: Rc<Counts>,
    work: WorkMeter,
}

#[derive(Default)]
struct Counts {
    files: Cell<u64>,
    scanned_bytes: Cell<u64>,
    held_for_objects_not_yet_handed_on: Cell<u64>,
    kept_beyond_handed_on_parts: Cell<u64>,
}

pub(crate) struct RoomOfAModuleRun {
    limits: Limits,
    counts: Rc<Counts>,
    work: WorkMeter,
    held_by_this_run: Cell<u64>,
    kept_beyond_by_this_run: Cell<u64>,
}

impl Ledger {
    pub(crate) fn new(limits: &Limits, stop: Option<&ScanStop>) -> Self {
        Self {
            limits: *limits,
            counts: Rc::new(Counts::default()),
            work: work_meter_for(limits.longest_scan, stop),
        }
    }

    pub(crate) fn for_extra_content(limits: &Limits, work: WorkMeter) -> Self {
        let extra = limits.extra_content;
        Self {
            limits: Limits {
                longest_scan: Some(extra.longest_added_scan),
                largest_scan: None,
                most_files: Some(extra.most_files),
                ..*limits
            },
            counts: Rc::new(Counts::default()),
            work,
        }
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

    pub(crate) const fn work(&mut self) -> &mut WorkMeter {
        &mut self.work
    }

    pub(crate) fn shared_work(&self) -> WorkMeter {
        self.work.clone()
    }

    pub(crate) fn scan_time_spent(&self) -> bool {
        self.work.ran_out()
    }

    pub(crate) fn work_left(&self) -> Option<u64> {
        self.work.left()
    }

    pub(crate) fn work_spent(&self) -> u64 {
        self.work.spent()
    }

    pub(crate) const fn most_files(&self) -> Option<u64> {
        self.limits.most_files
    }

    pub(crate) fn room(&self) -> Room {
        room_from(&self.limits, &self.counts, &self.work)
    }

    pub(crate) fn room_of_a_module_run(&self) -> RoomOfAModuleRun {
        RoomOfAModuleRun {
            limits: self.limits,
            counts: Rc::clone(&self.counts),
            work: self.work.clone(),
            held_by_this_run: Cell::new(0),
            kept_beyond_by_this_run: Cell::new(0),
        }
    }
}

impl ScanRoom for RoomOfAModuleRun {
    fn room(&self) -> Room {
        room_from(&self.limits, &self.counts, &self.work)
    }

    fn room_to_hold(&self) -> Option<u64> {
        self.limits.largest_scan.map(|largest| {
            largest
                .saturating_sub(self.counts.scanned_bytes.get())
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
}

impl Drop for RoomOfAModuleRun {
    fn drop(&mut self) {
        self.hold(0);
        self.keep_beyond_a_handed_on_part(0);
    }
}

fn room_from(limits: &Limits, counts: &Counts, work: &WorkMeter) -> Room {
    Room {
        scan_time_spent: work.ran_out(),
        largest_file: limits.largest_file,
        scan_bytes_left: limits.largest_scan.map(|largest| {
            largest
                .saturating_sub(counts.scanned_bytes.get())
                .saturating_sub(counts.held_for_objects_not_yet_handed_on.get())
        }),
        files_left: limits
            .most_files
            .map(|most| most.saturating_sub(counts.files.get())),
    }
}
