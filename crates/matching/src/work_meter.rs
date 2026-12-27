use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::scan_stop::{ScanStop, StopReason};

mod byte_work;
mod certificate_work;
mod cipher_work;
mod decoding_work;
mod import_work;
mod instructions;
mod link_work;
mod lzfse_work;
mod matching_work;
mod page_work;
mod picture_work;
mod resource_work;
mod rich_text_work;
mod setup_work;
mod seven_zip_header_work;
mod unpacking_work;

pub use byte_work::{ByteWork, TOUCH_MODEL_BYTES, UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL};
pub use certificate_work::CertificateWork;
pub use cipher_work::CipherWork;
pub use decoding_work::{Codec, Decoded, DecodingWork, FourStreamsJoined, RarFilter};
pub use import_work::ImportWork;
pub use instructions::INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS;
pub(crate) use link_work::LinkWork;
pub use lzfse_work::LzfseWork;
pub use page_work::PageStep;
pub use picture_work::PictureCounts;
pub use resource_work::ResourceWork;
pub use rich_text_work::RichTextWork;
pub use setup_work::SetupWork;
pub use seven_zip_header_work::SevenZipHeaderWork;
pub use unpacking_work::{UnpackingStep, UnpackingSteps};

pub(crate) use instructions::PARTS_OF_A_UNIT;
pub(crate) use matching_work::{
    CandidateWork, EntryWork, ExpressionWork, ProbedWork, StepsWalked, Walked,
};

use byte_work::PARTS_FOR_A_PAGE_OPENED_FROM_THE_SPILL;

const WORK_REFUSED: u64 = 1 << 63;
const WORK_BETWEEN_STOP_CHECKS: u64 = 4_096;
const PARTS_BETWEEN_STOP_CHECKS: u64 = WORK_BETWEEN_STOP_CHECKS * PARTS_OF_A_UNIT;
const MOST_UNITS_CHARGED_AT_ONCE: u64 = 65_536;
const MOST_PARTS_CHARGED_AT_ONCE: u64 = MOST_UNITS_CHARGED_AT_ONCE * PARTS_OF_A_UNIT;

#[derive(Debug)]
struct Tally {
    spent_parts: Cell<u64>,
    reserved_parts: Cell<u64>,
    set_aside_parts: Cell<u64>,
    charging: Cell<bool>,
    stopping: Cell<bool>,
    checked_past: Cell<u64>,
    next_stop_check: Cell<u64>,
    stop: Option<ScanStop>,
    stopped_for: Cell<Option<StopReason>>,
    charged_instead: RefCell<Option<WorkMeter>>,
    redirected: Cell<bool>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReservedWork<'w>(&'w Cell<u64>);

impl ReservedWork<'_> {
    #[inline]
    #[must_use]
    pub(crate) fn burn(self, parts: u64) -> bool {
        let reserved = self.0.get();
        if reserved < parts {
            return false;
        }
        self.0.set(reserved.saturating_sub(parts));
        true
    }
}

#[derive(Debug, Clone)]
pub struct WorkMeter {
    tally: Rc<Tally>,
    allowed_parts: Option<u64>,
}

#[derive(Debug)]
pub struct WorkSetAside {
    meter: WorkMeter,
    parts: u64,
}

impl WorkSetAside {
    #[must_use]
    pub fn is_all_that_is_left(&self) -> bool {
        self.meter.refused_before_any_stop()
            && self.meter.stopped_for().is_none()
            && self.meter.allowance_once_taken_up(self) > self.meter.spent_in_parts()
    }
}

impl Drop for WorkSetAside {
    fn drop(&mut self) {
        let was_all_that_was_left = self.is_all_that_is_left();
        let tally = &self.meter.tally;
        tally
            .set_aside_parts
            .set(tally.set_aside_parts.get().saturating_sub(self.parts));
        if was_all_that_was_left {
            tally.spent_parts.set(self.meter.spent_in_parts());
        }
        self.meter.check_past();
    }
}

impl WorkMeter {
    #[must_use]
    pub fn unlimited() -> Self {
        Self::of(None)
    }

    #[must_use]
    pub fn allowing(units: u64) -> Self {
        Self::of(Some(units))
    }

    fn of(allowed: Option<u64>) -> Self {
        Self::stopped_by(allowed, None)
    }

    #[must_use]
    pub fn stopped_by(allowed: Option<u64>, stop: Option<ScanStop>) -> Self {
        let allowed_parts = allowed.map(|units| units.saturating_mul(PARTS_OF_A_UNIT));
        let next_stop_check = if stop.is_some() {
            PARTS_BETWEEN_STOP_CHECKS
        } else {
            u64::MAX
        };
        let work = Self {
            tally: Rc::new(Tally {
                spent_parts: Cell::new(0),
                reserved_parts: Cell::new(0),
                set_aside_parts: Cell::new(0),
                charging: Cell::new(true),
                stopping: Cell::new(true),
                checked_past: Cell::new(allowed_parts.unwrap_or(u64::MAX).min(next_stop_check)),
                next_stop_check: Cell::new(next_stop_check),
                stop,
                stopped_for: Cell::new(None),
                charged_instead: RefCell::new(None),
                redirected: Cell::new(false),
            }),
            allowed_parts,
        };
        work.stop_seen_now();
        work
    }

    #[must_use]
    pub fn stopped_for(&self) -> Option<StopReason> {
        self.tally.stopped_for.get()
    }

    #[must_use]
    pub fn beside_it_allowing(&self, units: u64) -> Self {
        Self::stopped_by(Some(units), self.tally.stop.clone())
    }

    pub fn stopped_as(&self, stopped_elsewhere: &Self) {
        let Some(reason) = stopped_elsewhere.stopped_for() else {
            return;
        };
        if self.tally.stopped_for.get().is_none() && self.refused_before_any_stop() {
            return;
        }
        if self.tally.stopped_for.get().is_none() {
            self.tally.stopped_for.set(Some(reason));
        }
        self.tally
            .spent_parts
            .set(self.tally.spent_parts.get() | WORK_REFUSED);
    }

    #[must_use]
    pub fn asked_to_stop(&self) -> bool {
        self.tally
            .stop
            .as_ref()
            .is_some_and(|stop| stop.requested().is_some())
    }

    fn stop_seen_now(&self) -> Option<StopReason> {
        let stop = self.tally.stop.as_ref()?;
        if let Some(reason) = self.tally.stopped_for.get() {
            return Some(reason);
        }
        if self.refused_before_any_stop() {
            return None;
        }
        let reason = stop.checked_at_work(self.spent())?;
        self.tally.stopped_for.set(Some(reason));
        self.tally
            .spent_parts
            .set(self.tally.spent_parts.get() | WORK_REFUSED);
        Some(reason)
    }

    #[must_use]
    pub fn set_aside(&self, units: u64) -> Option<WorkSetAside> {
        let charged_here = self.tally.charging.get() && self.tally.stopping.get();
        if !charged_here || self.ran_out() {
            return None;
        }
        let left = self
            .allowed_parts_now()?
            .saturating_sub(self.spent_in_parts());
        let parts = units.saturating_mul(PARTS_OF_A_UNIT).min(left);
        self.tally
            .set_aside_parts
            .set(self.tally.set_aside_parts.get().saturating_add(parts));
        self.check_past();
        Some(WorkSetAside {
            meter: self.clone(),
            parts,
        })
    }

    fn allowance_once_taken_up(&self, set_aside: &WorkSetAside) -> u64 {
        self.allowed_parts_now()
            .map_or(u64::MAX, |allowed| allowed.saturating_add(set_aside.parts))
    }

    fn allowed_parts_now(&self) -> Option<u64> {
        self.allowed_parts
            .map(|allowed| allowed.saturating_sub(self.tally.set_aside_parts.get()))
    }

    fn spent_in_parts(&self) -> u64 {
        self.tally.spent_parts.get() & !WORK_REFUSED
    }

    fn check_past(&self) {
        let allowance = match self.allowed_parts_now() {
            Some(allowed) if self.tally.stopping.get() => allowed,
            Some(_) | None => u64::MAX,
        };
        self.tally
            .checked_past
            .set(allowance.min(self.tally.next_stop_check.get()));
    }

    fn stop_checked_at(&self, spent: u64) {
        if self.tally.stop.is_some() && spent >= self.tally.next_stop_check.get() {
            self.tally
                .next_stop_check
                .set(spent.saturating_add(PARTS_BETWEEN_STOP_CHECKS));
        }
    }

    pub fn charge(&self, units: u64) {
        self.charge_parts(units.saturating_mul(PARTS_OF_A_UNIT));
    }

    pub fn refuse_further_work(&self) {
        if self.tally.charging.get() {
            self.tally
                .spent_parts
                .set(self.tally.spent_parts.get() | WORK_REFUSED);
        } else if let Some(instead) = self.charged_instead() {
            instead.refuse_further_work();
        }
    }

    #[must_use]
    pub fn reserve(&self, most_units: u64) -> u64 {
        if self.tally.stop.is_some() && self.stop_seen_now().is_some() {
            return 0;
        }
        let charging = self.tally.charging.get();
        if !charging && self.is_charging_instead() {
            return 0;
        }
        let spent = self.tally.spent_parts.get();
        let room = match self.allowed_parts_now() {
            Some(allowed) if charging => allowed.saturating_sub(spent),
            Some(_) | None => u64::MAX,
        };
        let units = (room / PARTS_OF_A_UNIT).min(most_units);
        let parts = units.saturating_mul(PARTS_OF_A_UNIT);
        self.tally
            .reserved_parts
            .set(self.tally.reserved_parts.get().saturating_add(parts));
        if charging {
            self.tally.spent_parts.set(spent.saturating_add(parts));
        }
        units
    }

    #[must_use]
    pub(crate) fn reserved(&self) -> ReservedWork<'_> {
        ReservedWork(&self.tally.reserved_parts)
    }

    pub fn release_reservation(&self) {
        if !self.tally.charging.get() && self.is_charging_instead() {
            return;
        }
        let unburned = self.tally.reserved_parts.replace(0);
        if self.tally.charging.get() {
            let spent = self.tally.spent_parts.get();
            let released = (spent & !WORK_REFUSED).saturating_sub(unburned);
            self.tally
                .spent_parts
                .set(released | (spent & WORK_REFUSED));
        }
    }

    fn drawn_from_the_reservation(&self, spent: u64) -> bool {
        let reserved = self.tally.reserved_parts.get();
        let Some(allowed) = self.allowed_parts_now() else {
            return false;
        };
        if spent.saturating_sub(reserved) > allowed {
            return false;
        }
        self.tally
            .reserved_parts
            .set(reserved.saturating_sub(spent.saturating_sub(allowed)));
        self.tally.spent_parts.set(allowed);
        true
    }

    pub fn charge_bytes(&self, work: ByteWork, bytes: u64) {
        self.charge_parts(work.parts_for_one_charge_of(bytes));
    }

    #[inline]
    pub fn charge_bytes_within_the_budget(
        &self,
        work: ByteWork,
        bytes: u64,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(work.parts_for_one_charge_of(bytes))
    }

    pub fn charge_pages_opened_from_the_spill_within_the_budget(
        &self,
        pages: u64,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(
            pages.saturating_mul(PARTS_FOR_A_PAGE_OPENED_FROM_THE_SPILL),
        )
    }

    pub fn charge_within_the_budget(&self, units: u64) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(units.saturating_mul(PARTS_OF_A_UNIT))
    }

    pub fn charge_decoding(&self, decoding: DecodingWork) {
        self.charge_parts(decoding.parts());
    }

    pub fn charge_decoding_within_the_budget(
        &self,
        decoding: DecodingWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(decoding.parts())
    }

    pub fn charge_setup(&self, setup: SetupWork) {
        self.charge_parts(setup.parts());
    }

    pub fn charge_setup_within_the_budget(&self, setup: SetupWork) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(setup.parts())
    }

    #[inline]
    pub fn charge_resource_within_the_budget(
        &self,
        walked: ResourceWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(walked.parts())
    }

    #[inline]
    pub fn charge_seven_zip_header_within_the_budget(
        &self,
        walked: SevenZipHeaderWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(walked.parts())
    }

    pub(crate) fn charge_probing_within_the_budget(
        &self,
        probed: &ProbedWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(probed.parts())
    }

    pub(crate) fn charge_candidates(&self, candidates: CandidateWork) {
        self.charge_parts(candidates.parts());
    }

    pub(crate) fn charge_candidates_within_the_budget(
        &self,
        candidates: CandidateWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(candidates.parts())
    }

    pub(crate) fn charge_entry_within_the_budget(
        &self,
        tested: EntryWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(tested.parts())
    }

    pub(crate) fn charge_expression_within_the_budget(
        &self,
        done: ExpressionWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(done.parts())
    }

    #[inline]
    fn charge_parts_within_the_budget(&self, parts: u64) -> Result<(), InputError> {
        if !self.tally.charging.get() {
            if self.tally.redirected.get() {
                return self.charged_to_the_meter_instead_within_its_budget(parts);
            }
            return Ok(());
        }
        let spent = self.tally.spent_parts.get().saturating_add(parts);
        if spent > self.tally.checked_past.get() {
            return self.charged_at_a_check(spent);
        }
        self.tally.spent_parts.set(spent);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn charged_at_a_check(&self, spent: u64) -> Result<(), InputError> {
        if self.stop_seen_now().is_some() {
            return Err(InputError::WorkSpent);
        }
        self.stop_checked_at(spent);
        let charged = if self.spent_past_the_allowance(spent) && self.tally.stopping.get() {
            self.drawn_from_the_reservation_or_refused(spent)
        } else {
            self.tally.spent_parts.set(spent);
            Ok(())
        };
        self.check_past();
        charged
    }

    fn drawn_from_the_reservation_or_refused(&self, spent: u64) -> Result<(), InputError> {
        if self.drawn_from_the_reservation(spent) {
            return Ok(());
        }
        self.tally
            .spent_parts
            .set(self.tally.spent_parts.get() | WORK_REFUSED);
        Err(InputError::WorkSpent)
    }

    #[inline]
    fn spent_past_the_allowance(&self, spent: u64) -> bool {
        self.allowed_parts_now()
            .is_some_and(|allowed| spent > allowed)
    }

    fn charge_parts(&self, parts: u64) {
        if self.tally.charging.get() {
            if self.tally.set_aside_parts.get() > 0 {
                self.charge_leaving_what_is_set_aside(parts);
                return;
            }
            self.tally
                .spent_parts
                .set(self.tally.spent_parts.get().saturating_add(parts));
        } else if self.tally.redirected.get() {
            self.charged_to_the_meter_instead(parts);
        }
    }

    #[cold]
    #[inline(never)]
    fn charge_leaving_what_is_set_aside(&self, parts: u64) {
        let before = self.tally.spent_parts.get();
        let spent = before.saturating_add(parts);
        let allowed = self.allowed_parts_now().unwrap_or(u64::MAX);
        let into_what_is_set_aside = self.tally.stopping.get() && spent > allowed;
        self.tally.spent_parts.set(if into_what_is_set_aside {
            self.spent_in_parts().max(allowed) | WORK_REFUSED
        } else {
            spent
        });
    }

    #[cold]
    #[inline(never)]
    fn charged_to_the_meter_instead(&self, parts: u64) {
        if let Some(instead) = self.meter_charged_instead() {
            instead.charge_parts(parts);
        }
    }

    #[cold]
    #[inline(never)]
    fn charged_to_the_meter_instead_within_its_budget(&self, parts: u64) -> Result<(), InputError> {
        self.meter_charged_instead().map_or(Ok(()), |instead| {
            instead.charge_parts_within_the_budget(parts)
        })
    }

    #[inline]
    fn charged_instead(&self) -> Option<WorkMeter> {
        if !self.tally.redirected.get() {
            return None;
        }
        self.meter_charged_instead()
    }

    #[cold]
    #[inline(never)]
    fn meter_charged_instead(&self) -> Option<WorkMeter> {
        self.tally.charged_instead.borrow().clone()
    }

    #[inline]
    fn is_charging_instead(&self) -> bool {
        self.tally.redirected.get()
    }

    fn charges_reach(&self, tally: &Rc<Tally>) -> bool {
        let mut charged = Some(self.clone());
        while let Some(meter) = charged {
            if Rc::ptr_eq(&meter.tally, tally) {
                return true;
            }
            charged = if meter.tally.charging.get() {
                None
            } else {
                meter.charged_instead()
            };
        }
        false
    }

    pub fn charging_instead_while<T>(&self, instead: &Self, work: impl FnOnce() -> T) -> T {
        if instead.charges_reach(&self.tally) {
            return work();
        }
        let _restored = ChargingRestored::after(&self.tally, Some(instead.clone()));
        work()
    }

    pub fn charging_itself_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let _restored = ChargingRestored::after_charging_itself(&self.tally);
        self.check_past();
        work()
    }

    pub fn unstopped_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let was_stopping = self.tally.stopping.replace(false);
        self.check_past();
        let done = work();
        self.tally.stopping.set(was_stopping);
        self.check_past();
        done
    }

    pub fn reading_paid_bytes_while<T>(&self, bytes: u64, work: impl FnOnce() -> T) -> T {
        if !self.tally.charging.get()
            && let Some(instead) = self.charged_instead()
        {
            return instead.reading_paid_bytes_while(bytes, work);
        }
        let spent = self.tally.spent_parts.get();
        if self.tally.charging.get() && spent & WORK_REFUSED == 0 {
            let paid = ByteWork::Read.parts_for_one_charge_of(bytes);
            self.tally.spent_parts.set(spent.saturating_sub(paid));
        }
        work()
    }

    #[must_use]
    pub fn charging(&self) -> bool {
        self.tally.charging.get()
    }

    pub fn uncharged_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let _restored = ChargingRestored::after(&self.tally, None);
        work()
    }

    #[must_use]
    pub fn spent(&self) -> u64 {
        self.spent_in_parts() / PARTS_OF_A_UNIT
    }

    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.allowed_parts_now()
            .map(|allowed| (allowed / PARTS_OF_A_UNIT).saturating_sub(self.spent()))
    }

    #[must_use]
    #[inline]
    pub fn ran_out(&self) -> bool {
        (self.tally.redirected.get()
            || self.tally.spent_parts.get() >= self.tally.checked_past.get())
            && self.ran_out_at_a_check()
    }

    #[cold]
    #[inline(never)]
    fn ran_out_at_a_check(&self) -> bool {
        if !self.tally.charging.get()
            && let Some(instead) = self.charged_instead()
        {
            return instead.ran_out();
        }
        if self.stop_seen_now().is_some() {
            return true;
        }
        let spent = self.tally.spent_parts.get();
        self.stop_checked_at(spent);
        self.check_past();
        self.past_the_allowance_while_stopping()
    }

    fn past_the_allowance_while_stopping(&self) -> bool {
        self.tally.charging.get()
            && self.tally.stopping.get()
            && self.spent_past_the_allowance(self.tally.spent_parts.get())
    }

    fn refused_before_any_stop(&self) -> bool {
        self.tally.spent_parts.get() & WORK_REFUSED != 0 || self.past_the_allowance_while_stopping()
    }
}

struct ChargingRestored<'t> {
    tally: &'t Tally,
    was_charging: bool,
    was_instead: Option<(Option<WorkMeter>, u64)>,
}

impl<'t> ChargingRestored<'t> {
    fn after(tally: &'t Tally, instead: Option<WorkMeter>) -> Self {
        let was_charging = tally.charging.replace(false);
        let was_instead = if instead.is_none() && !tally.redirected.get() {
            None
        } else {
            let was_checked_past = tally.checked_past.get();
            if instead.is_some() {
                tally.checked_past.set(0);
            }
            tally.redirected.set(instead.is_some());
            Some((tally.charged_instead.replace(instead), was_checked_past))
        };
        Self {
            tally,
            was_charging,
            was_instead,
        }
    }

    fn after_charging_itself(tally: &'t Tally) -> Self {
        let was_charging = tally.charging.replace(true);
        let was_checked_past = tally.checked_past.get();
        tally.redirected.set(false);
        Self {
            tally,
            was_charging,
            was_instead: Some((tally.charged_instead.replace(None), was_checked_past)),
        }
    }
}

impl Drop for ChargingRestored<'_> {
    fn drop(&mut self) {
        if let Some((was_instead, was_checked_past)) = self.was_instead.take() {
            self.tally.redirected.set(was_instead.is_some());
            *self.tally.charged_instead.borrow_mut() = was_instead;
            self.tally.checked_past.set(was_checked_past);
        }
        self.tally.charging.set(self.was_charging);
    }
}

#[cfg(test)]
mod tests {
    use super::{ByteWork, PARTS_OF_A_UNIT, WORK_BETWEEN_STOP_CHECKS, WorkMeter};
    use debar_platform::input::InputError;

    use crate::scan_stop::{ScanStop, StopReason};

    fn charged_until_refused(work: &WorkMeter, most_bytes: u64) -> u64 {
        let mut charged = 0;
        while charged < most_bytes
            && work
                .charge_bytes_within_the_budget(ByteWork::Read, 1024)
                .is_ok()
        {
            charged = charged.saturating_add(1024);
        }
        charged
    }

    #[test]
    fn a_requested_stop_refuses_work_within_the_work_between_stop_checks() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(None, Some(stop.clone()));
        assert_eq!(charged_until_refused(&work, 10 << 20), 10 << 20);

        stop.request(StopReason::ShuttingDown);
        let charged_after_the_request = charged_until_refused(&work, u64::MAX);

        assert!(charged_after_the_request <= (WORK_BETWEEN_STOP_CHECKS + 1) * 1024);
        assert_eq!(work.stopped_for(), Some(StopReason::ShuttingDown));
        assert!(work.ran_out());
        assert_eq!(work.reserve(10), 0);
        assert!(matches!(
            work.charge_bytes_within_the_budget(ByteWork::Read, 1),
            Err(InputError::WorkSpent)
        ));
    }

    #[test]
    fn a_stop_ends_work_that_the_budget_leaves_unstopped() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(1), Some(stop.clone()));
        stop.request(StopReason::ScanWallTime);

        let charged = work.unstopped_while(|| charged_until_refused(&work, u64::MAX));

        assert!(charged <= (WORK_BETWEEN_STOP_CHECKS + 1) * 1024);
        assert_eq!(work.stopped_for(), Some(StopReason::ScanWallTime));
    }

    #[test]
    fn a_stop_seen_elsewhere_after_the_budget_is_spent_leaves_the_budget_as_what_ended_the_work() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(1), Some(stop.clone()));
        assert!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 2 * 256)
                .is_err()
        );
        stop.request(StopReason::ShuttingDown);
        let elsewhere = WorkMeter::stopped_by(None, Some(stop));

        work.stopped_as(&elsewhere);

        assert_eq!(work.stopped_for(), None);
        assert!(work.ran_out());
    }

    #[test]
    fn a_stop_seen_elsewhere_before_the_budget_is_spent_ends_the_work_as_a_stop() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(100), Some(stop.clone()));
        stop.request(StopReason::ShuttingDown);
        let elsewhere = WorkMeter::stopped_by(None, Some(stop));

        work.stopped_as(&elsewhere);

        assert_eq!(work.stopped_for(), Some(StopReason::ShuttingDown));
        assert!(work.ran_out());
    }

    #[test]
    fn a_stop_asked_for_before_the_work_starts_refuses_it_at_once() {
        let stop = ScanStop::new();
        stop.request(StopReason::ShuttingDown);
        let work = WorkMeter::stopped_by(None, Some(stop));

        assert!(work.ran_out());
        assert_eq!(work.reserve(1), 0);
        assert_eq!(work.spent(), 0);
    }

    #[test]
    fn a_stop_never_asked_for_charges_and_refuses_exactly_as_no_stop() {
        for allowed in [None, Some(0), Some(1), Some(5_000), Some(9_000)] {
            let plain = WorkMeter::stopped_by(allowed, None);
            let stoppable = WorkMeter::stopped_by(allowed, Some(ScanStop::new()));
            for step in 0..20_000_u64 {
                let bytes = (step * 7919) % 3000;
                let (plain_charged, stoppable_charged) = if step % 5 == 0 {
                    (
                        plain.reserve(step % 17) > 0 && plain.reserved().burn(PARTS_OF_A_UNIT),
                        stoppable.reserve(step % 17) > 0
                            && stoppable.reserved().burn(PARTS_OF_A_UNIT),
                    )
                } else if step % 7 == 0 {
                    plain.release_reservation();
                    stoppable.release_reservation();
                    (true, true)
                } else if step % 11 == 0 {
                    (
                        plain.unstopped_while(|| {
                            plain
                                .charge_bytes_within_the_budget(ByteWork::Digested, bytes)
                                .is_ok()
                        }),
                        stoppable.unstopped_while(|| {
                            stoppable
                                .charge_bytes_within_the_budget(ByteWork::Digested, bytes)
                                .is_ok()
                        }),
                    )
                } else {
                    (
                        plain
                            .charge_bytes_within_the_budget(ByteWork::Decoded, bytes)
                            .is_ok(),
                        stoppable
                            .charge_bytes_within_the_budget(ByteWork::Decoded, bytes)
                            .is_ok(),
                    )
                };
                assert_eq!(plain_charged, stoppable_charged, "{allowed:?} at {step}");
                assert_eq!(plain.spent(), stoppable.spent(), "{allowed:?} at {step}");
                assert_eq!(
                    plain.ran_out(),
                    stoppable.ran_out(),
                    "{allowed:?} at {step}"
                );
            }
            assert_eq!(stoppable.stopped_for(), None);
        }
    }

    #[test]
    fn work_charged_instead_goes_to_the_other_meter_and_stops_on_its_allowance() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1);
        let refused = captured.charging_instead_while(&reader, || {
            assert!(
                captured
                    .charge_bytes_within_the_budget(ByteWork::Decoded, 256)
                    .is_ok()
            );
            captured.charge_bytes_within_the_budget(ByteWork::Decoded, 512)
        });
        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert_eq!(captured.spent(), 0);
        assert!(reader.ran_out());
        assert!(!captured.ran_out());
        captured.charge(1);
        assert_eq!(captured.spent(), 1);
        assert_eq!(reader.spent(), 1);
    }

    #[test]
    fn a_meter_charging_another_charges_itself_while_asked_to() {
        let captured = WorkMeter::allowing(3);
        let reader = WorkMeter::allowing(1);
        captured.charging_instead_while(&reader, || {
            captured.charge(1);
            assert!(captured.charge_within_the_budget(1).is_err());
            captured.charging_itself_while(|| {
                assert!(captured.charge_within_the_budget(2).is_ok());
                assert!(!captured.ran_out());
                captured.charging_instead_while(&reader, || assert!(captured.ran_out()));
                assert!(!captured.ran_out());
                captured.charge(2);
                assert!(captured.ran_out());
            });
            assert!(captured.charge_within_the_budget(1).is_err());
        });
        assert_eq!(captured.spent(), 4);
        assert!(captured.ran_out());
    }

    #[test]
    fn a_meter_charging_another_sees_that_meter_run_out_even_while_unstopped() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1);
        captured.charging_instead_while(&reader, || {
            let refused = captured.charge_bytes_within_the_budget(ByteWork::Decoded, 1_024);
            assert!(matches!(refused, Err(InputError::WorkSpent)));
            assert!(captured.ran_out());
            captured.unstopped_while(|| assert!(captured.ran_out()));
            assert!(captured.ran_out());
        });
    }

    #[test]
    fn no_fuel_is_reserved_or_released_while_charging_another_meter() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1_000);
        assert_eq!(captured.reserve(10), 10);
        captured.charging_instead_while(&reader, || {
            assert_eq!(captured.reserve(10), 0);
            captured.release_reservation();
        });
        assert_eq!(captured.spent(), 10);
        assert_eq!(reader.spent(), 0);
        captured.release_reservation();
        assert_eq!(captured.spent(), 0);
    }

    #[test]
    fn paid_bytes_are_credited_to_the_meter_charged_instead() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1_000);
        captured.charge(5);
        reader.charge(5);
        captured.charging_instead_while(&reader, || {
            captured.charge_bytes(ByteWork::Read, 2048);
            assert!(reader.spent() > 5);
            captured.reading_paid_bytes_while(2048, || {});
        });
        assert_eq!(captured.spent(), 5);
        assert_eq!(reader.spent(), 5);
    }

    #[test]
    fn a_redirection_ends_even_when_its_work_unwinds() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1_000);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            captured.charging_instead_while(&reader, || panic!("work ended early"));
        }));
        assert!(unwound.is_err());
        captured.charge(1);
        assert_eq!(captured.spent(), 1);
        assert_eq!(reader.spent(), 0);
    }

    #[test]
    fn work_done_while_uncharged_is_not_charged_and_never_runs_out() {
        let work = WorkMeter::allowing(10);
        work.charge(11);
        let shared = work.clone();

        let ran_out_while_uncharged = work.uncharged_while(|| {
            shared.charge(100);
            shared.ran_out()
        });

        assert!(!ran_out_while_uncharged);
        assert_eq!(work.spent(), 11);
        assert!(work.ran_out());
    }

    #[test]
    fn bytes_are_charged_in_fractions_of_a_unit_that_add_up() {
        let work = WorkMeter::allowing(40);
        work.charge_bytes(ByteWork::Read, 8 * 1024);
        work.charge_bytes(ByteWork::Decoded, 8 * 256);
        work.charge_bytes(ByteWork::Digested, 8 * 256 - 1);
        work.charge_bytes(ByteWork::ConvertedAgain, 4 * 2);

        assert_eq!(work.spent(), 27);
        assert!(!work.ran_out());
    }

    #[test]
    fn a_read_of_few_bytes_is_charged_more_than_four_units_and_other_work_by_the_byte() {
        let work = WorkMeter::allowing(1_000);
        for _ in 0..100 {
            assert!(
                work.charge_bytes_within_the_budget(ByteWork::Read, 1)
                    .is_ok()
            );
        }
        work.charge_bytes(ByteWork::Read, 0);
        for _ in 0..1024 {
            work.charge_bytes(ByteWork::Decoded, 1);
        }

        assert_eq!(work.spent(), 433);
    }

    #[test]
    fn work_done_while_unstopped_is_charged_but_never_refused() {
        let work = WorkMeter::allowing(1);
        let shared = work.clone();
        let refused = work.charge_bytes_within_the_budget(ByteWork::Digested, 512);

        let while_unstopped = work
            .unstopped_while(|| shared.charge_bytes_within_the_budget(ByteWork::Digested, 1024));

        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert!(while_unstopped.is_ok());
        assert_eq!(work.spent(), 4);
        assert!(work.ran_out());
    }

    #[test]
    fn work_past_the_budget_stops_with_the_work_spent() {
        let work = WorkMeter::allowing(5);

        assert!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 5 * 256)
                .is_ok()
        );
        assert!(matches!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 1),
            Err(InputError::WorkSpent)
        ));
    }

    #[test]
    fn work_refused_past_the_budget_is_not_charged_and_refuses_all_work_after_it() {
        let work = WorkMeter::allowing(2);

        let refused = work.charge_bytes_within_the_budget(ByteWork::Digested, 768);
        let after_it = work.charge_bytes_within_the_budget(ByteWork::Read, 1);

        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert!(matches!(after_it, Err(InputError::WorkSpent)));
        assert_eq!(work.spent(), 0);
        assert!(work.ran_out());
    }

    #[test]
    fn work_set_aside_is_left_once_all_beside_it_is_spent() {
        let charges: [fn(&WorkMeter, u64); 4] = [
            |work, units| work.charge(units),
            |work, units| drop(work.charge_within_the_budget(units)),
            |work, units| drop((0..units).try_for_each(|_| work.charge_within_the_budget(1))),
            |work, _| work.refuse_further_work(),
        ];
        for charge in charges {
            let work = WorkMeter::allowing(1_000);
            let set_aside = work.set_aside(300).unwrap();
            assert_eq!(work.left(), Some(700));
            assert!(!set_aside.is_all_that_is_left());

            charge(&work, 10_000);

            assert!(work.ran_out());
            assert!(set_aside.is_all_that_is_left());
            drop(set_aside);
            assert!(!work.ran_out());
            assert!(work.left().is_some_and(|left| left >= 300));
            assert!(work.charge_within_the_budget(300).is_ok());
            assert!(work.charge_within_the_budget(1_000).is_err());
            assert!(work.ran_out());
        }
    }

    #[test]
    fn work_set_aside_inside_another_leaves_the_others() {
        let work = WorkMeter::allowing(1_000);
        let outer = work.set_aside(400).unwrap();
        let inner = work.set_aside(5_000).unwrap();
        assert_eq!(work.left(), Some(0));
        work.charge(50);
        assert!(inner.is_all_that_is_left());
        drop(inner);
        assert_eq!(work.left(), Some(600));
        assert!(!work.ran_out());

        work.charge(601);

        assert!(work.ran_out());
        assert!(work.set_aside(1).is_none());
        assert!(outer.is_all_that_is_left());
        drop(outer);
        assert_eq!(work.left(), Some(400));
    }

    #[test]
    fn work_set_aside_is_not_taken_up_once_the_scan_was_asked_to_stop() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(1_000), Some(stop.clone()));
        let set_aside = work.set_aside(400).unwrap();
        stop.request(StopReason::ShuttingDown);
        assert!(work.charge_within_the_budget(601).is_err());

        assert!(!set_aside.is_all_that_is_left());
        drop(set_aside);

        assert!(work.ran_out());
    }

    #[test]
    fn work_without_an_allowance_needs_none_set_aside() {
        assert!(WorkMeter::unlimited().set_aside(1).is_none());
    }
}
