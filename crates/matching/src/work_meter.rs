use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_platform::input::InputError;

const PARTS_OF_A_UNIT: u64 = 1024;
const BYTES_READ_FOR_A_UNIT: u64 = 1024;
const BYTES_DECODED_FOR_A_UNIT: u64 = 256;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 256;
const PARTS_FOR_A_BYTE_READ: u64 = PARTS_OF_A_UNIT / BYTES_READ_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DECODED: u64 = PARTS_OF_A_UNIT / BYTES_DECODED_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DIGESTED: u64 = PARTS_OF_A_UNIT / BYTES_DIGESTED_FOR_A_UNIT;
const LEAST_PARTS_FOR_A_READ: u64 = PARTS_OF_A_UNIT * 17 / 4;
const INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS: u64 = 35;
const INSTRUCTIONS_FOR_AN_INFLATED_BLOCK: u64 = 20_000;
const INSTRUCTIONS_FOR_A_DEFLATE_BLOCK: u64 = 610;
const INSTRUCTIONS_FOR_A_SORTED_CODE_LENGTH: u64 = 27;
const INSTRUCTIONS_FOR_A_CANONICAL_CODE_LENGTH: u64 = 60;
const INSTRUCTIONS_FOR_A_BZIP2_BLOCK: u64 = 5_000;
const INSTRUCTIONS_FOR_A_COMPRESSED_MEMBER: u64 = 4_000;
const INSTRUCTIONS_FOR_AN_XZ_BLOCK: u64 = 6_200;
const INSTRUCTIONS_FOR_AN_LZMA2_CHUNK: u64 = 6_000;
const INSTRUCTIONS_FOR_AN_LZMA2_DECODER: u64 = 770;
const INSTRUCTIONS_FOR_AN_LZMA_MODEL: u64 = 3_900;
const INSTRUCTIONS_FOR_AN_LZMA_LITERAL_CODER: u64 = 134;
const WORK_REFUSED: u64 = 1 << 63;
const PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ: u64 = PARTS_OF_A_UNIT - PARTS_FOR_A_BYTE_READ;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteWork {
    Read,
    MatchedBeyondItsRead,
    Decoded,
    Digested,
}

impl ByteWork {
    fn parts_for_one_charge_of(self, bytes: u64) -> u64 {
        let parts = bytes.saturating_mul(self.parts_for_a_byte());
        match self {
            Self::Read => parts.max(LEAST_PARTS_FOR_A_READ),
            Self::MatchedBeyondItsRead | Self::Decoded | Self::Digested => parts,
        }
    }

    const fn parts_for_a_byte(self) -> u64 {
        match self {
            Self::Read => PARTS_FOR_A_BYTE_READ,
            Self::MatchedBeyondItsRead => PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ,
            Self::Decoded => PARTS_FOR_A_BYTE_DECODED,
            Self::Digested => PARTS_FOR_A_BYTE_DIGESTED,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupWork {
    InflatedBlock,
    DeflateBlock,
    SortedCodeTable { lengths: usize },
    CanonicalCodeTable { lengths: usize },
    Bzip2Block,
    CompressedMember,
    XzBlock,
    Lzma2Chunk,
    Lzma2Decoder,
    LzmaModel { literal_coders: u64 },
}

impl SetupWork {
    fn parts(self) -> u64 {
        match self {
            Self::InflatedBlock => parts_for_instructions(INSTRUCTIONS_FOR_AN_INFLATED_BLOCK),
            Self::DeflateBlock => parts_for_instructions(INSTRUCTIONS_FOR_A_DEFLATE_BLOCK),
            Self::SortedCodeTable { lengths } => parts_for_instructions(
                as_count(lengths).saturating_mul(INSTRUCTIONS_FOR_A_SORTED_CODE_LENGTH),
            ),
            Self::CanonicalCodeTable { lengths } => parts_for_instructions(
                as_count(lengths).saturating_mul(INSTRUCTIONS_FOR_A_CANONICAL_CODE_LENGTH),
            ),
            Self::Bzip2Block => parts_for_instructions(INSTRUCTIONS_FOR_A_BZIP2_BLOCK),
            Self::CompressedMember => parts_for_instructions(INSTRUCTIONS_FOR_A_COMPRESSED_MEMBER),
            Self::XzBlock => parts_for_instructions(INSTRUCTIONS_FOR_AN_XZ_BLOCK),
            Self::Lzma2Chunk => parts_for_instructions(INSTRUCTIONS_FOR_AN_LZMA2_CHUNK),
            Self::Lzma2Decoder => parts_for_instructions(INSTRUCTIONS_FOR_AN_LZMA2_DECODER),
            Self::LzmaModel { literal_coders } => parts_for_instructions(
                literal_coders
                    .saturating_mul(INSTRUCTIONS_FOR_AN_LZMA_LITERAL_CODER)
                    .saturating_add(INSTRUCTIONS_FOR_AN_LZMA_MODEL),
            ),
        }
    }
}

const fn parts_for_instructions(instructions: u64) -> u64 {
    instructions
        .saturating_mul(PARTS_OF_A_UNIT)
        .div_ceil(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS)
}

fn as_count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

#[derive(Debug, PartialEq, Eq)]
struct Tally {
    spent_parts: Cell<u64>,
    reserved_parts: Cell<u64>,
    charging: Cell<bool>,
    stopping: Cell<bool>,
    charged_instead: RefCell<Option<WorkMeter>>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReservedWork<'w>(&'w Cell<u64>);

impl ReservedWork<'_> {
    #[inline]
    #[must_use]
    pub(crate) fn burn_a_unit(self) -> bool {
        let reserved = self.0.get();
        if reserved < PARTS_OF_A_UNIT {
            return false;
        }
        self.0.set(reserved.saturating_sub(PARTS_OF_A_UNIT));
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkMeter {
    tally: Rc<Tally>,
    allowed: Option<u64>,
    allowed_parts: Option<u64>,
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
        Self {
            tally: Rc::new(Tally {
                spent_parts: Cell::new(0),
                reserved_parts: Cell::new(0),
                charging: Cell::new(true),
                stopping: Cell::new(true),
                charged_instead: RefCell::new(None),
            }),
            allowed,
            allowed_parts: allowed.map(|units| units.saturating_mul(PARTS_OF_A_UNIT)),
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
        let charging = self.tally.charging.get();
        if !charging && self.is_charging_instead() {
            return 0;
        }
        let spent = self.tally.spent_parts.get();
        let room = match self.allowed_parts {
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
        let Some(allowed) = self.allowed_parts else {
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

    pub fn charge_setup(&self, setup: SetupWork) {
        self.charge_parts(setup.parts());
    }

    pub fn charge_setup_within_the_budget(&self, setup: SetupWork) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(setup.parts())
    }

    #[inline]
    fn charge_parts_within_the_budget(&self, parts: u64) -> Result<(), InputError> {
        if !self.tally.charging.get() {
            return self.charged_instead().map_or(Ok(()), |instead| {
                instead.charge_parts_within_the_budget(parts)
            });
        }
        let spent = self.tally.spent_parts.get().saturating_add(parts);
        if self.spent_past_the_allowance(spent) && self.tally.stopping.get() {
            return self.drawn_from_the_reservation_or_refused(spent);
        }
        self.tally.spent_parts.set(spent);
        Ok(())
    }

    #[cold]
    #[inline(never)]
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
        self.allowed_parts.is_some_and(|allowed| spent > allowed)
    }

    fn charge_parts(&self, parts: u64) {
        if self.tally.charging.get() {
            self.tally
                .spent_parts
                .set(self.tally.spent_parts.get().saturating_add(parts));
        } else if let Some(instead) = self.charged_instead() {
            instead.charge_parts(parts);
        }
    }

    #[cold]
    #[inline(never)]
    fn charged_instead(&self) -> Option<WorkMeter> {
        self.tally.charged_instead.borrow().clone()
    }

    #[cold]
    #[inline(never)]
    fn is_charging_instead(&self) -> bool {
        self.tally.charged_instead.borrow().is_some()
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

    pub fn unstopped_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let was_stopping = self.tally.stopping.replace(false);
        let done = work();
        self.tally.stopping.set(was_stopping);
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

    pub fn uncharged_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let _restored = ChargingRestored::after(&self.tally, None);
        work()
    }

    #[must_use]
    pub fn spent(&self) -> u64 {
        (self.tally.spent_parts.get() & !WORK_REFUSED) / PARTS_OF_A_UNIT
    }

    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.allowed
            .map(|allowed| allowed.saturating_sub(self.spent()))
    }

    #[must_use]
    pub fn ran_out(&self) -> bool {
        if !self.tally.charging.get() {
            return self
                .charged_instead()
                .is_some_and(|instead| instead.ran_out());
        }
        self.tally.stopping.get() && self.spent_past_the_allowance(self.tally.spent_parts.get())
    }
}

struct ChargingRestored<'t> {
    tally: &'t Tally,
    was_charging: bool,
    was_instead: Option<WorkMeter>,
}

impl<'t> ChargingRestored<'t> {
    fn after(tally: &'t Tally, instead: Option<WorkMeter>) -> Self {
        Self {
            tally,
            was_charging: tally.charging.replace(false),
            was_instead: tally.charged_instead.replace(instead),
        }
    }
}

impl Drop for ChargingRestored<'_> {
    fn drop(&mut self) {
        *self.tally.charged_instead.borrow_mut() = self.was_instead.take();
        self.tally.charging.set(self.was_charging);
    }
}

#[cfg(test)]
mod tests {
    use super::{ByteWork, WorkMeter};
    use debar_platform::input::InputError;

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
        let work = WorkMeter::allowing(30);
        work.charge_bytes(ByteWork::Read, 8 * 1024);
        work.charge_bytes(ByteWork::Decoded, 8 * 256);
        work.charge_bytes(ByteWork::Digested, 8 * 256 - 1);

        assert_eq!(work.spent(), 23);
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
}
