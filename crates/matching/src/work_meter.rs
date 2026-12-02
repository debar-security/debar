use std::cell::Cell;
use std::rc::Rc;

use debar_platform::input::InputError;

const PARTS_OF_A_UNIT: u64 = 1024;
const BYTES_READ_FOR_A_UNIT: u64 = 1024;
const BYTES_DECODED_FOR_A_UNIT: u64 = 256;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 256;
const PARTS_FOR_A_BYTE_READ: u64 = PARTS_OF_A_UNIT / BYTES_READ_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DECODED: u64 = PARTS_OF_A_UNIT / BYTES_DECODED_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DIGESTED: u64 = PARTS_OF_A_UNIT / BYTES_DIGESTED_FOR_A_UNIT;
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
    const fn parts_for_a_byte(self) -> u64 {
        match self {
            Self::Read => PARTS_FOR_A_BYTE_READ,
            Self::MatchedBeyondItsRead => PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ,
            Self::Decoded => PARTS_FOR_A_BYTE_DECODED,
            Self::Digested => PARTS_FOR_A_BYTE_DIGESTED,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkMeter {
    spent_parts: Rc<Cell<u64>>,
    allowed: Option<u64>,
    allowed_parts: Option<u64>,
    room_past_the_allowance: Rc<Cell<u64>>,
    charging: Rc<Cell<bool>>,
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
            spent_parts: Rc::new(Cell::new(0)),
            allowed,
            allowed_parts: allowed.map(|units| units.saturating_mul(PARTS_OF_A_UNIT)),
            room_past_the_allowance: Rc::new(Cell::new(0)),
            charging: Rc::new(Cell::new(true)),
        }
    }

    pub fn charge(&self, units: u64) {
        self.charge_parts(units.saturating_mul(PARTS_OF_A_UNIT));
    }

    pub fn charge_bytes(&self, work: ByteWork, bytes: u64) {
        self.charge_parts(bytes.saturating_mul(work.parts_for_a_byte()));
    }

    #[inline]
    pub fn charge_bytes_within_the_budget(
        &self,
        work: ByteWork,
        bytes: u64,
    ) -> Result<(), InputError> {
        if !self.charging.get() {
            return Ok(());
        }
        let spent = self
            .spent_parts
            .get()
            .saturating_add(bytes.saturating_mul(work.parts_for_a_byte()));
        if self.spent_past_the_allowance(spent) {
            self.spent_parts.set(self.spent_parts.get() | WORK_REFUSED);
            return Err(InputError::WorkSpent);
        }
        self.spent_parts.set(spent);
        Ok(())
    }

    #[inline]
    fn spent_past_the_allowance(&self, spent: u64) -> bool {
        self.allowed_parts.is_some_and(|allowed| {
            spent > allowed.saturating_add(self.room_past_the_allowance.get())
        })
    }

    fn charge_parts(&self, parts: u64) {
        if self.charging.get() {
            self.spent_parts
                .set(self.spent_parts.get().saturating_add(parts));
        }
    }

    pub fn with_room_for<T>(&self, room: &[(ByteWork, u64)], work: impl FnOnce() -> T) -> T {
        let parts = room.iter().fold(0u64, |parts, (kind, bytes)| {
            parts.saturating_add(bytes.saturating_mul(kind.parts_for_a_byte()))
        });
        let room_before = self.room_past_the_allowance.get();
        let refused_before = self.spent_parts.get() & WORK_REFUSED;
        self.spent_parts.set(self.spent_parts.get() & !WORK_REFUSED);
        let spent_past_the_room = self.allowed_parts.map_or(0, |allowed| {
            self.spent_parts
                .get()
                .saturating_sub(allowed.saturating_add(room_before))
        });
        self.room_past_the_allowance.set(
            room_before
                .saturating_add(spent_past_the_room)
                .saturating_add(parts),
        );
        let done = work();
        self.room_past_the_allowance.set(room_before);
        self.spent_parts
            .set(self.spent_parts.get() | refused_before);
        done
    }

    pub fn uncharged_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let was_charging = self.charging.replace(false);
        let done = work();
        self.charging.set(was_charging);
        done
    }

    #[must_use]
    pub fn spent(&self) -> u64 {
        (self.spent_parts.get() & !WORK_REFUSED) / PARTS_OF_A_UNIT
    }

    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.allowed
            .map(|allowed| allowed.saturating_sub(self.spent()))
    }

    #[must_use]
    pub fn ran_out(&self) -> bool {
        self.charging.get() && self.spent_past_the_allowance(self.spent_parts.get())
    }
}

#[cfg(test)]
mod tests {
    use super::{ByteWork, WorkMeter};
    use debar_platform::input::InputError;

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
        let work = WorkMeter::allowing(3);
        for _ in 0..1024 {
            work.charge_bytes(ByteWork::Read, 1);
        }
        work.charge_bytes(ByteWork::Decoded, 256);
        work.charge_bytes(ByteWork::Digested, 255);

        assert_eq!(work.spent(), 2);
        assert!(!work.ran_out());
    }

    #[test]
    fn work_given_room_past_the_allowance_runs_out_only_past_that_room() {
        let work = WorkMeter::allowing(1);
        let shared = work.clone();

        let (within_the_room, past_the_room) =
            work.with_room_for(&[(ByteWork::Digested, 512)], || {
                shared.charge_bytes(ByteWork::Digested, 768);
                let within = shared.ran_out();
                shared.charge_bytes(ByteWork::Digested, 1);
                (within, shared.ran_out())
            });

        assert!(!within_the_room);
        assert!(past_the_room);
        assert!(work.ran_out());
    }

    #[test]
    fn room_given_after_the_budget_was_spent_is_room_beyond_what_was_spent() {
        let work = WorkMeter::allowing(1);
        let shared = work.clone();
        let refused = work.charge_bytes_within_the_budget(ByteWork::Digested, 512);
        work.charge(5);

        let within_the_room = work.with_room_for(&[(ByteWork::Digested, 256)], || {
            shared.charge_bytes_within_the_budget(ByteWork::Digested, 256)
        });

        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert!(within_the_room.is_ok());
        assert_eq!(work.spent(), 6);
        assert!(work.ran_out());
    }

    #[test]
    fn work_past_the_budget_stops_with_the_work_spent() {
        let work = WorkMeter::allowing(1);

        assert!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 256)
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
