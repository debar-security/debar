use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{PageStep, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::html::script_memory::widened;
use crate::html::script_scopes::DeclaredSoFar;

const INSTRUCTIONS_PAID_AT_ONCE: u64 = 128 * 1024;

#[derive(Clone)]
pub struct ViewWork {
    meter: WorkMeter,
    owed: Rc<Cell<u64>>,
    ran_out: Rc<Cell<bool>>,
    unpacking: Rc<Unpacking>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpackingBound {
    pub instructions: u64,
    pub to_match_a_byte_it_adds: u64,
}

impl UnpackingBound {
    pub const NONE: Self = Self {
        instructions: u64::MAX,
        to_match_a_byte_it_adds: 0,
    };
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MostToWrite {
    pub instructions_beside_the_bytes: u64,
    pub bytes: u64,
}

impl MostToWrite {
    pub fn and_what_is_declared(self, declared: DeclaredSoFar) -> Self {
        self.and(Self {
            instructions_beside_the_bytes: declared.instructions_to_place_it(),
            bytes: 0,
        })
    }

    pub const fn and(self, other: Self) -> Self {
        Self {
            instructions_beside_the_bytes: self
                .instructions_beside_the_bytes
                .saturating_add(other.instructions_beside_the_bytes),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }

    pub const fn for_every_one_of(self, count: u64) -> Self {
        Self {
            instructions_beside_the_bytes: self.instructions_beside_the_bytes.saturating_mul(count),
            bytes: self.bytes.saturating_mul(count),
        }
    }

    pub const fn beyond(self, before: Self) -> Self {
        Self {
            instructions_beside_the_bytes: self
                .instructions_beside_the_bytes
                .saturating_sub(before.instructions_beside_the_bytes),
            bytes: self.bytes.saturating_sub(before.bytes),
        }
    }

    pub fn instructions_with_matching(self, to_match_a_byte: u64) -> u64 {
        self.instructions_beside_the_bytes
            .saturating_add(to_write_and_match(self.bytes, to_match_a_byte))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpackingSoFar {
    left: u64,
    spent: u64,
    stopped: bool,
}

#[must_use]
pub struct ShareOfUnpackedText {
    still_with_the_text_it_replaces: u64,
    unpacking: Rc<Unpacking>,
}

struct Unpacking {
    left: Cell<u64>,
    spent: Cell<u64>,
    to_match_a_byte_it_adds: u64,
    under_way: Cell<bool>,
    stopped: Cell<bool>,
}

impl ViewWork {
    pub fn charged_to(meter: WorkMeter) -> Self {
        Self::unpacking_within(meter, UnpackingBound::NONE)
    }

    pub fn unpacking_within(meter: WorkMeter, bound: UnpackingBound) -> Self {
        Self {
            meter,
            owed: Rc::default(),
            ran_out: Rc::default(),
            unpacking: Rc::new(Unpacking {
                left: Cell::new(bound.instructions),
                spent: Cell::new(0),
                to_match_a_byte_it_adds: bound.to_match_a_byte_it_adds,
                under_way: Cell::new(false),
                stopped: Cell::new(bound.instructions == 0),
            }),
        }
    }

    pub fn unpacking_on(meter: WorkMeter, bound: UnpackingBound, so_far: UnpackingSoFar) -> Self {
        let work = Self::unpacking_within(meter, bound);
        work.unpacking.left.set(so_far.left);
        work.unpacking.spent.set(so_far.spent);
        work.unpacking.stopped.set(so_far.stopped);
        work
    }

    pub fn unpacking_so_far(&self) -> UnpackingSoFar {
        UnpackingSoFar {
            left: self.unpacking.left.get(),
            spent: self.unpacking.spent.get(),
            stopped: self.unpacking.stopped.get(),
        }
    }

    pub fn unpacking_was_stopped(&self) -> bool {
        self.unpacking.stopped.get()
    }

    pub fn spent_on_unpacking(&self) -> u64 {
        self.unpacking.spent.get()
    }

    #[cfg(test)]
    pub fn set_aside_of(&self, allowed: u64) -> i64 {
        let unspent = allowed.saturating_sub(self.unpacking.spent.get());
        i64::try_from(unspent)
            .unwrap()
            .saturating_sub(i64::try_from(self.unpacking.left.get()).unwrap())
    }

    pub fn while_unpacking(&self, unpack: impl FnOnce()) {
        self.unpacking.under_way.set(true);
        unpack();
        self.unpacking.under_way.set(false);
    }

    fn is_unpacking(&self) -> bool {
        self.unpacking.under_way.get()
    }

    pub fn share_moving_from(
        &self,
        replaced: impl Iterator<Item = MostToWrite>,
    ) -> ShareOfUnpackedText {
        let covered = replaced.fold(MostToWrite::default(), MostToWrite::and);
        ShareOfUnpackedText {
            still_with_the_text_it_replaces: covered
                .instructions_with_matching(self.unpacking.to_match_a_byte_it_adds),
            unpacking: Rc::clone(&self.unpacking),
        }
    }

    #[inline]
    pub fn take(&self, step: PageStep, count: usize) {
        let taken = step.instructions(count);
        if self.is_unpacking() {
            self.unpacking
                .spent
                .set(self.unpacking.spent.get().saturating_add(taken));
            self.unpacking.take(taken);
        }
        let owed = self.owed.get().saturating_add(taken);
        self.owed.set(owed);
        if owed >= INSTRUCTIONS_PAID_AT_ONCE {
            self.pay();
        }
    }

    #[inline]
    pub fn ran_out(&self) -> bool {
        self.ran_out.get() || (self.is_unpacking() && self.unpacking_was_stopped())
    }

    pub fn paid(&self) -> Result<(), InputError> {
        self.pay();
        if self.ran_out.get() {
            return Err(InputError::WorkSpent);
        }
        Ok(())
    }

    fn pay(&self) {
        let paid = self
            .meter
            .charge_setup_within_the_budget(SetupWork::PageSteps {
                instructions: self.owed.replace(0),
            });
        if paid.is_err() {
            self.ran_out.set(true);
        }
    }
}

pub fn to_write_and_match(bytes: u64, to_match_a_byte: u64) -> u64 {
    bytes.saturating_mul(to_match_a_byte).saturating_add(
        PageStep::ViewByteWritten.instructions(usize::try_from(bytes).unwrap_or(usize::MAX)),
    )
}

impl ShareOfUnpackedText {
    pub fn cover_a_token(&mut self, token: MostToWrite) {
        self.cover(self.of(token));
    }

    pub fn cover_what_is_declared(&mut self, declared: DeclaredSoFar) {
        self.cover_beside_its_tokens(MostToWrite::default().and_what_is_declared(declared));
    }

    pub fn cover_beside_its_tokens(&mut self, to_write: MostToWrite) {
        self.cover(self.of(to_write));
    }

    pub fn uncover_a_token(&mut self, token: MostToWrite) {
        self.still_with_the_text_it_replaces = self
            .still_with_the_text_it_replaces
            .saturating_add(self.of(token));
    }

    pub fn cover_more_text(&mut self, bytes: usize) {
        self.cover(to_write_and_match(
            widened(bytes),
            self.unpacking.to_match_a_byte_it_adds,
        ));
    }

    pub fn give_back_what_the_replaced_text_still_has(self) {
        self.unpacking
            .give_back(self.still_with_the_text_it_replaces);
    }

    fn of(&self, to_write: MostToWrite) -> u64 {
        to_write.instructions_with_matching(self.unpacking.to_match_a_byte_it_adds)
    }

    fn cover(&mut self, instructions: u64) {
        let moved = instructions.min(self.still_with_the_text_it_replaces);
        self.still_with_the_text_it_replaces =
            self.still_with_the_text_it_replaces.saturating_sub(moved);
        self.unpacking.take(instructions.saturating_sub(moved));
    }
}

impl Unpacking {
    fn give_back(&self, instructions: u64) {
        self.left.set(self.left.get().saturating_add(instructions));
    }

    fn take(&self, instructions: u64) {
        let left = self.left.get();
        self.left.set(left.saturating_sub(instructions));
        if instructions >= left {
            self.stopped.set(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_past_what_is_allowed_run_out_before_they_are_asked_to_pay() {
        const PAGE_BYTES: usize = 1024 * 1024;
        let work = ViewWork::charged_to(WorkMeter::allowing(100));
        work.take(PageStep::PageByteRead, 1);
        assert!(!work.ran_out());
        assert!(work.paid().is_ok());

        work.take(PageStep::PageByteRead, PAGE_BYTES);

        assert!(work.ran_out());
        assert!(matches!(work.paid(), Err(InputError::WorkSpent)));
    }
}
