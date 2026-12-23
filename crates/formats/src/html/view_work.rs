use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{PageStep, SetupWork, WorkMeter};
use debar_platform::input::InputError;

const INSTRUCTIONS_PAID_AT_ONCE: u64 = 128 * 1024;
const VISITS_TO_WRITE_A_TOKEN: usize = 2;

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

    pub fn unpacking_was_stopped(&self) -> bool {
        self.unpacking.stopped.get()
    }

    pub fn spent_on_unpacking(&self) -> u64 {
        self.unpacking.spent.get()
    }

    pub fn while_unpacking(&self, unpack: impl FnOnce()) {
        self.unpacking.under_way.set(true);
        unpack();
        self.unpacking.under_way.set(false);
    }

    fn is_unpacking(&self) -> bool {
        self.unpacking.under_way.get()
    }

    pub fn share_moving_from_text_of(&self, bytes: usize) -> ShareOfUnpackedText {
        ShareOfUnpackedText {
            still_with_the_text_it_replaces: self.unpacking.to_write_and_match(bytes),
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

impl ShareOfUnpackedText {
    pub fn cover_a_token(&mut self, converting: Option<PageStep>, bytes: usize) {
        self.cover(
            PageStep::ScriptTokenVisited
                .instructions(VISITS_TO_WRITE_A_TOKEN)
                .saturating_add(converting.map_or(0, |step| step.instructions(1)))
                .saturating_add(self.unpacking.to_write_and_match(bytes)),
        );
    }

    pub fn cover_more_text(&mut self, bytes: usize) {
        self.cover(self.unpacking.to_write_and_match(bytes));
    }

    pub fn give_back_what_the_replaced_text_still_has(self) {
        self.unpacking
            .give_back(self.still_with_the_text_it_replaces);
    }

    fn cover(&mut self, instructions: u64) {
        let moved = instructions.min(self.still_with_the_text_it_replaces);
        self.still_with_the_text_it_replaces =
            self.still_with_the_text_it_replaces.saturating_sub(moved);
        self.unpacking.take(instructions.saturating_sub(moved));
    }
}

impl Unpacking {
    fn to_write_and_match(&self, bytes: usize) -> u64 {
        u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.to_match_a_byte_it_adds)
            .saturating_add(PageStep::ViewByteWritten.instructions(bytes))
    }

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
