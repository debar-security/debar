use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{PageStep, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::html::script_memory::widened;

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

#[derive(Clone, Copy)]
pub struct ToWriteAToken {
    pub converting: Option<PageStep>,
    pub least_bytes: usize,
    pub most_bytes: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Exchanged {
    pub most_bytes_taken_out: u64,
    pub least_bytes_put_in: u64,
}

impl Exchanged {
    pub const fn and(self, other: Self) -> Self {
        Self {
            most_bytes_taken_out: self
                .most_bytes_taken_out
                .saturating_add(other.most_bytes_taken_out),
            least_bytes_put_in: self
                .least_bytes_put_in
                .saturating_add(other.least_bytes_put_in),
        }
    }
}

#[must_use]
pub struct ShareOfUnpackedText {
    still_with_the_text_it_replaces: u64,
    exchanged: Exchanged,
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

    pub fn share_moving_from(
        &self,
        replaced: impl Iterator<Item = ToWriteAToken>,
    ) -> ShareOfUnpackedText {
        let mut least_bytes = 0u64;
        let mut most_bytes = 0u64;
        for token in replaced {
            least_bytes = least_bytes.saturating_add(widened(token.least_bytes));
            most_bytes = most_bytes.saturating_add(widened(token.most_bytes));
        }
        ShareOfUnpackedText {
            still_with_the_text_it_replaces: to_write_and_match(
                least_bytes,
                self.unpacking.to_match_a_byte_it_adds,
            ),
            exchanged: Exchanged {
                most_bytes_taken_out: most_bytes,
                least_bytes_put_in: 0,
            },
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
    pub fn cover_a_token(&mut self, token: ToWriteAToken) {
        self.exchanged.least_bytes_put_in = self
            .exchanged
            .least_bytes_put_in
            .saturating_add(widened(token.least_bytes));
        self.cover(self.of_a_token(token));
    }

    pub fn uncover_a_token(&mut self, token: ToWriteAToken) {
        self.exchanged.least_bytes_put_in = self
            .exchanged
            .least_bytes_put_in
            .saturating_sub(widened(token.least_bytes));
        self.still_with_the_text_it_replaces = self
            .still_with_the_text_it_replaces
            .saturating_add(self.of_a_token(token));
    }

    pub fn cover_more_text(&mut self, bytes: usize) {
        let bytes = widened(bytes);
        self.exchanged.least_bytes_put_in = self.exchanged.least_bytes_put_in.saturating_add(bytes);
        self.cover(to_write_and_match(
            bytes,
            self.unpacking.to_match_a_byte_it_adds,
        ));
    }

    pub fn give_back_what_the_replaced_text_still_has(self) -> Exchanged {
        self.unpacking
            .give_back(self.still_with_the_text_it_replaces);
        self.exchanged
    }

    fn of_a_token(&self, token: ToWriteAToken) -> u64 {
        PageStep::ScriptTokenVisited
            .instructions(VISITS_TO_WRITE_A_TOKEN)
            .saturating_add(token.converting.map_or(0, |step| step.instructions(1)))
            .saturating_add(to_write_and_match(
                widened(token.most_bytes),
                self.unpacking.to_match_a_byte_it_adds,
            ))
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
