use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{PageStep, SetupWork, WorkMeter};
use debar_platform::input::InputError;

const INSTRUCTIONS_PAID_AT_ONCE: u64 = 128 * 1024;

#[derive(Clone)]
pub struct ViewWork {
    meter: WorkMeter,
    owed: Rc<Cell<u64>>,
    ran_out: Rc<Cell<bool>>,
    share: Option<Rc<Share>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareOfTheWork {
    All,
    Instructions(u64),
}

struct Share {
    left: Cell<u64>,
    state: Cell<ShareState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShareState {
    BeingSpent,
    Spent,
    SpentAndPassed,
}

impl ViewWork {
    pub fn charged_to(meter: WorkMeter) -> Self {
        Self {
            meter,
            owed: Rc::default(),
            ran_out: Rc::default(),
            share: None,
        }
    }

    pub fn spending_at_most(&self, share: ShareOfTheWork) -> Self {
        Self {
            share: match share {
                ShareOfTheWork::All => None,
                ShareOfTheWork::Instructions(left) => Some(Rc::new(Share {
                    left: Cell::new(left),
                    state: Cell::new(ShareState::BeingSpent),
                })),
            },
            ..self.clone()
        }
    }

    pub fn share_was_spent(&self) -> bool {
        self.share
            .as_ref()
            .is_some_and(|share| share.state.get() != ShareState::BeingSpent)
    }

    pub fn spend_past_the_share(&self) {
        if let Some(share) = &self.share
            && share.state.get() == ShareState::Spent
        {
            share.state.set(ShareState::SpentAndPassed);
        }
    }

    #[inline]
    pub fn take(&self, step: PageStep, count: usize) {
        let taken = step.instructions(count);
        if let Some(share) = &self.share {
            share.take(taken);
        }
        let owed = self.owed.get().saturating_add(taken);
        self.owed.set(owed);
        if owed >= INSTRUCTIONS_PAID_AT_ONCE {
            self.pay();
        }
    }

    #[inline]
    pub fn ran_out(&self) -> bool {
        self.ran_out.get()
            || self
                .share
                .as_ref()
                .is_some_and(|share| share.state.get() == ShareState::Spent)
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

impl Share {
    fn take(&self, instructions: u64) {
        let left = self.left.get().saturating_sub(instructions);
        self.left.set(left);
        if left == 0 && self.state.get() == ShareState::BeingSpent {
            self.state.set(ShareState::Spent);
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
