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
}

impl ViewWork {
    pub fn charged_to(meter: WorkMeter) -> Self {
        Self {
            meter,
            owed: Rc::default(),
            ran_out: Rc::default(),
        }
    }

    #[inline]
    pub fn take(&self, step: PageStep, count: usize) {
        let owed = self.owed.get().saturating_add(step.instructions(count));
        self.owed.set(owed);
        if owed >= INSTRUCTIONS_PAID_AT_ONCE {
            self.pay();
        }
    }

    #[inline]
    pub fn ran_out(&self) -> bool {
        self.ran_out.get()
    }

    pub fn paid(&self) -> Result<(), InputError> {
        self.pay();
        if self.ran_out() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_past_what_is_allowed_run_out_before_they_are_asked_to_pay() {
        const PAGE_BYTES: usize = 1024 * 1024;
        let work = ViewWork::charged_to(WorkMeter::allowing(100));
        work.take(PageStep::PageByteNormalised, 1);
        assert!(!work.ran_out());
        assert!(work.paid().is_ok());

        work.take(PageStep::PageByteNormalised, PAGE_BYTES);

        assert!(work.ran_out());
        assert!(matches!(work.paid(), Err(InputError::WorkSpent)));
    }
}
