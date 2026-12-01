use std::cell::Cell;
use std::rc::Rc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkMeter {
    spent: Rc<Cell<u64>>,
    allowed: Option<u64>,
}

impl WorkMeter {
    #[must_use]
    pub fn unlimited() -> Self {
        Self {
            spent: Rc::new(Cell::new(0)),
            allowed: None,
        }
    }

    #[must_use]
    pub fn allowing(units: u64) -> Self {
        Self {
            spent: Rc::new(Cell::new(0)),
            allowed: Some(units),
        }
    }

    pub fn charge(&self, units: u64) {
        self.spent.set(self.spent.get().saturating_add(units));
    }

    #[must_use]
    pub fn spent(&self) -> u64 {
        self.spent.get()
    }

    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.allowed
            .map(|allowed| allowed.saturating_sub(self.spent.get()))
    }

    #[must_use]
    pub fn ran_out(&self) -> bool {
        self.allowed
            .is_some_and(|allowed| self.spent.get() > allowed)
    }
}
