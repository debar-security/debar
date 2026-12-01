use std::cell::Cell;
use std::rc::Rc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkMeter {
    spent: Rc<Cell<u64>>,
    allowed: Option<u64>,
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
            spent: Rc::new(Cell::new(0)),
            allowed,
            charging: Rc::new(Cell::new(true)),
        }
    }

    pub fn charge(&self, units: u64) {
        if self.charging.get() {
            self.spent.set(self.spent.get().saturating_add(units));
        }
    }

    pub fn spend_the_rest(&self) {
        if let Some(left) = self.left() {
            self.charge(left.saturating_add(1));
        }
    }

    pub fn uncharged_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let was_charging = self.charging.replace(false);
        let done = work();
        self.charging.set(was_charging);
        done
    }

    #[must_use]
    pub fn is_charging(&self) -> bool {
        self.charging.get()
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
        self.charging.get()
            && self
                .allowed
                .is_some_and(|allowed| self.spent.get() > allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::WorkMeter;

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
    fn spending_the_rest_runs_a_limited_meter_out_and_leaves_an_unlimited_one() {
        let limited = WorkMeter::allowing(10);
        let unlimited = WorkMeter::unlimited();
        limited.charge(4);

        limited.spend_the_rest();
        unlimited.spend_the_rest();

        assert!(limited.ran_out());
        assert_eq!(limited.spent(), 11);
        assert_eq!(unlimited.spent(), 0);
    }
}
