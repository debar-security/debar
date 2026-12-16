use std::cell::{Cell, OnceCell};
use std::rc::Rc;

#[derive(Debug, Default)]
pub struct AuxiliaryContentKept {
    most: Option<u64>,
    kept: OnceCell<Rc<KeptTogether>>,
}

#[derive(Debug)]
struct KeptTogether {
    bytes: Cell<u64>,
    most: Option<u64>,
}

#[derive(Debug)]
pub struct AuxiliaryKept {
    bytes: u64,
    together: Rc<KeptTogether>,
}

impl AuxiliaryContentKept {
    #[must_use]
    pub const fn within(most: Option<u64>) -> Self {
        Self {
            most,
            kept: OnceCell::new(),
        }
    }

    pub(crate) fn keep(&self) -> AuxiliaryKept {
        let together = self.kept.get_or_init(|| {
            Rc::new(KeptTogether {
                bytes: Cell::new(0),
                most: self.most,
            })
        });
        AuxiliaryKept {
            bytes: 0,
            together: Rc::clone(together),
        }
    }
}

impl AuxiliaryKept {
    pub(crate) fn reserve_what_fits(&mut self, bytes: u64) -> u64 {
        let kept = self.together.bytes.get();
        let fits = self
            .together
            .most
            .map_or(bytes, |most| most.saturating_sub(kept).min(bytes));
        self.together.bytes.set(kept.saturating_add(fits));
        self.bytes = self.bytes.saturating_add(fits);
        fits
    }
}

impl Drop for AuxiliaryKept {
    fn drop(&mut self) {
        self.together
            .bytes
            .set(self.together.bytes.get().saturating_sub(self.bytes));
    }
}

#[cfg(test)]
mod tests {
    use super::AuxiliaryContentKept;

    #[test]
    fn what_is_kept_together_never_passes_the_budget_and_is_given_back_when_let_go() {
        let budget = AuxiliaryContentKept::within(Some(100));
        let mut first = budget.keep();
        let mut second = budget.keep();

        assert_eq!(first.reserve_what_fits(60), 60);
        assert_eq!(second.reserve_what_fits(60), 40);
        drop(first);
        assert_eq!(second.reserve_what_fits(70), 60);
    }

    #[test]
    fn an_unbounded_budget_keeps_everything() {
        let budget = AuxiliaryContentKept::within(None);

        assert_eq!(budget.keep().reserve_what_fits(u64::MAX), u64::MAX);
    }
}
