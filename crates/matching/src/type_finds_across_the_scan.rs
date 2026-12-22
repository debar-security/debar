use std::cell::Cell;
use std::rc::Rc;

#[derive(Debug, Clone)]
pub struct TypeFindsAcrossTheScan {
    held: Rc<Cell<u64>>,
    most: Option<u64>,
}

impl TypeFindsAcrossTheScan {
    #[must_use]
    pub fn bounded_by(most: Option<u64>) -> Self {
        Self {
            held: Rc::new(Cell::new(0)),
            most,
        }
    }

    #[must_use]
    pub fn held(&self) -> u64 {
        self.held.get()
    }

    #[must_use]
    pub fn nothing_charged(&self) -> TypeFindsCharged {
        TypeFindsCharged {
            finds: 0,
            across_the_scan: self.clone(),
        }
    }

    fn room_for_one_more(&self) -> bool {
        self.most.is_none_or(|most| self.held.get() < most)
    }
}

#[derive(Debug)]
pub struct TypeFindsCharged {
    finds: u64,
    across_the_scan: TypeFindsAcrossTheScan,
}

impl TypeFindsCharged {
    #[must_use]
    pub(crate) fn one_more(&mut self) -> bool {
        if !self.across_the_scan.room_for_one_more() {
            return false;
        }
        self.finds = self.finds.saturating_add(1);
        let held = &self.across_the_scan.held;
        held.set(held.get().saturating_add(1));
        true
    }

    pub(crate) fn one_fewer(&mut self) {
        self.keep_only(self.finds.saturating_sub(1));
    }

    pub fn keep_only(&mut self, finds: u64) {
        let let_go = self.finds.saturating_sub(finds);
        self.finds = self.finds.saturating_sub(let_go);
        let held = &self.across_the_scan.held;
        held.set(held.get().saturating_sub(let_go));
    }

    #[must_use]
    pub const fn finds(&self) -> u64 {
        self.finds
    }
}

impl Default for TypeFindsCharged {
    fn default() -> Self {
        TypeFindsAcrossTheScan::bounded_by(None).nothing_charged()
    }
}

impl Clone for TypeFindsCharged {
    fn clone(&self) -> Self {
        let held = &self.across_the_scan.held;
        held.set(held.get().saturating_add(self.finds));
        Self {
            finds: self.finds,
            across_the_scan: self.across_the_scan.clone(),
        }
    }
}

impl PartialEq for TypeFindsCharged {
    fn eq(&self, other: &Self) -> bool {
        self.finds == other.finds
    }
}

impl Eq for TypeFindsCharged {}

impl Drop for TypeFindsCharged {
    fn drop(&mut self) {
        self.keep_only(0);
    }
}

impl PartialEq for TypeFindsAcrossTheScan {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.held, &other.held) && self.most == other.most
    }
}

impl Eq for TypeFindsAcrossTheScan {}
