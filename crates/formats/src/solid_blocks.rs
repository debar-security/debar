use std::cell::{Cell, OnceCell};
use std::rc::Rc;

use crate::limits::Limit;

#[derive(Debug, Default)]
pub struct SolidBlocksKept {
    most: Option<u64>,
    kept: OnceCell<Rc<KeptTogether>>,
}

#[derive(Debug)]
struct KeptTogether {
    bytes: Cell<u64>,
    most: Option<u64>,
}

#[derive(Debug)]
pub struct SolidBlockKept {
    bytes: u64,
    together: Rc<KeptTogether>,
}

impl SolidBlocksKept {
    #[must_use]
    pub const fn within(most: Option<u64>) -> Self {
        Self {
            most,
            kept: OnceCell::new(),
        }
    }

    pub(crate) fn keep(&self) -> SolidBlockKept {
        let together = self.kept.get_or_init(|| {
            Rc::new(KeptTogether {
                bytes: Cell::new(0),
                most: self.most,
            })
        });
        SolidBlockKept {
            bytes: 0,
            together: Rc::clone(together),
        }
    }
}

impl SolidBlockKept {
    pub(crate) fn grow(&mut self, bytes: u64) -> Result<(), Limit> {
        let kept = self.together.bytes.get().saturating_add(bytes);
        if self.together.most.is_some_and(|most| kept > most) {
            return Err(Limit::LargestSolidBlocks);
        }
        self.together.bytes.set(kept);
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }
}

impl Drop for SolidBlockKept {
    fn drop(&mut self) {
        self.together
            .bytes
            .set(self.together.bytes.get().saturating_sub(self.bytes));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::SolidBlocksKept;
    use crate::limits::Limit;

    #[test]
    fn solid_blocks_grow_together_within_the_most_and_are_given_back_when_dropped() {
        let blocks = SolidBlocksKept::within(Some(100));
        let mut first = blocks.keep();
        first.grow(50).unwrap();
        first.grow(10).unwrap();
        let mut second = blocks.keep();
        assert_eq!(second.grow(41).unwrap_err(), Limit::LargestSolidBlocks);
        second.grow(40).unwrap();
        drop(first);
        let mut third = blocks.keep();
        third.grow(60).unwrap();
        drop((second, third));
        assert!(SolidBlocksKept::within(None).keep().grow(u64::MAX).is_ok());
    }
}
