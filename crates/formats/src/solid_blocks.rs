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
    pub(crate) fn reserve(&mut self, bytes: u64) -> Result<(), Limit> {
        let kept = self.together.bytes.get().saturating_add(bytes);
        if self.together.most.is_some_and(|most| kept > most) {
            return Err(Limit::LargestSolidBlocks);
        }
        self.together.bytes.set(kept);
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }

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

    pub(crate) fn give_back_beyond(&mut self, kept: u64) {
        let unused = self.bytes.saturating_sub(kept);
        self.together
            .bytes
            .set(self.together.bytes.get().saturating_sub(unused));
        self.bytes = self.bytes.saturating_sub(unused);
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
    fn solid_blocks_are_reserved_together_within_the_most_and_given_back_when_dropped() {
        let blocks = SolidBlocksKept::within(Some(100));
        let mut first = blocks.keep();
        first.reserve(50).unwrap();
        first.reserve(10).unwrap();
        let mut second = blocks.keep();
        assert_eq!(second.reserve(41).unwrap_err(), Limit::LargestSolidBlocks);
        second.reserve(40).unwrap();
        drop(first);
        let mut third = blocks.keep();
        third.reserve(60).unwrap();
        drop((second, third));
        assert!(
            SolidBlocksKept::within(None)
                .keep()
                .reserve(u64::MAX)
                .is_ok()
        );
    }

    #[test]
    fn a_solid_block_that_keeps_less_than_it_reserved_gives_the_rest_back() {
        let blocks = SolidBlocksKept::within(Some(100));
        let mut short = blocks.keep();
        short.reserve(80).unwrap();
        short.give_back_beyond(30);
        let mut beside = blocks.keep();
        beside.reserve(70).unwrap();
        assert_eq!(beside.reserve(1).unwrap_err(), Limit::LargestSolidBlocks);
        drop(short);
        beside.reserve(30).unwrap();
    }

    #[test]
    fn a_solid_block_kept_as_far_as_fits_reserves_only_what_remains() {
        let blocks = SolidBlocksKept::within(Some(100));
        let mut first = blocks.keep();
        assert_eq!(first.reserve_what_fits(70), 70);
        let mut second = blocks.keep();
        assert_eq!(second.reserve_what_fits(50), 30);
        assert_eq!(second.reserve_what_fits(1), 0);
        drop(first);
        assert_eq!(second.reserve_what_fits(80), 70);
        assert_eq!(
            SolidBlocksKept::within(None)
                .keep()
                .reserve_what_fits(u64::MAX),
            u64::MAX
        );
    }
}
