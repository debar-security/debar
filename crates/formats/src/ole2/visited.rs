use std::rc::Rc;

use crate::held_bytes::{BoundedMemory, ChargedRoom};

const WORD_BYTES: u64 = 8;

#[derive(Clone)]
pub struct VisitedCharge {
    _held: Rc<ChargedRoom>,
    highest: i64,
}

pub struct Visited {
    highest: i64,
    words: Vec<u64>,
    marked: Option<(usize, usize)>,
    _charged: VisitedCharge,
}

impl VisitedCharge {
    pub fn within(memory: &BoundedMemory, highest: i64, held_beside: u64) -> Option<Self> {
        let bytes = most_bytes_held(highest).saturating_add(held_beside);
        memory.room_for(bytes).map(|held| Self {
            _held: Rc::new(held),
            highest,
        })
    }
}

impl VisitedCharge {
    pub fn for_each_of(bitmaps: u64, memory: &BoundedMemory, highest: i64) -> Option<Self> {
        let beside_the_first = most_bytes_held(highest).saturating_mul(bitmaps.saturating_sub(1));
        Self::within(memory, highest, beside_the_first)
    }
}

impl Visited {
    pub fn new(charge: &VisitedCharge) -> Self {
        Self {
            highest: charge.highest,
            words: Vec::new(),
            marked: None,
            _charged: charge.clone(),
        }
    }

    pub fn holds(&self, unit: i32) -> bool {
        usize::try_from(unit).is_ok_and(|number| {
            self.words
                .get(number / 64)
                .is_some_and(|word| word & (1u64 << (number % 64)) != 0)
        })
    }

    pub fn first_visit(&mut self, unit: i32) -> bool {
        let Ok(number) = usize::try_from(unit) else {
            return false;
        };
        if self.words.is_empty() {
            let units = usize::try_from(self.highest.saturating_add(1)).unwrap_or(0);
            self.words = vec![0; units.div_ceil(64).max(1)];
        }
        let bit = 1u64 << (number % 64);
        let place = number / 64;
        let Some(word) = self.words.get_mut(place) else {
            return false;
        };
        if *word & bit != 0 {
            return false;
        }
        *word |= bit;
        let (first, last) = self.marked.unwrap_or((place, place));
        self.marked = Some((first.min(place), last.max(place)));
        true
    }

    pub fn cleared(&mut self) -> u64 {
        let Some((first, last)) = self.marked.take() else {
            return 0;
        };
        let Some(marked) = self.words.get_mut(first..=last) else {
            return 0;
        };
        marked.fill(0);
        u64::try_from(marked.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(WORD_BYTES)
    }
}

fn most_bytes_held(highest: i64) -> u64 {
    u64::try_from(highest.saturating_add(1))
        .unwrap_or(0)
        .div_ceil(64)
        .max(1)
        .saturating_mul(WORD_BYTES)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_charge_for_several_bitmaps_holds_room_for_each_of_them() {
        const HIGHEST: i64 = 64 * 1000;
        let memory = BoundedMemory::bounded_by(None);

        let one = VisitedCharge::within(&memory, HIGHEST, 0).unwrap();
        let for_one = memory.held();
        drop(one);
        let six = VisitedCharge::for_each_of(6, &memory, HIGHEST).unwrap();

        assert_eq!(memory.held(), 6 * for_one);
        let within_five = BoundedMemory::bounded_by(Some(5 * for_one));
        assert!(VisitedCharge::for_each_of(6, &within_five, HIGHEST).is_none());
        drop(six);
    }
}
