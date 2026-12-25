use debar_matching::PageStep;

use crate::html::growing::{grown_for, pushed};
use crate::html::script_memory::{held_by, widened};
use crate::html::script_tokens::NameId;
use crate::html::view_work::ViewWork;

const NO_NAME: u32 = u32::MAX;
const STEPS_DOWN_A_BALANCED_TREE: usize = 64;
const NAMES_FOUND_FAST_ENOUGH: usize = 16;
const REMEMBERED_NAMES: usize = 1024;
const REMEMBERED_NAME_MASK: usize = REMEMBERED_NAMES - 1;
const HASH_MULTIPLIER: u32 = 0x9e37_79b1;

#[derive(Debug, Clone, Copy)]
struct Entry {
    text_end: u32,
    before: u32,
    after: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Before,
    After,
}

pub struct NameTable {
    bytes: Vec<u8>,
    entries: Vec<Entry>,
    heights: Vec<u8>,
    root: u32,
    remembered: Box<[u32]>,
    work: ViewWork,
}

impl NameTable {
    pub fn new(work: ViewWork) -> Self {
        Self {
            bytes: Vec::new(),
            entries: Vec::new(),
            heights: Vec::new(),
            root: NO_NAME,
            remembered: Box::default(),
            work,
        }
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn held(&self) -> u64 {
        widened(self.bytes.capacity())
            .saturating_add(held_by::<Entry>(self.entries.capacity()))
            .saturating_add(widened(self.heights.capacity()))
            .saturating_add(held_by::<u32>(self.remembered.len()))
    }

    pub fn text(&self, name: NameId) -> &[u8] {
        let index = index_of(name.0);
        let start = index
            .checked_sub(1)
            .and_then(|before| self.entries.get(before))
            .map_or(0, |entry| index_of(entry.text_end));
        self.entries
            .get(index)
            .and_then(|entry| self.bytes.get(start..index_of(entry.text_end)))
            .unwrap_or_default()
    }

    pub fn holds(&self, name: &[u8]) -> bool {
        let mut at = self.root;
        while let Some(entry) = self.entries.get(index_of(at)) {
            at = match self.compared(name, at) {
                std::cmp::Ordering::Less => entry.before,
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Greater => entry.after,
            };
        }
        false
    }

    pub fn id_of(&mut self, name: &[u8]) -> NameId {
        if self.entries.len() < NAMES_FOUND_FAST_ENOUGH {
            return NameId(self.found_or_added(name));
        }
        if self.remembered.is_empty() {
            self.remembered = vec![NO_NAME; REMEMBERED_NAMES].into_boxed_slice();
        }
        let slot = remembered_at(name);
        if let Some(&known) = self.remembered.get(slot)
            && known != NO_NAME
            && self.compared(name, known).is_eq()
        {
            return NameId(known);
        }
        let id = self.found_or_added(name);
        if let Some(remembered) = self.remembered.get_mut(slot) {
            *remembered = id;
        }
        NameId(id)
    }

    fn compared(&self, name: &[u8], at: u32) -> std::cmp::Ordering {
        let known = self.text(NameId(at));
        self.work.take(PageStep::NameCompared, 1);
        self.work
            .take(PageStep::NameByteCompared, name.len().min(known.len()));
        name.cmp(known)
    }

    fn found_or_added(&mut self, name: &[u8]) -> u32 {
        let mut path = [(NO_NAME, Side::Before); STEPS_DOWN_A_BALANCED_TREE];
        let mut depth = 0usize;
        let mut at = self.root;
        while let Some(entry) = self.entries.get(index_of(at)) {
            let (side, next) = match self.compared(name, at) {
                std::cmp::Ordering::Less => (Side::Before, entry.before),
                std::cmp::Ordering::Equal => return at,
                std::cmp::Ordering::Greater => (Side::After, entry.after),
            };
            if let Some(step) = path.get_mut(depth) {
                *step = (at, side);
            }
            depth = depth.saturating_add(1);
            at = next;
        }
        let id = self.added(name);
        let mut below = id;
        for &(above, side) in path.get(..depth).unwrap_or_default().iter().rev() {
            self.set_child(above, side, below);
            below = self.balanced(above);
        }
        self.root = below;
        id
    }

    fn added(&mut self, name: &[u8]) -> u32 {
        let id = u32::try_from(self.entries.len()).unwrap_or(NO_NAME);
        grown_for(&mut self.bytes, name.len());
        self.bytes.extend_from_slice(name);
        pushed(
            &mut self.entries,
            Entry {
                text_end: u32::try_from(self.bytes.len()).unwrap_or(u32::MAX),
                before: NO_NAME,
                after: NO_NAME,
            },
        );
        pushed(&mut self.heights, 1);
        id
    }

    fn height(&self, at: u32) -> u8 {
        self.heights.get(index_of(at)).copied().unwrap_or(0)
    }

    fn child(&self, at: u32, side: Side) -> u32 {
        self.entries
            .get(index_of(at))
            .map_or(NO_NAME, |entry| match side {
                Side::Before => entry.before,
                Side::After => entry.after,
            })
    }

    fn set_child(&mut self, at: u32, side: Side, child: u32) {
        if let Some(entry) = self.entries.get_mut(index_of(at)) {
            match side {
                Side::Before => entry.before = child,
                Side::After => entry.after = child,
            }
        }
    }

    fn measure(&mut self, at: u32) {
        let tallest = self
            .height(self.child(at, Side::Before))
            .max(self.height(self.child(at, Side::After)));
        if let Some(height) = self.heights.get_mut(index_of(at)) {
            *height = tallest.saturating_add(1);
        }
    }

    fn balanced(&mut self, at: u32) -> u32 {
        for (heavy, light) in [(Side::Before, Side::After), (Side::After, Side::Before)] {
            let child = self.child(at, heavy);
            if self.height(child) > self.height(self.child(at, light)).saturating_add(1) {
                if self.height(self.child(child, light)) > self.height(self.child(child, heavy)) {
                    let turned = self.turned(child, light, heavy);
                    self.set_child(at, heavy, turned);
                }
                return self.turned(at, heavy, light);
            }
        }
        self.measure(at);
        at
    }

    fn turned(&mut self, at: u32, raised_from: Side, lowered_to: Side) -> u32 {
        let raised = self.child(at, raised_from);
        self.set_child(at, raised_from, self.child(raised, lowered_to));
        self.set_child(raised, lowered_to, at);
        self.measure(at);
        self.measure(raised);
        raised
    }
}

fn index_of(name: u32) -> usize {
    usize::try_from(name).unwrap_or(usize::MAX)
}

fn remembered_at(name: &[u8]) -> usize {
    let hash = name.iter().fold(HASH_MULTIPLIER, |hash, &byte| {
        (hash.rotate_left(5) ^ u32::from(byte)).wrapping_mul(HASH_MULTIPLIER)
    });
    index_of(hash >> 16) & REMEMBERED_NAME_MASK
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use std::collections::BTreeMap;

    use debar_matching::WorkMeter;

    use super::*;

    fn deepest(names: &NameTable) -> u8 {
        names.height(names.root)
    }

    #[test]
    fn a_name_keeps_the_number_it_was_first_given_in_whatever_order_names_arrive() {
        const NAMES: u32 = 5_000;
        let orders: [&dyn Fn(u32) -> u32; 3] = [&|index| index, &|index| NAMES - index, &|index| {
            index.wrapping_mul(2_654_435_761) % 1_000
        }];
        for order in orders {
            let mut table = NameTable::new(ViewWork::charged_to(WorkMeter::unlimited()));
            let mut expected = BTreeMap::new();
            for index in 0..NAMES {
                let name = format!("name{:08}", order(index)).into_bytes();
                let next = u32::try_from(expected.len()).unwrap_or(u32::MAX);
                let first = *expected.entry(name.clone()).or_insert(next);
                assert_eq!(table.id_of(&name), NameId(first));
            }
            assert_eq!(table.count(), expected.len());
            for (name, id) in &expected {
                assert_eq!(table.text(NameId(*id)), name.as_slice());
                assert!(table.holds(name));
                assert_eq!(table.id_of(name), NameId(*id));
            }
            assert!(!table.holds(b"another"));
            assert!(deepest(&table) <= 18, "{} levels", deepest(&table));
        }
    }
}
