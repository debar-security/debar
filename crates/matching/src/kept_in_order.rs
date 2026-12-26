use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, VecDeque};

pub(crate) trait Ordered {
    type Order: Ord + Copy;

    const LEAST: Self::Order;

    fn order(&self) -> Self::Order;

    #[inline]
    fn compare(&self, other: &Self) -> Ordering {
        self.order().cmp(&other.order())
    }
}

pub(crate) struct KeptInOrder<T: Ordered> {
    appended: VecDeque<T>,
    inserted: BinaryHeap<Reverse<Inserted<T>>>,
    insertions: u64,
}

struct Inserted<T> {
    item: T,
    insertion: u64,
}

impl<T: Ordered> Ord for Inserted<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.item
            .compare(&other.item)
            .then(self.insertion.cmp(&other.insertion))
    }
}

impl<T: Ordered> PartialOrd for Inserted<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T: Ordered> PartialEq for Inserted<T> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl<T: Ordered> Eq for Inserted<T> {}

impl<T: Ordered> Default for KeptInOrder<T> {
    fn default() -> Self {
        Self {
            appended: VecDeque::new(),
            inserted: BinaryHeap::new(),
            insertions: 0,
        }
    }
}

impl<T: Ordered> KeptInOrder<T> {
    pub(crate) fn make_room_to_append(&mut self, items: usize) {
        self.appended.reserve(items);
    }

    #[inline]
    pub(crate) fn append(&mut self, last: T) {
        self.appended.push_back(last);
    }

    pub(crate) fn insert(&mut self, item: T) -> u32 {
        if self
            .appended
            .back()
            .is_none_or(|last| last.compare(&item).is_le())
        {
            self.appended.push_back(item);
            return 0;
        }
        self.insertions = self.insertions.saturating_add(1);
        self.inserted.push(Reverse(Inserted {
            item,
            insertion: self.insertions,
        }));
        self.inserted.len().ilog2().saturating_add(1)
    }

    #[inline]
    pub(crate) fn front(&self) -> Option<&T> {
        match self.inserted.peek() {
            None => self.appended.front(),
            Some(Reverse(inserted)) => Some(self.first_of(&inserted.item)),
        }
    }

    fn first_of<'t>(&'t self, inserted: &'t T) -> &'t T {
        self.appended
            .front()
            .filter(|appended| appended.compare(inserted).is_le())
            .unwrap_or(inserted)
    }

    #[inline]
    pub(crate) fn pop_front(&mut self) -> Option<T> {
        if self.inserted.is_empty() {
            return self.appended.pop_front();
        }
        self.pop_beside_inserted()
    }

    #[inline(never)]
    fn pop_beside_inserted(&mut self) -> Option<T> {
        let appended_first = match (self.appended.front(), self.inserted.peek()) {
            (Some(appended), Some(Reverse(inserted))) => appended.compare(&inserted.item).is_le(),
            (appended, _) => appended.is_some(),
        };
        if appended_first {
            self.appended.pop_front()
        } else {
            self.inserted.pop().map(|Reverse(inserted)| inserted.item)
        }
    }

    pub(crate) fn clear(&mut self) {
        self.appended.clear();
        self.inserted.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Placed {
        at: u32,
        given: u32,
    }

    impl Ordered for Placed {
        type Order = u32;

        const LEAST: u32 = 0;

        fn order(&self) -> u32 {
            self.at
        }
    }

    #[test]
    fn items_leave_in_order_and_equal_ones_in_the_order_they_were_given() {
        let mut kept = KeptInOrder::default();
        let mut expected: Vec<Placed> = Vec::new();
        let mut left = Vec::new();
        for given in 0..2_000u32 {
            let item = Placed {
                at: given.wrapping_mul(7_919) % 97,
                given,
            };
            kept.insert(item);
            let after = expected.partition_point(|held| held.at <= item.at);
            expected.insert(after, item);
            if given % 3 == 0 {
                let first = expected.remove(0);
                assert_eq!(kept.front(), Some(&first));
                left.push(kept.pop_front() == Some(first));
            }
        }
        left.extend(
            expected
                .into_iter()
                .map(|next| kept.pop_front() == Some(next)),
        );
        assert!(left.into_iter().all(|in_order| in_order));
        assert_eq!(kept.pop_front(), None);
    }
}
