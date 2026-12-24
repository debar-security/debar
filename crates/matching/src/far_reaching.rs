use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

use crate::kept_in_order::Ordered;

pub(crate) struct FarReaching<K, T: Waits> {
    in_ready_order: BinaryHeap<Reverse<Waiting<K, T>>>,
    waiting_in_order: BTreeMap<(K, T::Order), usize>,
    held_in_order: BTreeMap<K, VecDeque<T>>,
    anchors: Multiset,
    first_starts: Multiset,
    entries: u64,
    arrivals: u64,
}

pub(crate) trait Waits: Ordered {
    fn ready_at(&self) -> u64;
    fn anchor(&self) -> u64;
    fn first_start(&self) -> u64;
}

struct Waiting<K, T> {
    arrival: u64,
    signature: K,
    candidate: T,
}

impl<K, T: Waits> Waiting<K, T> {
    fn order(&self) -> (u64, u64) {
        (self.candidate.ready_at(), self.arrival)
    }
}

impl<K, T: Waits> PartialEq for Waiting<K, T> {
    fn eq(&self, other: &Self) -> bool {
        self.order() == other.order()
    }
}

impl<K, T: Waits> Eq for Waiting<K, T> {}

impl<K, T: Waits> PartialOrd for Waiting<K, T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K, T: Waits> Ord for Waiting<K, T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order().cmp(&other.order())
    }
}

impl<K, T: Waits> Default for FarReaching<K, T> {
    fn default() -> Self {
        Self {
            in_ready_order: BinaryHeap::new(),
            waiting_in_order: BTreeMap::new(),
            held_in_order: BTreeMap::new(),
            anchors: Multiset::default(),
            first_starts: Multiset::default(),
            entries: 0,
            arrivals: 0,
        }
    }
}

impl<K: Ord + Copy, T: Waits> FarReaching<K, T> {
    pub(crate) fn wait(&mut self, signature: K, candidate: T) {
        self.arrivals = self.arrivals.saturating_add(1);
        let count = self
            .waiting_in_order
            .entry((signature, candidate.order()))
            .or_default();
        *count = count.saturating_add(1);
        self.count_in(&candidate);
        self.in_ready_order.push(Reverse(Waiting {
            arrival: self.arrivals,
            signature,
            candidate,
        }));
    }

    pub(crate) fn any_waiting(&self) -> bool {
        !self.in_ready_order.is_empty()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.in_ready_order.is_empty() && self.held_in_order.is_empty()
    }

    pub(crate) fn first_ready_position(&self) -> Option<u64> {
        self.in_ready_order
            .peek()
            .map(|Reverse(waiting)| waiting.candidate.ready_at())
    }

    pub(crate) fn take_first(&mut self) -> Option<(K, T)> {
        let Reverse(first) = self.in_ready_order.pop()?;
        let key = (first.signature, first.candidate.order());
        if let Some(count) = self.waiting_in_order.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.waiting_in_order.remove(&key);
            }
        }
        self.count_out(&first.candidate);
        Some((first.signature, first.candidate))
    }

    pub(crate) fn waits_for(&self, signature: K) -> bool {
        self.earliest_waiting(signature).is_some()
    }

    pub(crate) fn waits_before(&self, signature: K, candidate: &T) -> bool {
        self.earliest_waiting(signature)
            .is_some_and(|earliest| earliest < candidate.order())
    }

    fn earliest_waiting(&self, signature: K) -> Option<T::Order> {
        self.waiting_in_order
            .range((signature, T::LEAST)..)
            .next()
            .filter(|((waiting, _), _)| *waiting == signature)
            .map(|((_, order), _)| *order)
    }

    pub(crate) fn hold(&mut self, signature: K, candidate: T) {
        self.count_in(&candidate);
        let held = self.held_in_order.entry(signature).or_default();
        let at = held.partition_point(|earlier| earlier.compare(&candidate).is_le());
        held.insert(at, candidate);
    }

    pub(crate) fn release(&mut self, signature: K) -> Vec<T> {
        let still_waiting_from = self.earliest_waiting(signature);
        let Some(held) = self.held_in_order.get_mut(&signature) else {
            return Vec::new();
        };
        let released_up_to = held.partition_point(|held| {
            still_waiting_from.is_none_or(|earliest| held.order() <= earliest)
        });
        let released: Vec<T> = held.drain(..released_up_to).collect();
        if held.is_empty() {
            self.held_in_order.remove(&signature);
        }
        for candidate in &released {
            self.count_out(candidate);
        }
        released
    }

    pub(crate) fn signatures(&self) -> impl Iterator<Item = K> + '_ {
        self.waiting_in_order
            .keys()
            .map(|(signature, _)| *signature)
            .chain(self.held_in_order.keys().copied())
    }

    pub(crate) fn earliest_anchor(&self) -> Option<u64> {
        self.anchors.least()
    }

    pub(crate) fn earliest_first_start(&self) -> Option<u64> {
        self.first_starts.least()
    }

    pub(crate) fn entries(&self) -> u64 {
        self.entries
    }

    fn count_in(&mut self, candidate: &T) {
        self.entries = self.entries.saturating_add(1);
        self.anchors.insert(candidate.anchor());
        self.first_starts.insert(candidate.first_start());
    }

    fn count_out(&mut self, candidate: &T) {
        self.entries = self.entries.saturating_sub(1);
        self.anchors.remove(candidate.anchor());
        self.first_starts.remove(candidate.first_start());
    }

    pub(crate) fn clear(&mut self) {
        if self.is_empty() {
            return;
        }
        *self = Self::default();
    }
}

#[derive(Default)]
struct Multiset {
    counts: BTreeMap<u64, usize>,
}

impl Multiset {
    fn insert(&mut self, value: u64) {
        let count = self.counts.entry(value).or_default();
        *count = count.saturating_add(1);
    }

    fn remove(&mut self, value: u64) {
        if let Some(count) = self.counts.get_mut(&value) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.counts.remove(&value);
            }
        }
    }

    fn least(&self) -> Option<u64> {
        self.counts.first_key_value().map(|(least, _)| *least)
    }
}
