use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};

pub(crate) struct FarReaching<K, T> {
    in_ready_order: BinaryHeap<Reverse<Waiting<K, T>>>,
    waiting_anchors: BTreeMap<K, BTreeMap<u64, usize>>,
    held: BTreeMap<K, Vec<Held<T>>>,
    arrivals: u64,
}

pub(crate) struct Place {
    pub(crate) ready_at: u64,
    pub(crate) anchor: u64,
    pub(crate) first_start: u64,
}

struct Waiting<K, T> {
    place: Place,
    arrival: u64,
    signature: K,
    candidate: T,
}

struct Held<T> {
    anchor: u64,
    first_start: u64,
    candidate: T,
}

impl<K, T> Waiting<K, T> {
    fn order(&self) -> (u64, u64) {
        (self.place.ready_at, self.arrival)
    }
}

impl<K, T> PartialEq for Waiting<K, T> {
    fn eq(&self, other: &Self) -> bool {
        self.order() == other.order()
    }
}

impl<K, T> Eq for Waiting<K, T> {}

impl<K, T> PartialOrd for Waiting<K, T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K, T> Ord for Waiting<K, T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order().cmp(&other.order())
    }
}

impl<K, T> Default for FarReaching<K, T> {
    fn default() -> Self {
        Self {
            in_ready_order: BinaryHeap::new(),
            waiting_anchors: BTreeMap::new(),
            held: BTreeMap::new(),
            arrivals: 0,
        }
    }
}

impl<K: Ord + Copy, T> FarReaching<K, T> {
    pub(crate) fn wait(&mut self, place: Place, signature: K, candidate: T) {
        self.arrivals = self.arrivals.saturating_add(1);
        let count = self
            .waiting_anchors
            .entry(signature)
            .or_default()
            .entry(place.anchor)
            .or_default();
        *count = count.saturating_add(1);
        self.in_ready_order.push(Reverse(Waiting {
            place,
            arrival: self.arrivals,
            signature,
            candidate,
        }));
    }

    pub(crate) fn any_waiting(&self) -> bool {
        !self.in_ready_order.is_empty()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.in_ready_order.is_empty() && self.held.is_empty()
    }

    pub(crate) fn first_ready_position(&self) -> Option<u64> {
        self.in_ready_order
            .peek()
            .map(|Reverse(waiting)| waiting.place.ready_at)
    }

    pub(crate) fn take_first(&mut self) -> Option<(K, Place, T)> {
        let Reverse(first) = self.in_ready_order.pop()?;
        if let Some(anchors) = self.waiting_anchors.get_mut(&first.signature) {
            if let Some(count) = anchors.get_mut(&first.place.anchor) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    anchors.remove(&first.place.anchor);
                }
            }
            if anchors.is_empty() {
                self.waiting_anchors.remove(&first.signature);
            }
        }
        Some((first.signature, first.place, first.candidate))
    }

    pub(crate) fn waits_for(&self, signature: K) -> bool {
        self.waiting_anchors.contains_key(&signature)
    }

    pub(crate) fn waits_before(&self, signature: K, anchor: u64) -> bool {
        self.waiting_anchors
            .get(&signature)
            .and_then(|anchors| anchors.first_key_value())
            .is_some_and(|(earliest, _)| *earliest < anchor)
    }

    pub(crate) fn hold(&mut self, signature: K, anchor: u64, first_start: u64, candidate: T) {
        self.held.entry(signature).or_default().push(Held {
            anchor,
            first_start,
            candidate,
        });
    }

    pub(crate) fn release(&mut self, signature: K) -> Vec<T> {
        let Some(held) = self.held.remove(&signature) else {
            return Vec::new();
        };
        let (released, still_held): (Vec<Held<T>>, Vec<Held<T>>) = held
            .into_iter()
            .partition(|held| !self.waits_before(signature, held.anchor));
        if !still_held.is_empty() {
            self.held.insert(signature, still_held);
        }
        released.into_iter().map(|held| held.candidate).collect()
    }

    pub(crate) fn earliest_anchor(&self) -> Option<u64> {
        let waiting = self
            .waiting_anchors
            .values()
            .filter_map(|anchors| anchors.first_key_value().map(|(anchor, _)| *anchor));
        let held = self
            .held
            .values()
            .flat_map(|held| held.iter().map(|held| held.anchor));
        waiting.chain(held).min()
    }

    pub(crate) fn earliest_first_start(&self) -> Option<u64> {
        let waiting = self
            .in_ready_order
            .iter()
            .map(|Reverse(waiting)| waiting.place.first_start);
        let held = self
            .held
            .values()
            .flat_map(|held| held.iter().map(|held| held.first_start));
        waiting.chain(held).min()
    }

    pub(crate) fn clear(&mut self) {
        self.in_ready_order.clear();
        self.waiting_anchors.clear();
        self.held.clear();
    }
}
