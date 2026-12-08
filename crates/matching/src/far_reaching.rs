use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

pub(crate) struct FarReaching<K, T> {
    in_ready_order: BinaryHeap<Reverse<Waiting<K, T>>>,
    waiting_anchors: BTreeMap<K, BTreeMap<u64, usize>>,
    held_in_anchor_order: BTreeMap<K, VecDeque<Held<T>>>,
    anchors: Multiset,
    first_starts: Multiset,
    entries: u64,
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
            held_in_anchor_order: BTreeMap::new(),
            anchors: Multiset::default(),
            first_starts: Multiset::default(),
            entries: 0,
            arrivals: 0,
        }
    }
}

impl<K: Ord + Copy, T> FarReaching<K, T> {
    const BYTES_PER_ENTRY: usize = larger(size_of::<Waiting<K, T>>(), size_of::<Held<T>>())
        .saturating_add(
            BOOKKEEPING_ENTRIES_PER_CANDIDATE.saturating_mul(size_of::<(u64, usize)>()),
        );

    pub(crate) fn wait(&mut self, place: Place, signature: K, candidate: T) {
        self.arrivals = self.arrivals.saturating_add(1);
        let count = self
            .waiting_anchors
            .entry(signature)
            .or_default()
            .entry(place.anchor)
            .or_default();
        *count = count.saturating_add(1);
        self.count_in(place.anchor, place.first_start);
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
        self.in_ready_order.is_empty() && self.held_in_anchor_order.is_empty()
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
        self.count_out(first.place.anchor, first.place.first_start);
        Some((first.signature, first.place, first.candidate))
    }

    pub(crate) fn waits_for(&self, signature: K) -> bool {
        self.waiting_anchors.contains_key(&signature)
    }

    pub(crate) fn waits_before(&self, signature: K, anchor: u64) -> bool {
        self.earliest_waiting(signature)
            .is_some_and(|earliest| earliest < anchor)
    }

    fn earliest_waiting(&self, signature: K) -> Option<u64> {
        self.waiting_anchors
            .get(&signature)
            .and_then(|anchors| anchors.first_key_value())
            .map(|(earliest, _)| *earliest)
    }

    pub(crate) fn hold(&mut self, signature: K, anchor: u64, first_start: u64, candidate: T) {
        self.count_in(anchor, first_start);
        let held = self.held_in_anchor_order.entry(signature).or_default();
        let at = held.partition_point(|earlier| earlier.anchor <= anchor);
        held.insert(
            at,
            Held {
                anchor,
                first_start,
                candidate,
            },
        );
    }

    pub(crate) fn release(&mut self, signature: K) -> Vec<T> {
        let still_waiting_from = self.earliest_waiting(signature);
        let Some(held) = self.held_in_anchor_order.get_mut(&signature) else {
            return Vec::new();
        };
        let released_up_to = held.partition_point(|held| {
            still_waiting_from.is_none_or(|earliest| held.anchor <= earliest)
        });
        let released: Vec<Held<T>> = held.drain(..released_up_to).collect();
        if held.is_empty() {
            self.held_in_anchor_order.remove(&signature);
        }
        released
            .into_iter()
            .map(|held| {
                self.count_out(held.anchor, held.first_start);
                held.candidate
            })
            .collect()
    }

    pub(crate) fn earliest_anchor(&self) -> Option<u64> {
        self.anchors.least()
    }

    pub(crate) fn earliest_first_start(&self) -> Option<u64> {
        self.first_starts.least()
    }

    pub(crate) fn held_bytes(&self, probed_to: u64) -> u64 {
        let held_back = self
            .first_starts
            .least()
            .map_or(0, |first_start| probed_to.saturating_sub(first_start));
        let per_entry = u64::try_from(Self::BYTES_PER_ENTRY).unwrap_or(u64::MAX);
        held_back.saturating_add(self.entries.saturating_mul(per_entry))
    }

    fn count_in(&mut self, anchor: u64, first_start: u64) {
        self.entries = self.entries.saturating_add(1);
        self.anchors.insert(anchor);
        self.first_starts.insert(first_start);
    }

    fn count_out(&mut self, anchor: u64, first_start: u64) {
        self.entries = self.entries.saturating_sub(1);
        self.anchors.remove(anchor);
        self.first_starts.remove(first_start);
    }

    pub(crate) fn clear(&mut self) {
        if self.is_empty() {
            return;
        }
        *self = Self::default();
    }
}

const BOOKKEEPING_ENTRIES_PER_CANDIDATE: usize = 3;

const fn larger(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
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
