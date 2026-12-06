use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

pub(crate) struct FarReaching<T> {
    in_ready_order: BinaryHeap<Reverse<Waiting<T>>>,
    first_ready_position: u64,
    arrivals: u64,
}

struct Waiting<T> {
    ready_at: u64,
    arrival: u64,
    anchor: u64,
    first_start: u64,
    candidate: T,
}

impl<T> Waiting<T> {
    fn order(&self) -> (u64, u64) {
        (self.ready_at, self.arrival)
    }
}

impl<T> PartialEq for Waiting<T> {
    fn eq(&self, other: &Self) -> bool {
        self.order() == other.order()
    }
}

impl<T> Eq for Waiting<T> {}

impl<T> PartialOrd for Waiting<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Waiting<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order().cmp(&other.order())
    }
}

impl<T> Default for FarReaching<T> {
    fn default() -> Self {
        Self {
            in_ready_order: BinaryHeap::new(),
            first_ready_position: u64::MAX,
            arrivals: 0,
        }
    }
}

impl<T> FarReaching<T> {
    pub(crate) fn wait(&mut self, ready_at: u64, anchor: u64, first_start: u64, candidate: T) {
        self.arrivals = self.arrivals.saturating_add(1);
        self.first_ready_position = self.first_ready_position.min(ready_at);
        self.in_ready_order.push(Reverse(Waiting {
            ready_at,
            arrival: self.arrivals,
            anchor,
            first_start,
            candidate,
        }));
    }

    pub(crate) fn first_ready_position(&self) -> u64 {
        self.first_ready_position
    }

    pub(crate) fn take_first(&mut self) -> Option<T> {
        let Reverse(first) = self.in_ready_order.pop()?;
        self.first_ready_position = self
            .in_ready_order
            .peek()
            .map_or(u64::MAX, |Reverse(next)| next.ready_at);
        Some(first.candidate)
    }

    pub(crate) fn earliest_anchor(&self) -> Option<u64> {
        self.in_ready_order
            .iter()
            .map(|Reverse(waiting)| waiting.anchor)
            .min()
    }

    pub(crate) fn earliest_first_start(&self) -> Option<u64> {
        self.in_ready_order
            .iter()
            .map(|Reverse(waiting)| waiting.first_start)
            .min()
    }

    pub(crate) fn clear(&mut self) {
        self.in_ready_order.clear();
        self.first_ready_position = u64::MAX;
    }
}
