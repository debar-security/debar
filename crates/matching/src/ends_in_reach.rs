use std::collections::VecDeque;
use std::ops::Range;

use crate::verification::PositionSet;

#[derive(Debug, Clone, Copy)]
pub struct PartGap {
    pub least: u64,
    pub most: Option<u64>,
}

impl PartGap {
    pub fn admits(self, previous_end: u64, start: u64) -> bool {
        start >= self.first_start_after(previous_end)
            && self
                .last_start_after(previous_end)
                .is_none_or(|last| start <= last)
    }

    pub fn first_start_after(self, end: u64) -> u64 {
        end.saturating_add(self.least)
    }

    pub fn last_start_after(self, end: u64) -> Option<u64> {
        self.most.map(|most| end.saturating_add(most))
    }

    fn first_start_after_any(self, ends: &Range<u64>) -> u64 {
        self.first_start_after(ends.start)
    }

    fn last_start_after_any(self, ends: &Range<u64>) -> u64 {
        self.last_start_after(ends.end.saturating_sub(1))
            .unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Default)]
pub struct EndsInReach {
    earlier: VecDeque<Range<u64>>,
    latest: Option<Range<u64>>,
}

#[derive(Default)]
pub struct EndsAdded {
    pub new: PositionSet,
    pub places_moved: usize,
}

impl EndsInReach {
    pub fn held(&self) -> u64 {
        u64::try_from(self.count()).unwrap_or(u64::MAX)
    }

    fn count(&self) -> usize {
        self.earlier
            .len()
            .saturating_add(usize::from(self.latest.is_some()))
    }

    fn at(&self, index: usize) -> Option<&Range<u64>> {
        self.earlier
            .get(index)
            .or_else(|| self.latest.as_ref().filter(|_| index == self.earlier.len()))
    }

    fn count_while(&self, holds: impl Fn(&Range<u64>) -> bool) -> usize {
        if self.latest.as_ref().is_some_and(&holds) {
            self.count()
        } else {
            self.earlier.partition_point(holds)
        }
    }

    pub fn forget_what_a_later_end_replaces(&mut self, gap: PartGap, no_start_before: u64) {
        while !self.earlier.is_empty()
            && self
                .at(1)
                .is_some_and(|later| gap.first_start_after_any(later) <= no_start_before)
        {
            self.earlier.pop_front();
        }
    }

    pub fn add(&mut self, ends: &PositionSet) -> EndsAdded {
        let mut added = EndsAdded {
            new: PositionSet::default(),
            places_moved: 0,
        };
        for range in ends.ranges() {
            self.add_range(range, &mut added);
        }
        added
    }

    fn add_range(&mut self, range: &Range<u64>, added: &mut EndsAdded) {
        if self
            .latest
            .as_ref()
            .is_none_or(|latest| latest.end < range.start)
        {
            self.earlier.extend(self.latest.replace(range.clone()));
            added.new.add(range.clone());
            return;
        }
        let first_touched = self.count_while(|held| held.end < range.start);
        let after_touched = self.count_while(|held| held.start <= range.end);
        self.earlier.extend(self.latest.take());
        added.places_moved = added
            .places_moved
            .saturating_add(self.earlier.len().saturating_sub(first_touched));
        let mut joined = range.clone();
        let mut not_held_from = range.start;
        for held in self.earlier.drain(first_touched..after_touched) {
            added.new.add(not_held_from..held.start.min(range.end));
            not_held_from = not_held_from.max(held.end);
            joined = joined.start.min(held.start)..joined.end.max(held.end);
        }
        added.new.add(not_held_from..range.end);
        self.earlier.insert(first_touched, joined);
        self.latest = self.earlier.pop_back();
    }

    pub fn starts_after(&self, gap: PartGap, first: u64, last: u64) -> StartsAfter {
        let in_reach = self.count_while(|ends| gap.first_start_after_any(ends) <= last);
        let mut weighed = 0usize;
        let mut earliest_weighed = in_reach;
        for ends in (0..in_reach).rev().map_while(|index| self.at(index)) {
            weighed = weighed.saturating_add(1);
            if gap.last_start_after_any(ends) < first {
                break;
            }
            earliest_weighed = earliest_weighed.saturating_sub(1);
            if gap.first_start_after_any(ends) <= first {
                break;
            }
        }
        let mut starts = PositionSet::default();
        for ends in (earliest_weighed..in_reach).map_while(|index| self.at(index)) {
            starts.add(
                gap.first_start_after_any(ends).max(first)
                    ..gap.last_start_after_any(ends).min(last).saturating_add(1),
            );
        }
        StartsAfter { starts, weighed }
    }

    pub fn latest_admitting(&self, gap: PartGap, start: u64) -> Option<u64> {
        let in_reach = self.count_while(|ends| gap.first_start_after_any(ends) <= start);
        let ends = self.at(in_reach.checked_sub(1)?)?;
        let latest = ends
            .end
            .saturating_sub(1)
            .min(start.saturating_sub(gap.least));
        gap.admits(latest, start).then_some(latest)
    }
}

pub struct StartsAfter {
    pub starts: PositionSet,
    pub weighed: usize,
}
