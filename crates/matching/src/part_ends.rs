use debar_image::PartMemory;

use crate::ends_in_reach::{EndsInReach, PartGap, StartsAfter};
use crate::verification::PositionSet;

pub enum PartEnds {
    Earliest(u64),
    InReach(EndsInReach),
    FirstAndLatest(RememberedEnds),
}

impl PartEnds {
    pub fn earliest_weighed_before(&self) -> Option<u64> {
        match self {
            Self::Earliest(earliest) => Some(*earliest),
            Self::InReach(_) => None,
            Self::FirstAndLatest(ends) => ends.first_when_earliest(),
        }
    }

    pub fn earliest_held(&self) -> Option<u64> {
        match self {
            Self::Earliest(earliest) => Some(*earliest),
            Self::InReach(ends) => ends.earliest_held(),
            Self::FirstAndLatest(ends) => ends.iter().min(),
        }
    }

    pub fn starts_after(&self, gap: PartGap, first: u64, last: u64) -> StartsAfter {
        let after_one_end = |end: u64| {
            (
                gap.first_start_after(end).max(first),
                gap.last_start_after(end)
                    .map_or(last, |last_after| last_after.min(last)),
            )
        };
        match self {
            Self::Earliest(earliest) => StartsAfter {
                starts: PositionSet::of_ranges([after_one_end(*earliest)]),
                weighed: 1,
            },
            Self::InReach(ends) => ends.starts_after(gap, first, last),
            Self::FirstAndLatest(ends) => StartsAfter {
                starts: PositionSet::of_ranges(ends.iter().map(after_one_end)),
                weighed: ends.count(),
            },
        }
    }

    pub fn one_admitting(&self, gap: PartGap, start: u64) -> Option<u64> {
        match self {
            Self::Earliest(earliest) => gap.admits(*earliest, start).then_some(*earliest),
            Self::InReach(ends) => ends.latest_admitting(gap, start),
            Self::FirstAndLatest(ends) => ends.iter().find(|end| gap.admits(*end, start)),
        }
    }

    pub fn held_in_reach(&self) -> u64 {
        match self {
            Self::InReach(ends) => ends.held(),
            Self::Earliest(_) | Self::FirstAndLatest(_) => 0,
        }
    }
}

pub struct RememberedEnds {
    memory: PartMemory,
    first: Option<u64>,
    latest: Vec<u64>,
    next_overwritten: usize,
}

impl RememberedEnds {
    pub fn new(memory: PartMemory) -> Self {
        Self {
            memory,
            first: None,
            latest: Vec::new(),
            next_overwritten: 0,
        }
    }

    pub fn remember(&mut self, end: u64) -> Option<usize> {
        let latest_kept = match self.memory {
            PartMemory::EarliestEnd => {
                if self.first.is_some_and(|first| first <= end) {
                    return None;
                }
                self.first = Some(end);
                return Some(0);
            }
            PartMemory::FirstAndLatestEnds { latest } => usize::try_from(latest).unwrap_or(0),
        };
        if self.first.is_none() {
            self.first = Some(end);
            return Some(0);
        }
        if latest_kept == 0 {
            return None;
        }
        if self.latest.len() < latest_kept {
            self.latest.push(end);
            return Some(self.latest.len());
        }
        let written = self.next_overwritten;
        if let Some(slot) = self.latest.get_mut(written) {
            *slot = end;
        }
        self.next_overwritten = written
            .saturating_add(1)
            .checked_rem(latest_kept)
            .unwrap_or(0);
        Some(written.saturating_add(1))
    }

    pub fn put_first(&mut self, slot: usize) {
        if let (Some(first), Some(later)) = (
            self.first.as_mut(),
            slot.checked_sub(1)
                .and_then(|later| self.latest.get_mut(later)),
        ) {
            std::mem::swap(first, later);
        }
    }

    pub fn first_when_earliest(&self) -> Option<u64> {
        self.first
            .filter(|first| self.latest.iter().all(|latest| latest >= first))
    }

    pub fn count(&self) -> usize {
        usize::from(self.first.is_some()).saturating_add(self.latest.len())
    }

    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.first.into_iter().chain(self.latest.iter().copied())
    }
}
