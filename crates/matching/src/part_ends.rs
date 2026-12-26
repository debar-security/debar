use debar_image::PartMemory;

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

    pub const fn holds_an_end(&self) -> bool {
        self.first.is_some()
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

#[derive(Debug, Clone, Copy)]
pub struct PartGap {
    pub least: u64,
    pub most: Option<u64>,
}

impl PartGap {
    pub fn admits(self, previous_end: u64, start: u64) -> bool {
        start >= previous_end.saturating_add(self.least)
            && self
                .most
                .is_none_or(|most| start <= previous_end.saturating_add(most))
    }
}
