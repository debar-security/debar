use debar_image::PartMemory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartFound {
    pub start: Option<u64>,
    pub end: u64,
}

pub struct RememberedParts {
    memory: PartMemory,
    first: Option<PartFound>,
    latest: Vec<PartFound>,
    next_overwritten: usize,
}

impl RememberedParts {
    pub fn new(memory: PartMemory) -> Self {
        Self {
            memory,
            first: None,
            latest: Vec::new(),
            next_overwritten: 0,
        }
    }

    pub fn remember(&mut self, found: PartFound) {
        let latest_kept = match self.memory {
            PartMemory::EarliestEnd => {
                if self.first.is_none_or(|first| found.end < first.end) {
                    self.first = Some(found);
                }
                return;
            }
            PartMemory::FirstAndLatestEnds { latest } => usize::try_from(latest).unwrap_or(0),
        };
        if self.first.is_none() {
            self.first = Some(found);
            return;
        }
        if latest_kept == 0 {
            return;
        }
        if self.latest.len() < latest_kept {
            self.latest.push(found);
            return;
        }
        if let Some(slot) = self.latest.get_mut(self.next_overwritten) {
            *slot = found;
        }
        self.next_overwritten = self
            .next_overwritten
            .saturating_add(1)
            .checked_rem(latest_kept)
            .unwrap_or(0);
    }

    pub const fn holds_an_end(&self) -> bool {
        self.first.is_some()
    }

    pub fn first_when_earliest(&self) -> Option<u64> {
        self.first
            .map(|first| first.end)
            .filter(|first| self.latest.iter().all(|latest| latest.end >= *first))
    }

    pub fn first_start(&self) -> Option<u64> {
        self.first.and_then(|first| first.start)
    }

    pub fn ends(&self) -> impl Iterator<Item = u64> + '_ {
        self.first.iter().chain(&self.latest).map(|found| found.end)
    }

    pub fn put_first(&mut self, index: usize) {
        let Some(later) = index
            .checked_sub(1)
            .and_then(|later| self.latest.get_mut(later))
        else {
            return;
        };
        if let Some(first) = self.first.as_mut() {
            std::mem::swap(first, later);
        }
    }
}
